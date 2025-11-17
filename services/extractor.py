#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import gzip
import zlib
import socket
import logging
from pathlib import Path
from typing import List, Tuple, Dict, Optional, Any
from collections import defaultdict, namedtuple

import dpkt

# Опциональные зависимости
try:
    import brotli  # type: ignore
    _HAS_BROTLI = True
except Exception:
    _HAS_BROTLI = False

try:
    from bs4 import BeautifulSoup  # type: ignore
    _HAS_BS4 = True
except Exception:
    _HAS_BS4 = False

# Настройка логирования
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

# Простая структура для сегмента
Segment = namedtuple('Segment', ['seq', 'ts', 'data'])

HTTPMessage = Dict[str, Any]  # {'start_line': str, 'headers': Dict[str,str], 'body': bytes, 'raw': bytes, 'is_request': bool}


def _normalize_flow_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int) -> Tuple[Tuple[str, int], Tuple[str, int]]:
    """
    Возвращает нормализованный ключ потока как (endpoint_a, endpoint_b) где endpoint = (ip, port)
    endpoint_a <= endpoint_b лексикографически. Это позволяет иметь один ключ для обеих сторон
    и при этом определить направление по совпадению с endpoint_a.
    """
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    if a <= b:
        return a, b
    else:
        return b, a


def _ip_to_str(ip_obj) -> str:
    """Преобразует ip bytes в читабельную строку (поддержка IPv4/IPv6)"""
    try:
        if isinstance(ip_obj, bytes) and len(ip_obj) == 4:
            return socket.inet_ntoa(ip_obj)
        elif isinstance(ip_obj, bytes) and len(ip_obj) == 16:
            return socket.inet_ntop(socket.AF_INET6, ip_obj)
        else:
            # Если dpkt.ip.IP уже использует .src как bytes, работаем с ним
            return str(ip_obj)
    except Exception:
        # fallback
        try:
            return socket.inet_ntoa(ip_obj)
        except Exception:
            return repr(ip_obj)


def reassemble_segments(segments: List[Segment]) -> bytes:
    """
    Простая реассемблирующая функция на основе сортировки по seq.
    - Игнорирует полностью перекрывающиеся сегменты.
    - При наличии дыр (seq пропущен) НЕ заполняет их (т.е. пропуск полагается возможным).
    Замечание: для production лучше использовать полноценную TCP reassembly библиотеку.
    """
    if not segments:
        return b''

    segs = sorted(segments, key=lambda s: (s.seq, s.ts))
    out = bytearray()
    cur_end = None
    # Мы не корректируем ISN - полагаемся на абсолютные seq в pcap
    for seg in segs:
        seq = seg.seq
        data = seg.data or b''
        if cur_end is None:
            out.extend(data)
            cur_end = seq + len(data)
        else:
            if seq >= cur_end:
                # нет перекрытия
                # NOTE: не заполняем дырки нулями, просто конкатенируем (может привести к потерям)
                out.extend(data)
                cur_end = seq + len(data)
            else:
                # перекрытие — добавляем только недостающую часть
                overlap = cur_end - seq
                if overlap < len(data):
                    out.extend(data[overlap:])
                    cur_end = seq + len(data)
                # иначе сегмент полностью перекрыт — пропускаем
    return bytes(out)


# ---------- HTTP parsing helpers ----------

_START_RE = re.compile(rb'(?:\r\n|^)(GET|POST|HEAD|PUT|DELETE|OPTIONS|TRACE|CONNECT|HTTP/1\.[01])\b', re.IGNORECASE)
_REQUEST_METHODS = {b'GET', b'POST', b'HEAD', b'PUT', b'DELETE', b'OPTIONS', b'TRACE', b'CONNECT'}


def _parse_headers_block(header_bytes: bytes) -> Tuple[str, Dict[str, str]]:
    """
    Парсим стартовую строку и заголовки. Возвращаем (start_line, headers_dict)
    Заголовки декодируются как latin-1 (как в HTTP/1.1).
    """
    lines = header_bytes.split(b'\r\n')
    start_line = lines[0].decode('latin-1', errors='replace')
    headers = {}
    for line in lines[1:]:
        if not line:
            continue
        if b':' in line:
            k, v = line.split(b':', 1)
            headers[k.decode('latin-1').strip().lower()] = v.decode('latin-1').strip()
    return start_line, headers


def _decode_chunked(data: bytes, start_pos: int) -> Tuple[Optional[bytes], int]:
    """
    Декодирует chunked-encoded блок, начиная с позиции start_pos (первые байты после \r\n\r\n).
    Возвращает (decoded_bytes, end_pos) где end_pos — позиция в исходном массиве сразу после окончания сообщения (после trailer \r\n\r\n если есть).
    Если данных не хватает — возвращает (None, -1).
    Обрабатывает расширения размера чанка (часть после ';' игнорируется).
    """
    pos = start_pos
    out = bytearray()
    data_len = len(data)

    while True:
        # найти конец строки с размером чанка
        nl = data.find(b'\r\n', pos)
        if nl == -1:
            return None, -1
        size_line = data[pos:nl].split(b';', 1)[0].strip()
        try:
            size = int(size_line, 16)
        except Exception:
            return None, -1

        pos = nl + 2
        if size == 0:
            # конец — возможен trailer (заголовки) затем \r\n
            # ищем \r\n\r\n начиная с pos
            # Trailer может присутствовать, но часто отсутствует; корректно завершаем на следующем \r\n
            # We'll consume the final \r\n after the zero chunk. Some implementations append an extra \r\n.
            # Try to find \r\n\r\n; if not present, consume up to pos
            # Common termination is: "0\r\n\r\n" => current pos already at start of trailer (pos)
            if data_len >= pos + 2 and data[pos:pos+2] == b'\r\n':
                return bytes(out), pos + 2
            # Try to find \r\n\r\n
            trailer_end = data.find(b'\r\n\r\n', pos)
            if trailer_end != -1:
                return bytes(out), trailer_end + 4
            # otherwise, return current out and pos
            return bytes(out), pos
        # убедимся, что есть достаточное количество данных
        if pos + size > data_len:
            return None, -1
        out.extend(data[pos:pos+size])
        pos = pos + size
        # ожидаем \r\n
        if pos + 2 > data_len or data[pos:pos+2] != b'\r\n':
            return None, -1
        pos += 2


def _parse_http_messages(data: bytes) -> List[HTTPMessage]:
    """
    Парсит поток байт и извлекает HTTP сообщений (запросы и ответы).
    Возвращает список структур с start_line, headers (str->str), body (bytes), raw bytes, is_request.
    Алгоритм:
      - ищем возможные стартовые строки (методы или HTTP/1.x)
      - от этой позиции пытаемся вытащить заголовки (до \r\n\r\n)
      - затем анализируем Transfer-Encoding и Content-Length, пытаемся получить тело
      - при chunked — декодируем чанки и устанавливаем конец сообщения
      - иначе используем Content-Length или читаем до конца (для ответов без length)
    """
    results: List[HTTPMessage] = []
    i = 0
    data_len = len(data)

    while i < data_len:
        m = _START_RE.search(data, i)
        if not m:
            break
        start = m.start(0) if m.group(0).startswith(b'\r\n') else m.start(0)
        # Находим конец блока заголовков
        headers_end = data.find(b'\r\n\r\n', start)
        if headers_end == -1:
            break
        header_block = data[start:headers_end]
        try:
            start_line, headers = _parse_headers_block(header_block)
        except Exception:
            # если не удалось распарсить заголовки — пропускаем и ищем дальше
            i = headers_end + 4
            continue

        # Определяем, request ли это (по начальной строке)
        first_tok = header_block.split(b'\r\n', 1)[0].split(b' ', 1)[0]
        is_request = first_tok.upper() in _REQUEST_METHODS

        body = b''
        message_end = headers_end + 4

        # Обработка chunked
        te = headers.get('transfer-encoding', '')
        if te and 'chunked' in te.lower():
            decoded, endpos = _decode_chunked(data, headers_end + 4)
            if decoded is None or endpos == -1:
                # неполный chunked — заканчиваем парсинг
                break
            body = decoded
            message_end = endpos
        elif 'content-length' in headers:
            try:
                clen = int(headers['content-length'])
                body_start = headers_end + 4
                if body_start + clen > data_len:
                    # неполное тело — останавливаемся
                    break
                body = data[body_start:body_start + clen]
                message_end = body_start + clen
            except Exception:
                # некорректный content-length — считываем, пока можем (up to next start)
                next_msg = _START_RE.search(data, headers_end + 4)
                if next_msg:
                    message_end = next_msg.start(0)
                    body = data[headers_end + 4:message_end]
                else:
                    body = data[headers_end + 4:]
                    message_end = data_len
        else:
            # Нет content-length и не chunked
            # Для запросов обычно нет тела — ставим body пустым и конец на headers_end+4
            if is_request:
                body = b''
                message_end = headers_end + 4
            else:
                # Для ответа — читаем до следующего стартового маркера или до конца данных
                next_msg = _START_RE.search(data, headers_end + 4)
                if next_msg:
                    message_end = next_msg.start(0)
                    body = data[headers_end + 4:message_end]
                else:
                    body = data[headers_end + 4:]
                    message_end = data_len

        raw_msg = data[start:message_end]
        results.append({
            'start_line': start_line,
            'headers': headers,
            'body': body,
            'raw': raw_msg,
            'is_request': is_request
        })

        i = message_end

    return results


def _decompress_chain(body: bytes, content_encoding_header: Optional[str]) -> bytes:
    """
    Декомпрессия тела с поддержкой цепочек 'gzip, deflate, br' и комбинаций.
    Применяет декодирование в обратном порядке (как отправлялось).
    """
    if not content_encoding_header or not body:
        return body

    encs = [e.strip().lower() for e in content_encoding_header.split(',') if e.strip()]
    # Применяем в обратном порядке: последний указанный кодировщик был применён первым при отправке
    for enc in reversed(encs):
        try:
            if enc in ('gzip', 'x-gzip'):
                body = gzip.decompress(body)
            elif enc == 'deflate':
                try:
                    body = zlib.decompress(body)
                except zlib.error:
                    body = zlib.decompress(body, -zlib.MAX_WBITS)
            elif enc == 'br':
                if _HAS_BROTLI:
                    body = brotli.decompress(body)
                else:
                    logger.warning("Encountered br encoding but brotli module is not installed; skipping br decoding")
            else:
                # неизвестная кодировка — пропускаем
                logger.debug(f"Unknown content-encoding: {enc}; skipping")
        except Exception as e:
            logger.warning(f"Failed to decompress encoding '{enc}': {e}")
            # Если декомпрессия не удалась — возвращаем текущ state (возможно повреждена) и прерываем
            return body
    return body


def _extension_for_content_type(ct: Optional[str]) -> str:
    if not ct:
        return 'bin'
    main = ct.split(';', 1)[0].strip().lower()
    if main == 'text/html' or main == 'application/xhtml+xml':
        return 'html'
    if main in ('application/javascript', 'text/javascript'):
        return 'js'
    if main == 'text/css':
        return 'css'
    if main.startswith('image/'):
        subtype = main.split('/', 1)[1]
        if '+' in subtype:
            subtype = subtype.split('+', 1)[0]
        if subtype == 'jpeg':
            return 'jpg'
        return subtype
    if main == 'application/json':
        return 'json'
    if main == 'text/plain':
        return 'txt'
    return 'bin'


def _detect_charset_from_headers_or_meta(headers: Dict[str, str], body_bytes: bytes) -> str:
    """
    Определяем кодировку: сначала по заголовку Content-Type, затем по <meta charset> в первых 1024 байтах,
    затем fallback utf-8/cp1251/latin-1.
    """
    ct = headers.get('content-type', '')
    if 'charset=' in ct.lower():
        try:
            return ct.lower().split('charset=')[-1].split(';')[0].strip()
        except Exception:
            pass

    # искать <meta charset="..."> или <meta http-equiv="Content-Type" content="...; charset=...">
    try:
        head_snippet = body_bytes[:2048].decode('latin-1', errors='ignore')
        m = re.search(r'<meta\s+charset=["\']?([a-zA-Z0-9_\-]+)["\'>]', head_snippet, re.IGNORECASE)
        if m:
            return m.group(1)
        m2 = re.search(r'<meta[^>]+http-equiv=["\']?Content-Type["\']?[^>]+content=["\']?[^;>]+;\s*charset=([a-zA-Z0-9_\-]+)["\']?', head_snippet, re.IGNORECASE)
        if m2:
            return m2.group(1)
    except Exception:
        pass

    # fallback attempts
    for codec in ('utf-8', 'cp1251', 'latin-1'):
        try:
            body_bytes.decode(codec)
            return codec
        except Exception:
            continue
    return 'latin-1'


def process_nextjs_html(body: bytes) -> bytes:
    """
    Улучшенная обработка HTML: пытаемся корректно декодировать, удаляем блоки, скрывающие контент, и
    принудительно показываем body. Если доступен BeautifulSoup — используем его для чищения.
    """
    try:
        # сначала попробуем utf-8, затем fallback: определение кодировки по мета/заголовкам
        # (Вызов этой функции предполагает, что caller уже передал заголовки — но для простоты смотрим только тело)
        try:
            html_text = body.decode('utf-8')
        except UnicodeDecodeError:
            # попробуем более умный детект
            charset = _detect_charset_from_headers_or_meta({}, body)
            try:
                html_text = body.decode(charset, errors='replace')
            except Exception:
                html_text = body.decode('latin-1', errors='ignore')

        if _HAS_BS4:
            soup = BeautifulSoup(html_text, 'html.parser')

            # remove noscript blocks that Next.js uses to hide FOUC
            for ns in soup.select('noscript[data-next-hide-fouc]'):
                ns.decompose()

            # remove attribute markers
            for el in soup.select('[data-next-hide-fouc]'):
                try:
                    del el['data-next-hide-fouc']
                except Exception:
                    pass

            # ensure body visible
            if soup.body:
                existing_style = soup.body.get('style', '')
                forced = 'display:block !important; opacity:1 !important; visibility:visible !important;'
                if forced not in existing_style:
                    soup.body['style'] = (existing_style + ';' + forced).strip(';')

            processed = str(soup)
            return processed.encode('utf-8')
        else:
            # Fallback: regex-based but conservative
            html_text = re.sub(r'data-next-hide-fouc=["\']?true["\']?', '', html_text, flags=re.IGNORECASE)
            html_text = re.sub(r'<noscript[^>]*data-next-hide-fouc[^>]*>.*?</noscript>', '', html_text, flags=re.DOTALL | re.IGNORECASE)
            # force body visible by adding inline style or inserting small JS snippet
            if '<body' in html_text:
                html_text = re.sub(
                    r'(<body\b[^>]*)(>)',
                    r'\1 style="display:block !important; opacity:1 !important; visibility:visible !important;"\2',
                    html_text, flags=re.IGNORECASE
                )
            else:
                # insert small script in head to unhide after load
                insert_js = '<script>document.addEventListener("DOMContentLoaded",function(){document.body.style.display="block";document.body.style.opacity="1";document.body.style.visibility="visible";});</script>'
                if '</head>' in html_text:
                    html_text = html_text.replace('</head>', insert_js + '</head>', 1)
                else:
                    html_text = insert_js + html_text
            return html_text.encode('utf-8')
    except Exception as e:
        logger.exception(f"Error processing HTML: {e}")
        return body


# ---------- PCAP reading and flow extraction ----------

def _http_streams_from_pcap(pcap_path: str, http_ports: Tuple[int, ...] = (80, 8080, 8000, 8888)) -> Dict[Tuple[Tuple[str, int], Tuple[str, int]], Tuple[bytes, bytes]]:
    """
    Читает pcap и строит словарь потоков: ключ — нормализованный 5-tuple ((ip,port),(ip,port)),
    значение — кортеж (c2s_bytes, s2c_bytes) после простого реассемблинга сегментов по seq.
    """
    flow_segments = defaultdict(lambda: {'a2b': [], 'b2a': []})  # segments stored as Segment(seq, ts, data)

    with open(pcap_path, 'rb') as f:
        pcap = dpkt.pcap.Reader(f)
        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except Exception:
                continue
            ip = eth.data
            # IPv4
            if isinstance(ip, dpkt.ip.IP):
                try:
                    src_ip = socket.inet_ntoa(ip.src)
                    dst_ip = socket.inet_ntoa(ip.dst)
                except Exception:
                    continue
                l4 = ip.data
            # IPv6
            elif isinstance(ip, dpkt.ip6.IP6):
                try:
                    src_ip = socket.inet_ntop(socket.AF_INET6, ip.src)
                    dst_ip = socket.inet_ntop(socket.AF_INET6, ip.dst)
                except Exception:
                    continue
                l4 = ip.data
            else:
                continue

            if not isinstance(l4, dpkt.tcp.TCP):
                continue
            tcp = l4

            if not tcp.dport in http_ports and not tcp.sport in http_ports:
                # neither side is HTTP port
                continue

            # некоторые пакеты могут иметь пустой payload
            data = bytes(tcp.data or b'')
            if not data:
                continue

            endpoint_a, endpoint_b = _normalize_flow_key(src_ip, tcp.sport, dst_ip, tcp.dport)
            # определяем направление: если (src, sport) == endpoint_a => a2b, иначе b2a
            if (src_ip, tcp.sport) == endpoint_a:
                dirn = 'a2b'
            else:
                dirn = 'b2a'

            # Добавляем сегмент
            flow_segments[(endpoint_a, endpoint_b)][dirn].append(Segment(seq=tcp.seq, ts=ts, data=data))

    # Реассемблируем
    flows_out: Dict[Tuple[Tuple[str, int], Tuple[str, int]], Tuple[bytes, bytes]] = {}
    for key, segs in flow_segments.items():
        a2b_data = reassemble_segments(segs['a2b'])
        b2a_data = reassemble_segments(segs['b2a'])
        flows_out[key] = (a2b_data, b2a_data)
        logger.debug(f"Flow {key}: a2b={len(a2b_data)} bytes, b2a={len(b2a_data)} bytes")

    return flows_out


# ---------- Main extraction ----------
def extract_http_pages_from_pcap(pcap_path: str, output_dir: str) -> List[Path]:
    """
    Извлекает HTML-страницы и их ресурсы (картинки, JS, CSS) из PCAP.
    Каждая страница получает свою директорию (page_001, page_002, ...).
    """
    base = Path(output_dir)
    base.mkdir(parents=True, exist_ok=True)
    saved_pages: List[Path] = []

    logger.info("Сборка TCP потоков...")
    flows = _http_streams_from_pcap(pcap_path)
    logger.info(f"Найдено потоков: {len(flows)}")

    page_counter = 0
    current_page_dir: Optional[Path] = None
    resource_counter = 0

    for flow_idx, (flow_key, (a2b, b2a)) in enumerate(flows.items(), start=1):
        logger.info(f"Обработка потока {flow_idx}/{len(flows)}: {flow_key}, "
                    f"a2b: {len(a2b)} байт, b2a: {len(b2a)} байт")

        # Разбираем HTTP пакеты
        requests = _parse_http_messages(a2b)
        responses = _parse_http_messages(b2a)
        logger.info(f"  Найдено запросов: {len(requests)}, ответов: {len(responses)}")

        for i, resp in enumerate(responses):
            try:
                headers = resp.get("headers", {})
                body = resp.get("body", b"")
                content_encoding = headers.get("content-encoding", "")
                content_type = headers.get("content-type", "")

                # Распаковка и определение расширения
                body_decompressed = _decompress_chain(body, content_encoding)
                ext = _extension_for_content_type(content_type)

                logger.info(
                    f"    Ответ {i}: Content-Type: {content_type}, Ext: {ext}, "
                    f"Size(dec): {len(body_decompressed)}"
                )

                # === HTML страница ===
                if ext == 'html' and len(body_decompressed) > 0:
                    page_counter += 1
                    current_page_dir = base / f"page_{page_counter:03d}"
                    current_page_dir.mkdir(parents=True, exist_ok=True)
                    resource_counter = 0

                    processed_html = process_nextjs_html(body_decompressed)
                    index_path = current_page_dir / "index.html"
                    with open(index_path, "wb") as f:
                        f.write(processed_html)
                    saved_pages.append(index_path)
                    logger.info(f"      Сохранена страница: {index_path}")

                    # сохраняем заголовки
                    headers_path = current_page_dir / "headers.txt"
                    with open(headers_path, "w", encoding="utf-8") as hf:
                        hf.write(resp.get("start_line", "") + "\n")
                        for k, v in headers.items():
                            hf.write(f"{k}: {v}\n")

                # === Ресурсы ===
                elif current_page_dir is not None:
                    resource_counter += 1
                    if ext in ("jpg", "jpeg", "png", "gif", "webp", "svg", "ico"):
                        fname = f"image_{resource_counter}.{ext}"
                    elif ext == "css":
                        fname = f"style_{resource_counter}.css"
                    elif ext == "js":
                        fname = f"script_{resource_counter}.js"
                    else:
                        fname = f"file_{resource_counter}.{ext}"

                    res_path = current_page_dir / fname
                    with open(res_path, "wb") as f:
                        f.write(body_decompressed)
                    logger.info(f"      Сохранён ресурс: {res_path}")

                else:
                    logger.debug("      Ресурс до первой HTML страницы пропущен")

            except Exception as e:
                logger.exception(f"    Ошибка обработки ответа {i}: {e}")
                continue

    logger.info(f"\nВсего извлечено страниц: {len(saved_pages)}")
    return saved_pages

# ---------- CLI ----------

if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description="Извлечение HTTP страниц из pcap")
    parser.add_argument('pcap', help='Путь к pcap файлу')
    parser.add_argument('-o', '--out', default='extracted_pages', help='Папка для сохранения страниц')
    args = parser.parse_args()

    pages = extract_http_pages_from_pcap(args.pcap, args.out)
    print(f"Saved {len(pages)} pages into {args.out}")
