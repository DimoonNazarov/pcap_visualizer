import os
import re
import gzip
import zlib
from pathlib import Path
from typing import List, Tuple, Dict, Optional, Set
import dpkt
from collections import defaultdict


def _http_streams_from_pcap(pcap_path: str) -> Dict[Tuple, List[bytes]]:

    # Словарь для хранения пакетов по потокам
    flow_packets = defaultdict(list)

    with open(pcap_path, 'rb') as f:
        pcap = dpkt.pcap.Reader(f)

        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if not isinstance(eth.data, dpkt.ip.IP):
                    continue
                ip = eth.data
                if not isinstance(ip.data, dpkt.tcp.TCP):
                    continue
                tcp = ip.data

                # Пропускаем пакеты без данных
                if len(tcp.data) == 0:
                    continue

                # Фильтруем только HTTP порты
                if tcp.dport not in (80, 8080, 8000, 8888) and tcp.sport not in (80, 8080, 8000, 8888):
                    continue

                # Создаем ключ потока
                if ip.src < ip.dst:
                    key = (bytes(ip.src), bytes(ip.dst), tcp.sport, tcp.dport)
                    direction = 0  # client -> server
                else:
                    key = (bytes(ip.dst), bytes(ip.src), tcp.dport, tcp.sport)
                    direction = 1  # server -> client

                # Сохраняем пакет с метаданными
                flow_packets[key].append({
                    'seq': tcp.seq,
                    'data': tcp.data,
                    'direction': direction,
                    'ts': ts
                })

            except Exception as e:
                continue

    # Собираем потоки из пакетов
    flows = {}
    for flow_key, packets in flow_packets.items():
        # Сортируем пакеты по времени
        packets.sort(key=lambda x: x['ts'])

        # Собираем данные для каждого направления
        client_data = bytearray()
        server_data = bytearray()

        for pkt in packets:
            if pkt['direction'] == 0:
                client_data.extend(pkt['data'])
            else:
                server_data.extend(pkt['data'])

        flows[flow_key] = [bytes(client_data), bytes(server_data)]

    return flows


def _parse_http_messages(data: bytes) -> List[bytes]:
    """Улучшенный парсинг HTTP сообщений с поддержкой chunked encoding"""
    messages = []
    i = 0

    while i < len(data):
        # Ищем начало HTTP сообщения
        http_start = data.find(b'HTTP/1.', i)
        get_start = data.find(b'GET /', i)
        post_start = data.find(b'POST /', i)

        start_positions = [pos for pos in [http_start, get_start, post_start] if pos != -1]
        if not start_positions:
            break

        start = min(start_positions)

        # Находим конец заголовков
        headers_end = data.find(b"\r\n\r\n", start)
        if headers_end == -1:
            break

        headers_end += 4  # Включаем \r\n\r\n

        # Парсим заголовки
        headers = {}
        try:
            header_block = data[start:headers_end].split(b'\r\n')
            first_line = header_block[0]

            for line in header_block[1:]:
                if b':' in line:
                    key, value = line.split(b':', 1)
                    headers[key.strip().lower()] = value.strip()
        except:
            pass

        # Определяем конец сообщения
        message_end = headers_end

        # Обрабатываем Transfer-Encoding: chunked
        if headers.get(b'transfer-encoding') == b'chunked':
            message_end = _parse_chunked_encoding(data, headers_end)
            if message_end == -1:
                break
        # Используем Content-Length
        elif b'content-length' in headers:
            try:
                content_length = int(headers[b'content-length'])
                message_end = headers_end + content_length
                if message_end > len(data):
                    break
            except ValueError:
                # Если не удалось распарсить Content-Length, ищем следующее сообщение
                next_msg = data.find(b'HTTP/1.', headers_end)
                if next_msg != -1:
                    message_end = next_msg
                else:
                    message_end = len(data)
        else:
            # Для запросов без тела ищем следующее сообщение
            if data.startswith((b'GET ', b'HEAD ', b'DELETE '), start):
                next_msg = data.find(b'HTTP/1.', headers_end)
                if next_msg != -1:
                    message_end = next_msg
                else:
                    message_end = len(data)
            else:
                # Для ответов без Content-Length читаем до конца
                message_end = len(data)

        if message_end > len(data):
            message_end = len(data)

        messages.append(data[start:message_end])
        i = message_end

    return messages


def _parse_chunked_encoding(data: bytes, start_pos: int) -> int:
    """Парсинг chunked encoding"""
    pos = start_pos

    while pos < len(data):
        # Ищем конец размера чанка
        chunk_size_end = data.find(b'\r\n', pos)
        if chunk_size_end == -1:
            return -1

        try:
            # Читаем размер чанка (hex)
            chunk_size_str = data[pos:chunk_size_end].strip()
            chunk_size = int(chunk_size_str, 16)
        except:
            return -1

        # Если размер 0 - это конец
        if chunk_size == 0:
            return chunk_size_end + 4  # \r\n + \r\n

        # Переходим к данным чанка
        chunk_data_start = chunk_size_end + 2
        chunk_data_end = chunk_data_start + chunk_size

        if chunk_data_end + 2 > len(data):
            return -1

        pos = chunk_data_end + 2  # Пропускаем \r\n после данных

    return -1


def _decompress_body(body: bytes, encoding: str) -> bytes:
    """Декомпрессия тела ответа"""
    if not encoding or not body:
        return body

    encoding = encoding.lower()

    try:
        if encoding == 'gzip' or encoding == 'x-gzip':
            return gzip.decompress(body)
        elif encoding == 'deflate':
            try:
                return zlib.decompress(body)
            except zlib.error:
                # Некоторые серверы используют raw deflate
                return zlib.decompress(body, -15)
        else:
            return body
    except Exception as e:
        print(f"Ошибка декомпрессии {encoding}: {e}")
        return body


def _extension_for_content_type(ct: str) -> str:
    """Определение расширения по Content-Type"""
    if not ct:
        return 'bin'

    ct = ct.lower()
    if 'text/html' in ct:
        return 'html'
    elif 'text/css' in ct:
        return 'css'
    elif 'javascript' in ct or 'application/javascript' in ct:
        return 'js'
    elif 'image/' in ct:
        parts = ct.split('/')
        if len(parts) > 1:
            ext = parts[1].split(';')[0]
            if ext in ['jpeg', 'jpg']:
                return 'jpg'
            return ext
        return 'img'
    elif 'application/json' in ct:
        return 'json'
    elif 'text/plain' in ct:
        return 'txt'
    else:
        return 'bin'


def extract_http_pages_from_pcap(pcap_path: str, output_dir: str) -> List[Path]:
    """
    Основная функция извлечения HTTP страниц
    """
    base = Path(output_dir)
    base.mkdir(parents=True, exist_ok=True)

    saved_pages = []
    page_counter = 0

    print("Сборка TCP потоков...")
    flows = _http_streams_from_pcap(pcap_path)
    print(f"Найдено потоков: {len(flows)}")

    for flow_key, (client_data, server_data) in flows.items():
        print(f"Обработка потока {flow_key}, клиент: {len(client_data)} байт, сервер: {len(server_data)} байт")

        # Парсим запросы и ответы
        requests = _parse_http_messages(client_data)
        responses = _parse_http_messages(server_data)

        print(f"  Найдено запросов: {len(requests)}, ответов: {len(responses)}")

        # Обрабатываем ответы
        for i, response_data in enumerate(responses):
            try:
                # Пробуем распарсить как HTTP ответ
                resp = dpkt.http.Response(response_data)

                # Получаем кодировку
                content_encoding = resp.headers.get('content-encoding', '')
                content_type = resp.headers.get('content-type', '')

                # Декомпрессируем тело
                body = _decompress_body(bytes(resp.body), content_encoding)

                ext = _extension_for_content_type(content_type)

                print(f"    Ответ {i}: Content-Type: {content_type}, "
                      f"Encoding: {content_encoding}, Size: {len(body)} bytes, Ext: {ext}")

                if ext == 'html' and len(body) > 0:
                    page_counter += 1
                    page_dir = base / f"page_{page_counter:03d}"
                    page_dir.mkdir(parents=True, exist_ok=True)

                    # Обрабатываем HTML
                    processed_html = process_nextjs_html(body)

                    # Сохраняем HTML
                    index_path = page_dir / 'index.html'
                    with open(index_path, 'wb') as f:
                        f.write(processed_html)

                    saved_pages.append(index_path)
                    print(f"      Сохранена страница: {index_path}")

            except Exception as e:
                print(f"    Ошибка обработки ответа {i}: {e}")
                continue

    print(f"Всего извлечено страниц: {len(saved_pages)}")
    return saved_pages


def process_nextjs_html(body: bytes) -> bytes:
    """Обработка HTML для корректного отображения"""
    try:
        # Пробуем разные кодировки
        try:
            html_text = body.decode("utf-8")
        except UnicodeDecodeError:
            try:
                html_text = body.decode("cp1251")
            except:
                html_text = body.decode("latin-1", errors="ignore")

        # Удаляем стили, скрывающие контент
        html_text = re.sub(r'body\s*\{[^}]*display\s*:\s*none[^}]*\}', '', html_text, flags=re.IGNORECASE)
        html_text = re.sub(r'data-next-hide-fouc="true"', '', html_text)

        # Удаление noscript блоков
        html_text = re.sub(
            r'<noscript[^>]*data-next-hide-fouc[^>]*>.*?</noscript>',
            '',
            html_text,
            flags=re.DOTALL | re.IGNORECASE
        )

        # Гарантируем видимость body
        if '<body' in html_text:
            html_text = re.sub(
                r'<body([^>]*)>',
                r'<body\1 style="display: block !important; opacity: 1 !important; visibility: visible !important;">',
                html_text
            )

        return html_text.encode('utf-8')

    except Exception as e:
        print(f"Ошибка обработки HTML: {e}")
        return body