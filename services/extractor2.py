#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ПОЛНОСТЬЮ ИСПРАВЛЕННАЯ ВЕРСИЯ с заменой ссылок в HTML и CSS
Основные изменения:
1. Полная обработка всех HTML тегов с URL
2. Замена url() в CSS файлах
3. Замена inline стилей в HTML
4. Правильное вычисление относительных путей
5. Обработка CSS внутри <style> тегов
"""

import os
import re
import gzip
import zlib
import socket
import logging
from pathlib import Path
from typing import List, Tuple, Dict, Optional, Any
from collections import defaultdict, namedtuple
from urllib.parse import urljoin, urlparse, urlunparse

import dpkt

try:
    import brotli
    _HAS_BROTLI = True
except:
    _HAS_BROTLI = False

try:
    from bs4 import BeautifulSoup
    _HAS_BS4 = True
except:
    _HAS_BS4 = False

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s: %(message)s')
logger = logging.getLogger(__name__)

Segment = namedtuple('Segment', ['seq', 'ts', 'data'])
HTTPMessage = Dict[str, Any]


def _normalize_flow_key(src_ip: str, src_port: int, dst_ip: str, dst_port: int):
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    return (a, b) if a <= b else (b, a)


def reassemble_segments(segments: List[Segment]) -> bytes:
    if not segments:
        return b''
    segs = sorted(segments, key=lambda s: (s.seq, s.ts))
    out = bytearray()
    cur_end = None
    for seg in segs:
        seq, data = seg.seq, seg.data or b''
        if cur_end is None:
            out.extend(data)
            cur_end = seq + len(data)
        else:
            if seq >= cur_end:
                out.extend(data)
                cur_end = seq + len(data)
            else:
                overlap = cur_end - seq
                if overlap < len(data):
                    out.extend(data[overlap:])
                    cur_end = seq + len(data)
    return bytes(out)


_START_RE = re.compile(rb'(?:\r\n|^)(GET|POST|HEAD|PUT|DELETE|OPTIONS|TRACE|CONNECT|HTTP/1\.[01])\b', re.IGNORECASE)
_REQUEST_METHODS = {b'GET', b'POST', b'HEAD', b'PUT', b'DELETE', b'OPTIONS', b'TRACE', b'CONNECT'}


def _parse_headers_block(header_bytes: bytes):
    lines = header_bytes.split(b'\r\n')
    start_line = lines[0].decode('latin-1', errors='replace')
    headers = {}
    for line in lines[1:]:
        if line and b':' in line:
            k, v = line.split(b':', 1)
            headers[k.decode('latin-1').strip().lower()] = v.decode('latin-1').strip()
    return start_line, headers


def _decode_chunked(data: bytes, start_pos: int):
    pos, out, data_len = start_pos, bytearray(), len(data)
    while True:
        nl = data.find(b'\r\n', pos)
        if nl == -1:
            return None, -1
        try:
            size = int(data[pos:nl].split(b';', 1)[0].strip(), 16)
        except:
            return None, -1
        pos = nl + 2
        if size == 0:
            if data_len >= pos + 2 and data[pos:pos + 2] == b'\r\n':
                return bytes(out), pos + 2
            trailer_end = data.find(b'\r\n\r\n', pos)
            return bytes(out), trailer_end + 4 if trailer_end != -1 else pos
        if pos + size > data_len:
            return None, -1
        out.extend(data[pos:pos + size])
        pos += size
        if pos + 2 > data_len or data[pos:pos + 2] != b'\r\n':
            return None, -1
        pos += 2


def _parse_http_messages(data: bytes):
    results, i, data_len = [], 0, len(data)
    while i < data_len:
        m = _START_RE.search(data, i)
        if not m:
            break
        start = m.start(0) if m.group(0).startswith(b'\r\n') else m.start(0)
        headers_end = data.find(b'\r\n\r\n', start)
        if headers_end == -1:
            break
        header_block = data[start:headers_end]
        try:
            start_line, headers = _parse_headers_block(header_block)
        except:
            i = headers_end + 4
            continue

        is_request = header_block.split(b'\r\n', 1)[0].split(b' ', 1)[0].upper() in _REQUEST_METHODS
        body, message_end = b'', headers_end + 4

        te = headers.get('transfer-encoding', '')
        if te and 'chunked' in te.lower():
            decoded, endpos = _decode_chunked(data, headers_end + 4)
            if decoded is None:
                break
            body, message_end = decoded, endpos
        elif 'content-length' in headers:
            try:
                clen = int(headers['content-length'])
                body_start = headers_end + 4
                if body_start + clen > data_len:
                    break
                body = data[body_start:body_start + clen]
                message_end = body_start + clen
            except:
                next_msg = _START_RE.search(data, headers_end + 4)
                message_end = next_msg.start(0) if next_msg else data_len
                body = data[headers_end + 4:message_end]
        else:
            if not is_request:
                next_msg = _START_RE.search(data, headers_end + 4)
                message_end = next_msg.start(0) if next_msg else data_len
                body = data[headers_end + 4:message_end]

        results.append({
            'start_line': start_line,
            'headers': headers,
            'body': body,
            'raw': data[start:message_end],
            'is_request': is_request
        })
        i = message_end
    return results


def _decompress_chain(body: bytes, content_encoding_header: Optional[str]):
    if not content_encoding_header or not body:
        return body
    for enc in reversed([e.strip().lower() for e in content_encoding_header.split(',') if e.strip()]):
        try:
            if enc in ('gzip', 'x-gzip'):
                body = gzip.decompress(body)
            elif enc == 'deflate':
                try:
                    body = zlib.decompress(body)
                except:
                    body = zlib.decompress(body, -zlib.MAX_WBITS)
            elif enc == 'br' and _HAS_BROTLI:
                body = brotli.decompress(body)
        except Exception as e:
            logger.warning(f"Decompress error '{enc}': {e}")
            return body
    return body


def _extension_for_content_type(ct: Optional[str]):
    if not ct:
        return 'bin'
    main = ct.split(';', 1)[0].strip().lower()
    if main in ('text/html', 'application/xhtml+xml'):
        return 'html'
    if main in ('application/javascript', 'text/javascript'):
        return 'js'
    if main == 'text/css':
        return 'css'
    if main.startswith('image/'):
        subtype = main.split('/', 1)[1].split('+', 1)[0]
        return 'jpg' if subtype == 'jpeg' else subtype
    if main == 'application/json':
        return 'json'
    if main == 'text/plain':
        return 'txt'
    return 'bin'


def process_nextjs_html(body: bytes):
    try:
        try:
            html_text = body.decode('utf-8')
        except:
            html_text = body.decode('latin-1', errors='ignore')

        if _HAS_BS4:
            soup = BeautifulSoup(html_text, 'html.parser')
            for ns in soup.select('noscript[data-next-hide-fouc]'):
                ns.decompose()
            for el in soup.select('[data-next-hide-fouc]'):
                try:
                    del el['data-next-hide-fouc']
                except:
                    pass
            if soup.body:
                style = soup.body.get('style', '')
                forced = 'display:block !important; opacity:1 !important; visibility:visible !important;'
                if forced not in style:
                    soup.body['style'] = (style + ';' + forced).strip(';')
            return str(soup).encode('utf-8')
        return html_text.encode('utf-8')
    except Exception as e:
        logger.error(f"HTML processing error: {e}")
        return body


def _http_streams_from_pcap(pcap_path: str, http_ports=(80, 8080, 8000, 8888)):
    flow_segments = defaultdict(lambda: {'a2b': [], 'b2a': []})
    with open(pcap_path, 'rb') as f:
        pcap = dpkt.pcap.Reader(f)
        for ts, buf in pcap:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                ip = eth.data
                if isinstance(ip, dpkt.ip.IP):
                    src_ip, dst_ip = socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)
                elif isinstance(ip, dpkt.ip6.IP6):
                    src_ip, dst_ip = socket.inet_ntop(socket.AF_INET6, ip.src), socket.inet_ntop(socket.AF_INET6,
                                                                                                 ip.dst)
                else:
                    continue

                tcp = ip.data
                if not isinstance(tcp, dpkt.tcp.TCP):
                    continue
                if tcp.dport not in http_ports and tcp.sport not in http_ports:
                    continue
                data = bytes(tcp.data or b'')
                if not data:
                    continue

                endpoint_a, endpoint_b = _normalize_flow_key(src_ip, tcp.sport, dst_ip, tcp.dport)
                dirn = 'a2b' if (src_ip, tcp.sport) == endpoint_a else 'b2a'
                flow_segments[(endpoint_a, endpoint_b)][dirn].append(Segment(tcp.seq, ts, data))
            except:
                continue

    flows_out = {}
    for key, segs in flow_segments.items():
        a2b_data = reassemble_segments(segs['a2b'])
        b2a_data = reassemble_segments(segs['b2a'])
        flows_out[key] = (a2b_data, b2a_data)
    return flows_out


# ========== ИСПРАВЛЕННЫЕ ФУНКЦИИ ==========

def normalize_url(url: str) -> str:
    """Убирает query и fragment для поиска в маппинге"""
    parsed = urlparse(url)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, '', '', ''))


def build_url_mapping(requests, responses, base_host):
    """Расширенный маппинг с информацией о типе"""
    url_map = {}
    html_counter = 0
    resource_counters = defaultdict(int)

    for req, resp in zip(requests, responses):
        if not req or not resp:
            continue

        start_line = req.get('start_line', '')
        parts = start_line.split()
        if len(parts) < 2:
            continue

        path = parts[1]
        host = req.get('headers', {}).get('host', base_host)
        full_url = f"http://{host}{path}"
        normalized = normalize_url(full_url)

        resp_headers = resp.get('headers', {})
        content_type = resp_headers.get('content-type', '')
        ext = _extension_for_content_type(content_type)

        if ext == 'html':
            html_counter += 1
            local_path = f"page_{html_counter:03d}/index.html"
            page_dir = f"page_{html_counter:03d}"
            is_page = True
        else:
            if html_counter == 0:
                html_counter = 1
            page_dir = f"page_{html_counter:03d}"
            resource_counters[ext] += 1

            if ext in ('jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'ico'):
                local_path = f"{page_dir}/image_{resource_counters[ext]}.{ext}"
            elif ext == 'css':
                local_path = f"{page_dir}/style_{resource_counters[ext]}.css"
            elif ext == 'js':
                local_path = f"{page_dir}/script_{resource_counters[ext]}.js"
            else:
                local_path = f"{page_dir}/file_{resource_counters[ext]}.{ext}"
            is_page = False

        if normalized not in url_map:
            url_map[normalized] = {
                'local_path': local_path,
                'content_type': content_type,
                'is_page': is_page,
                'page_dir': page_dir,
                'original_urls': [full_url]
            }
        elif full_url not in url_map[normalized]['original_urls']:
            url_map[normalized]['original_urls'].append(full_url)

        logger.debug(f"Map: {normalized} -> {local_path}")

    return url_map


def _compute_relative_path(from_file: str, to_file: str) -> str:
    """
    ИСПРАВЛЕННОЕ вычисление относительного пути
    from_file: page_001/index.html
    to_file: page_001/image_1.jpg -> image_1.jpg
    to_file: page_002/style_1.css -> ../page_002/style_1.css
    """
    from_path = Path(from_file).parent  # page_001
    to_path = Path(to_file)
    
    try:
        # Пытаемся вычислить относительный путь
        rel_path = os.path.relpath(to_path, from_path)
        return rel_path.replace('\\', '/')  # Windows -> Unix paths
    except ValueError:
        # Если не получается (разные диски на Windows), возвращаем абсолютный
        return str(to_path).replace('\\', '/')


def _resolve_and_map_url(url: str, base_url: str, url_map: dict, current_file_path: str) -> Optional[str]:
    """
    ИСПРАВЛЕННАЯ функция резолва URL
    current_file_path: полный путь типа page_001/index.html
    """
    if not url or not url.strip():
        return None
    url = url.strip()
    
    # Игнорируем специальные протоколы
    if url.startswith(('#', 'javascript:', 'mailto:', 'tel:', 'data:', 'blob:')):
        return None

    # Абсолютный URL
    absolute_url = urljoin(base_url, url)
    normalized = normalize_url(absolute_url)

    if normalized in url_map:
        target_path = url_map[normalized]['local_path']
        
        # ИСПРАВЛЕНО: передаем полный путь файла, а не только директорию
        relative_path = _compute_relative_path(current_file_path, target_path)

        # Сохраняем query параметры
        parsed_original = urlparse(url)
        if parsed_original.query:
            relative_path = f"{relative_path}?{parsed_original.query}"
        
        # Сохраняем fragment (якорь)
        if parsed_original.fragment:
            relative_path = f"{relative_path}#{parsed_original.fragment}"

        logger.debug(f"Mapped: {url} -> {relative_path}")
        return relative_path

    logger.debug(f"NOT FOUND: {normalized}")
    return None


def replace_css_urls(css_content: bytes, base_url: str, url_map: dict, current_file_path: str) -> bytes:
    """
    НОВАЯ функция: замена url() в CSS
    Обрабатывает:
    - url('...')
    - url("...")
    - url(...)
    - @import url(...)
    - @import '...'
    """
    try:
        try:
            css_text = css_content.decode('utf-8')
        except:
            css_text = css_content.decode('latin-1', errors='ignore')

        # Паттерн для поиска всех url() в CSS
        # Ищет: url('...'), url("..."), url(...), @import '...', @import "..."
        url_pattern = re.compile(
            r'''
            (?:url\s*\(\s*['""]?|@import\s+['""])  # url( или @import с кавычками
            ([^'""()\s]+?)                          # захват URL
            ['""]?\s*\)                             # закрывающая скобка
            ''',
            re.VERBOSE | re.IGNORECASE
        )
        
        def replace_url(match):
            original_url = match.group(1)
            
            # Пропускаем data: URLs и абсолютные http(s):
            if original_url.startswith(('data:', 'http://', 'https://', '//')):
                return match.group(0)
            
            new_url = _resolve_and_map_url(original_url, base_url, url_map, current_file_path)
            
            if new_url:
                # Сохраняем формат оригинала (с кавычками или без)
                if match.group(0).startswith('@import'):
                    return f"@import '{new_url}'"
                else:
                    return f"url('{new_url}')"
            
            return match.group(0)

        # Заменяем все найденные URL
        modified_css = url_pattern.sub(replace_url, css_text)
        
        return modified_css.encode('utf-8')
        
    except Exception as e:
        logger.error(f"CSS URL replacement error: {e}")
        return css_content


def replace_links_to_local(html_content: bytes, url_map: dict, current_url: str, current_file_path: str) -> bytes:
    """
    ПОЛНОСТЬЮ ПЕРЕРАБОТАННАЯ замена ссылок в HTML
    Обрабатывает:
    - Все стандартные теги с URL
    - Inline стили
    - <style> блоки
    - Дополнительные атрибуты (poster, data, srcset и т.д.)
    """
    try:
        try:
            html_text = html_content.decode('utf-8')
        except:
            html_text = html_content.decode('latin-1', errors='ignore')

        if not _HAS_BS4:
            return html_text.encode('utf-8')

        soup = BeautifulSoup(html_text, 'html.parser')

        # === 1. СТАНДАРТНЫЕ ТЕГИ С ОДНИМ URL ===
        
        # Ссылки
        for tag in soup.find_all('a', href=True):
            new_url = _resolve_and_map_url(tag['href'], current_url, url_map, current_file_path)
            if new_url:
                tag['href'] = new_url

        # Изображения
        for tag in soup.find_all('img', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # CSS файлы
        for tag in soup.find_all('link', href=True):
            new_url = _resolve_and_map_url(tag['href'], current_url, url_map, current_file_path)
            if new_url:
                tag['href'] = new_url

        # JavaScript файлы
        for tag in soup.find_all('script', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # === 2. МУЛЬТИМЕДИА ТЕГИ ===
        
        # Video
        for tag in soup.find_all('video', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url
        
        # Audio
        for tag in soup.find_all('audio', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url
        
        # Source (внутри video/audio)
        for tag in soup.find_all('source', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url
        
        # Track (субтитры)
        for tag in soup.find_all('track', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # === 3. ДРУГИЕ ТЕГИ ===
        
        # Iframe
        for tag in soup.find_all('iframe', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url
        
        # Embed
        for tag in soup.find_all('embed', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url
        
        # Object
        for tag in soup.find_all('object', data=True):
            new_url = _resolve_and_map_url(tag['data'], current_url, url_map, current_file_path)
            if new_url:
                tag['data'] = new_url
        
        # Video poster
        for tag in soup.find_all('video', poster=True):
            new_url = _resolve_and_map_url(tag['poster'], current_url, url_map, current_file_path)
            if new_url:
                tag['poster'] = new_url
        
        # Form action
        for tag in soup.find_all('form', action=True):
            new_url = _resolve_and_map_url(tag['action'], current_url, url_map, current_file_path)
            if new_url:
                tag['action'] = new_url
        
        # Base href
        for tag in soup.find_all('base', href=True):
            new_url = _resolve_and_map_url(tag['href'], current_url, url_map, current_file_path)
            if new_url:
                tag['href'] = new_url

        # === 4. SRCSET (responsive images) ===
        for tag in soup.find_all('img', srcset=True):
            srcset = tag['srcset']
            new_srcset_parts = []
            
            # srcset format: "url1 1x, url2 2x" or "url1 100w, url2 200w"
            for part in srcset.split(','):
                part = part.strip()
                if not part:
                    continue
                
                # Разделяем URL и дескриптор (1x, 2x, 100w и т.д.)
                tokens = part.split()
                if tokens:
                    url = tokens[0]
                    descriptor = ' '.join(tokens[1:]) if len(tokens) > 1 else ''
                    
                    new_url = _resolve_and_map_url(url, current_url, url_map, current_file_path)
                    if new_url:
                        new_srcset_parts.append(f"{new_url} {descriptor}".strip())
                    else:
                        new_srcset_parts.append(part)
            
            if new_srcset_parts:
                tag['srcset'] = ', '.join(new_srcset_parts)

        # === 5. INLINE STYLES ===
        for tag in soup.find_all(style=True):
            style_content = tag['style']
            
            # Ищем url() в inline стилях
            url_pattern = re.compile(r'url\s*\(\s*[\'"]?([^\'"()]+)[\'"]?\s*\)', re.IGNORECASE)
            
            def replace_inline_url(match):
                original_url = match.group(1)
                if original_url.startswith(('data:', 'http://', 'https://')):
                    return match.group(0)
                
                new_url = _resolve_and_map_url(original_url, current_url, url_map, current_file_path)
                return f"url('{new_url}')" if new_url else match.group(0)
            
            modified_style = url_pattern.sub(replace_inline_url, style_content)
            tag['style'] = modified_style

        # === 6. <STYLE> БЛОКИ ===
        for style_tag in soup.find_all('style'):
            if style_tag.string:
                css_content = style_tag.string.encode('utf-8')
                modified_css = replace_css_urls(css_content, current_url, url_map, current_file_path)
                style_tag.string = modified_css.decode('utf-8')

        return str(soup).encode('utf-8')
        
    except Exception as e:
        logger.error(f"Link replacement error: {e}")
        return html_content


def extract_http_pages_from_pcap(pcap_path: str, output_dir: str, replace_links: bool = True):
    """ОБНОВЛЕННАЯ главная функция с обработкой CSS"""
    base = Path(output_dir)
    base.mkdir(parents=True, exist_ok=True)
    saved_pages = []

    logger.info("Сборка TCP потоков...")
    flows = _http_streams_from_pcap(pcap_path)
    logger.info(f"Найдено потоков: {len(flows)}")

    all_requests, all_responses, all_pairs = [], [], []

    for flow_idx, (flow_key, (a2b, b2a)) in enumerate(flows.items(), 1):
        logger.info(f"Поток {flow_idx}/{len(flows)}")

        requests = _parse_http_messages(a2b)
        responses = _parse_http_messages(b2a)

        for req, resp in zip(requests, responses):
            all_requests.append(req)
            all_responses.append(resp)

            try:
                headers = resp.get("headers", {})
                body = _decompress_chain(resp.get("body", b""), headers.get("content-encoding", ""))
                ext = _extension_for_content_type(headers.get("content-type", ""))

                all_pairs.append({
                    'req': req,
                    'resp': resp,
                    'body': body,
                    'ext': ext,
                    'content_type': headers.get("content-type", ""),
                    'headers': headers
                })
            except Exception as e:
                logger.error(f"Pair error: {e}")

    logger.info("Построение URL mapping...")
    base_host = all_requests[0].get('headers', {}).get('host', 'localhost') if all_requests else 'localhost'
    url_map = build_url_mapping(all_requests, all_responses, base_host)
    logger.info(f"URL mapping: {len(url_map)} записей")

    # Сохраняем маппинг
    with open(base / 'url_mapping.txt', 'w', encoding='utf-8') as f:
        f.write("URL -> Local Path Mapping\n" + "=" * 80 + "\n\n")
        for norm_url, info in sorted(url_map.items()):
            f.write(f"{norm_url}\n  -> {info['local_path']}\n  Type: {info['content_type']}\n\n")

    # Сохраняем ВСЕ ресурсы
    logger.info("Сохранение ресурсов...")
    for pair_data in all_pairs:
        try:
            req = pair_data['req']
            body = pair_data['body']
            ext = pair_data['ext']

            start_line = req.get('start_line', '')
            parts = start_line.split()
            if len(parts) < 2:
                continue

            path = parts[1]
            host = req.get('headers', {}).get('host', base_host)
            full_url = f"http://{host}{path}"
            normalized = normalize_url(full_url)

            if normalized not in url_map:
                continue

            url_info = url_map[normalized]
            local_path = url_info['local_path']
            page_dir = url_info['page_dir']

            (base / page_dir).mkdir(parents=True, exist_ok=True)
            file_path = base / local_path

            if ext == 'html':
                # Обработка HTML
                processed_html = process_nextjs_html(body)
                if replace_links:
                    processed_html = replace_links_to_local(
                        processed_html, 
                        url_map, 
                        full_url, 
                        local_path  # ИСПРАВЛЕНО: передаем полный путь файла
                    )
                with open(file_path, "wb") as f:
                    f.write(processed_html)
                saved_pages.append(file_path)
                logger.info(f"  HTML: {file_path}")

                # Metadata
                with open(base / page_dir / "metadata.txt", 'w', encoding='utf-8') as f:
                    f.write(f"URL: {full_url}\nNormalized: {normalized}\nDirectory: {page_dir}\n")
                    
            elif ext == 'css' and replace_links:
                # НОВОЕ: Обработка CSS с заменой url()
                processed_css = replace_css_urls(
                    body,
                    full_url,
                    url_map,
                    local_path  # ИСПРАВЛЕНО: передаем полный путь файла
                )
                with open(file_path, "wb") as f:
                    f.write(processed_css)
                logger.info(f"  CSS: {file_path}")
                
            else:
                # Остальные файлы без изменений
                with open(file_path, "wb") as f:
                    f.write(body)
                logger.info(f"  Ресурс: {file_path}")

        except Exception as e:
            logger.error(f"Save error: {e}")

    logger.info(f"\nСтраниц: {len(saved_pages)}, Всего ресурсов: {len(all_pairs)}")
    return saved_pages


if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description="HTTP из PCAP с ПОЛНОЙ заменой ссылок в HTML и CSS")
    parser.add_argument('pcap', help='Путь к pcap')
    parser.add_argument('-o', '--out', default='extracted_pages', help='Папка вывода')
    parser.add_argument('--no-replace-links', action='store_true', help='Без замены ссылок')
    args = parser.parse_args()

    pages = extract_http_pages_from_pcap(args.pcap, args.out, replace_links=not args.no_replace_links)
    print(f"\nИзвлечено {len(pages)} страниц в {args.out}")