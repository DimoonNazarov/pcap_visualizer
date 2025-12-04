import hashlib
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


# ========== НОВЫЕ ФУНКЦИИ ДЛЯ ДОМЕННЫХ ИМЕН ==========

def sanitize_domain_name(domain: str) -> str:
    """
    Очищает доменное имя для использования в качестве имени папки
    Убирает порты, заменяет недопустимые символы
    """
    # Убираем порт если есть
    if ':' in domain:
        domain = domain.split(':')[0]

    # Заменяем недопустимые символы для имен файлов
    # Windows: < > : " / \ | ? *
    # Оставляем только буквы, цифры, точки, дефисы
    sanitized = re.sub(r'[<>:"/\\|?*]', '_', domain)

    # Убираем trailing точки (Windows не любит)
    sanitized = sanitized.strip('.')

    return sanitized




def normalize_url(url: str) -> str:
    """Убирает query и fragment для поиска в маппинге"""
    parsed = urlparse(url)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, '', '', ''))


def generate_folder_name(url: str) -> str:
    """
    Генерирует короткое уникальное имя папки на основе хеша URL
    Например: http://school80.org/home -> a3f2e8b9
    """
    hash_object = hashlib.md5(url.encode('utf-8'))
    return hash_object.hexdigest()[:8]


# ПОЛНОСТЬЮ ЗАМЕНИТЕ функцию build_url_mapping:

def build_url_mapping(requests, responses, base_host):
    """
    Версия с хешированием URL для имен папок
    Каждая HTML-страница получает отдельную папку
    """
    url_map = {}
    folder_resource_counters = defaultdict(lambda: defaultdict(int))
    used_folders = {}  # {hash: normalized_url}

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

        domain = sanitize_domain_name(host)

        if ext == 'html':
            # Каждая HTML-страница в отдельной папке на основе хеша URL
            folder_name = generate_folder_name(normalized)

            # Проверка коллизий (крайне маловероятно)
            if folder_name in used_folders and used_folders[folder_name] != normalized:
                counter = 1
                while f"{folder_name}_{counter}" in used_folders:
                    counter += 1
                folder_name = f"{folder_name}_{counter}"

            used_folders[folder_name] = normalized
            page_dir = folder_name
            local_path = f"{folder_name}/index.html"
            is_page = True

        else:
            # Ресурсы: пытаемся определить к какой HTML-странице они относятся
            # Простое решение: используем хеш домена + путь для общих ресурсов
            # Или можно использовать хеш самого ресурса

            # Вариант 1: Папка по домену (все ресурсы домена в одной папке)
            folder_name = generate_folder_name(f"http://{host}")

            if folder_name not in used_folders:
                used_folders[folder_name] = f"http://{host}"

            page_dir = folder_name

            # Счетчики ресурсов по типам в каждой папке
            folder_resource_counters[folder_name][ext] += 1
            res_num = folder_resource_counters[folder_name][ext]

            if ext in ('jpg', 'jpeg', 'png', 'gif', 'webp', 'svg', 'ico'):
                local_path = f"{page_dir}/image_{res_num}.{ext}"
            elif ext == 'css':
                local_path = f"{page_dir}/style_{res_num}.css"
            elif ext == 'js':
                local_path = f"{page_dir}/script_{res_num}.js"
            else:
                local_path = f"{page_dir}/file_{res_num}.{ext}"

            is_page = False

        if normalized not in url_map:
            url_map[normalized] = {
                'local_path': local_path,
                'content_type': content_type,
                'is_page': is_page,
                'page_dir': page_dir,
                'domain': domain,
                'original_urls': [full_url],
                'folder_hash': folder_name
            }
        elif full_url not in url_map[normalized]['original_urls']:
            url_map[normalized]['original_urls'].append(full_url)

        logger.debug(f"Map: {normalized} -> {local_path} (folder: {folder_name})")

    return url_map

def _compute_relative_path(from_file: str, to_file: str) -> str:
    """
    Вычисление относительного пути
    from_file: example.com/index.html
    to_file: example.com/image_1.jpg -> image_1.jpg
    to_file: cdn.example.com/style_1.css -> ../cdn.example.com/style_1.css
    """
    from_path = Path(from_file).parent
    to_path = Path(to_file)

    try:
        rel_path = os.path.relpath(to_path, from_path)
        return rel_path.replace('\\', '/')
    except ValueError:
        return str(to_path).replace('\\', '/')


def _resolve_and_map_url(url: str, base_url: str, url_map: dict, current_file_path: str) -> Optional[str]:
    """Резолв URL с учетом доменных папок"""
    if not url or not url.strip():
        return None
    url = url.strip()

    if url.startswith(('#', 'javascript:', 'mailto:', 'tel:', 'data:', 'blob:')):
        return None

    absolute_url = urljoin(base_url, url)
    normalized = normalize_url(absolute_url)

    if normalized in url_map:
        target_path = url_map[normalized]['local_path']
        relative_path = _compute_relative_path(current_file_path, target_path)

        parsed_original = urlparse(url)
        if parsed_original.query:
            relative_path = f"{relative_path}?{parsed_original.query}"

        if parsed_original.fragment:
            relative_path = f"{relative_path}#{parsed_original.fragment}"

        logger.debug(f"Mapped: {url} -> {relative_path}")
        return relative_path

    logger.debug(f"NOT FOUND: {normalized}")
    return None


def replace_css_urls(css_content: bytes, base_url: str, url_map: dict, current_file_path: str) -> bytes:
    """Замена url() в CSS"""
    try:
        try:
            css_text = css_content.decode('utf-8')
        except:
            css_text = css_content.decode('latin-1', errors='ignore')

        url_pattern = re.compile(
            r'''
            (?:url\s*\(\s*['""]?|@import\s+['""])
            ([^'""()\s]+?)
            ['""]?\s*\)
            ''',
            re.VERBOSE | re.IGNORECASE
        )

        def replace_url(match):
            original_url = match.group(1)

            if original_url.startswith(('data:', 'http://', 'https://', '//')):
                return match.group(0)

            new_url = _resolve_and_map_url(original_url, base_url, url_map, current_file_path)

            if new_url:
                if match.group(0).startswith('@import'):
                    return f"@import '{new_url}'"
                else:
                    return f"url('{new_url}')"

            return match.group(0)

        modified_css = url_pattern.sub(replace_url, css_text)
        return modified_css.encode('utf-8')

    except Exception as e:
        logger.error(f"CSS URL replacement error: {e}")
        return css_content


def generate_predictable_link(url: str, base_url: str, current_file_path: str) -> str:
    """
    Генерирует предсказуемую локальную ссылку для URL, которого нет в маппинге
    """
    absolute_url = urljoin(base_url, url)
    normalized = normalize_url(absolute_url)

    # Генерируем хеш для этого URL
    folder_name = generate_folder_name(normalized)
    target_path = f"{folder_name}/index.html"

    # Вычисляем относительный путь
    relative_path = _compute_relative_path(current_file_path, target_path)

    # Добавляем query и fragment если были
    parsed_original = urlparse(url)
    if parsed_original.query:
        relative_path = f"{relative_path}?{parsed_original.query}"
    if parsed_original.fragment:
        relative_path = f"{relative_path}#{parsed_original.fragment}"

    return relative_path


def replace_links_to_local(html_content: bytes, url_map: dict, current_url: str, current_file_path: str) -> bytes:
    """Замена ссылок в HTML"""
    try:
        try:
            html_text = html_content.decode('utf-8')
        except:
            html_text = html_content.decode('latin-1', errors='ignore')

        if not _HAS_BS4:
            return html_text.encode('utf-8')

        soup = BeautifulSoup(html_text, 'html.parser')

        # Получаем домен текущей страницы для проверки внутренних ссылок
        current_parsed = urlparse(current_url)
        current_domain = current_parsed.netloc

        # Ссылки <a href="...">
        for tag in soup.find_all('a', href=True):
            href = tag['href']

            # Пропускаем якоря, mailto, tel, javascript и т.д.
            if href.startswith(('#', 'javascript:', 'mailto:', 'tel:', 'data:', 'blob:')):
                continue

            # Резолвим URL в абсолютный
            absolute_href = urljoin(current_url, href)
            parsed_href = urlparse(absolute_href)

            # Проверяем, что это внутренняя ссылка (тот же домен)
            if parsed_href.netloc == current_domain or parsed_href.netloc == '':
                # Сначала пытаемся найти в маппинге
                new_url = _resolve_and_map_url(href, current_url, url_map, current_file_path)

                if new_url:
                    tag['href'] = new_url
                    logger.debug(f"Replaced (mapped): {href} -> {new_url}")
                else:
                    # Если не нашли в маппинге, генерируем предсказуемую ссылку
                    new_url = generate_predictable_link(href, current_url, current_file_path)
                    tag['href'] = new_url
                    logger.debug(f"Replaced (generated): {href} -> {new_url}")
            else:
                # Внешние ссылки оставляем как есть
                logger.debug(f"External link kept: {href}")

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

        # Source
        for tag in soup.find_all('source', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # Track
        for tag in soup.find_all('track', src=True):
            new_url = _resolve_and_map_url(tag['src'], current_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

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

        # SRCSET
        for tag in soup.find_all('img', srcset=True):
            srcset = tag['srcset']
            new_srcset_parts = []

            for part in srcset.split(','):
                part = part.strip()
                if not part:
                    continue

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

        # Inline styles
        for tag in soup.find_all(style=True):
            style_content = tag['style']
            url_pattern = re.compile(r'url\s*\(\s*[\'"]?([^\'"()]+)[\'"]?\s*\)', re.IGNORECASE)

            def replace_inline_url(match):
                original_url = match.group(1)
                if original_url.startswith(('data:', 'http://', 'https://')):
                    return match.group(0)

                new_url = _resolve_and_map_url(original_url, current_url, url_map, current_file_path)
                return f"url('{new_url}')" if new_url else match.group(0)

            modified_style = url_pattern.sub(replace_inline_url, style_content)
            tag['style'] = modified_style

        # <style> блоки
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
    """Главная функция с доменными именами папок"""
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

    logger.info("Построение URL mapping с доменными именами...")
    base_host = all_requests[0].get('headers', {}).get('host', 'localhost') if all_requests else 'localhost'
    url_map = build_url_mapping(all_requests, all_responses, base_host)
    logger.info(f"URL mapping: {len(url_map)} записей")

    # Сохраняем маппинг
    with open(base / 'url_mapping.txt', 'w', encoding='utf-8') as f:
        f.write("URL -> Local Path Mapping (Domain-based)\n" + "=" * 80 + "\n\n")
        for norm_url, info in sorted(url_map.items()):
            f.write(
                f"{norm_url}\n  -> {info['local_path']}\n  Domain: {info['domain']}\n  Type: {info['content_type']}\n\n")

    # Сохраняем ресурсы
    logger.info("Сохранение ресурсов в доменные папки...")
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
                processed_html = process_nextjs_html(body)
                if replace_links:
                    processed_html = replace_links_to_local(
                        processed_html,
                        url_map,
                        full_url,
                        local_path
                    )
                with open(file_path, "wb") as f:
                    f.write(processed_html)
                saved_pages.append(file_path)
                logger.info(f"  HTML: {file_path}")

                # Metadata с информацией об оригинальном URL
                with open(base / page_dir / "page_info.txt", 'w', encoding='utf-8') as f:
                    f.write(f"Original URL: {full_url}\n")
                    f.write(f"Normalized: {normalized}\n")
                    f.write(f"Domain: {url_info['domain']}\n")
                    f.write(f"Folder Hash: {url_info['folder_hash']}\n")
                    f.write(f"Path: {urlparse(full_url).path}\n")

            elif ext == 'css' and replace_links:
                processed_css = replace_css_urls(
                    body,
                    full_url,
                    url_map,
                    local_path
                )
                with open(file_path, "wb") as f:
                    f.write(processed_css)
                logger.info(f"  CSS: {file_path}")

            else:
                with open(file_path, "wb") as f:
                    f.write(body)
                logger.info(f"  Ресурс: {file_path}")

        except Exception as e:
            logger.error(f"Save error: {e}")

    logger.info(f"\nСтраниц: {len(saved_pages)}, Всего ресурсов: {len(all_pairs)}")
    logger.info(f"Структура: папки названы по доменам (например, {base_host}/)")
    return saved_pages


if __name__ == '__main__':
    import argparse

    parser = argparse.ArgumentParser(description="HTTP из PCAP с доменными именами папок")
    parser.add_argument('pcap', help='Путь к pcap')
    parser.add_argument('-o', '--out', default='extracted_pages', help='Папка вывода')
    parser.add_argument('--no-replace-links', action='store_true', help='Без замены ссылок')
    args = parser.parse_args()

    pages = extract_http_pages_from_pcap(args.pcap, args.out, replace_links=not args.no_replace_links)
    print(f"\nИзвлечено {len(pages)} страниц в {args.out}")
    print("Папки названы по доменным именам")