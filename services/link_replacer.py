"""
Общий модуль для замены ссылок в HTML и CSS файлах
Используется как для HTTP, так и для HTTPS трафика
"""
import re
import logging
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import urlparse, urljoin

logger = logging.getLogger(__name__)

try:
    from bs4 import BeautifulSoup
    _HAS_BS4 = True
except ImportError:
    _HAS_BS4 = False
    logger.warning("BeautifulSoup not available, link replacement will be limited")


def normalize_url(url: str) -> str:
    """Убирает query и fragment для поиска в маппинге"""
    from urllib.parse import urlparse, urlunparse
    parsed = urlparse(url)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, '', '', ''))


def compute_relative_path(from_file: str, to_file: str) -> str:
    """
    Вычисление относительного пути
    from_file: example.com/index.html
    to_file: example.com/image_1.jpg -> image_1.jpg
    to_file: cdn.example.com/style_1.css -> ../cdn.example.com/style_1.css
    """
    import os
    from_path = Path(from_file).parent
    to_path = Path(to_file)

    try:
        rel_path = os.path.relpath(to_path, from_path)
        return rel_path.replace('\\', '/')
    except ValueError:
        return str(to_path).replace('\\', '/')


def resolve_and_map_url(
    url: str,
    base_url: str,
    url_map: Dict[str, Dict],
    current_file_path: str,
    keep_internal_links: bool = True
) -> Optional[str]:
    """
    Резолв URL с учетом маппинга

    Args:
        url: URL для резолва
        base_url: Базовый URL страницы
        url_map: Словарь маппинга URL -> локальный путь
        current_file_path: Текущий файл (для вычисления относительного пути)
        keep_internal_links: Если True, конвертирует внутренние ссылки в относительные пути
                            даже если страницы нет в архиве (для веб-архива)

    Returns:
        Локальный относительный путь или None если URL внешний
    """
    if not url or not url.strip():
        return None
    url = url.strip()

    # Пропускаем специальные схемы
    if url.startswith(('#', 'javascript:', 'mailto:', 'tel:', 'data:', 'blob:')):
        return None

    # Резолвим относительный URL
    absolute_url = urljoin(base_url, url)
    normalized = normalize_url(absolute_url)

    # Проверяем маппинг
    if normalized in url_map:
        target_path = url_map[normalized]['local_path']
        relative_path = compute_relative_path(current_file_path, target_path)

        # Сохраняем query и fragment
        parsed_original = urlparse(url)
        if parsed_original.query:
            relative_path = f"{relative_path}?{parsed_original.query}"
        if parsed_original.fragment:
            relative_path = f"{relative_path}#{parsed_original.fragment}"

        logger.debug(f"Mapped: {url} -> {relative_path}")
        return relative_path

    # Если включен режим веб-архива, конвертируем внутренние ссылки
    if keep_internal_links:
        parsed_url = urlparse(absolute_url)
        parsed_base = urlparse(base_url)

        # Проверяем, это ссылка на тот же домен?
        if parsed_url.netloc == parsed_base.netloc:
            # Конвертируем в относительный путь, сохраняя структуру URL
            # Например: /news/article.html -> просто оставляем как есть (относительный путь)
            path = parsed_url.path

            # Убираем начальный слеш для относительности
            if path.startswith('/'):
                path = path[1:]

            # Сохраняем query и fragment
            if parsed_url.query:
                path = f"{path}?{parsed_url.query}"
            if parsed_url.fragment:
                path = f"{path}#{parsed_url.fragment}"

            logger.debug(f"Internal link (not in archive): {url} -> {path}")
            return path

    logger.debug(f"External link, skipping: {normalized}")
    return None


def replace_css_urls(
    css_content: bytes,
    base_url: str,
    url_map: Dict[str, Dict],
    current_file_path: str
) -> bytes:
    """
    Замена url() в CSS

    Args:
        css_content: Содержимое CSS файла
        base_url: Базовый URL для резолва относительных путей
        url_map: Словарь маппинга URL -> локальный путь
        current_file_path: Путь к текущему CSS файлу

    Returns:
        Модифицированное содержимое CSS
    """
    try:
        try:
            css_text = css_content.decode('utf-8')
        except UnicodeDecodeError:
            css_text = css_content.decode('latin-1', errors='ignore')

        # Паттерн для url() и @import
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

            # Пропускаем абсолютные URL и data URI
            if original_url.startswith(('data:', 'http://', 'https://', '//')):
                return match.group(0)

            new_url = resolve_and_map_url(original_url, base_url, url_map, current_file_path)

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


def replace_links_in_html(
    html_content: bytes,
    base_url: str,
    url_map: Dict[str, Dict],
    current_file_path: str
) -> bytes:
    """
    Универсальная функция для замены всех ссылок в HTML

    Заменяет:
    - <a href>
    - <img src> и <img srcset>
    - <link href> (CSS)
    - <script src>
    - <video>, <audio>, <source>, <track> src
    - <iframe>, <embed> src
    - <object data>
    - <video poster>
    - <form action>
    - <base href>
    - Inline стили (style="...")
    - <style> блоки

    Args:
        html_content: Содержимое HTML файла
        base_url: Базовый URL страницы
        url_map: Словарь маппинга URL -> локальный путь
        current_file_path: Путь к текущему HTML файлу

    Returns:
        Модифицированное содержимое HTML
    """
    try:
        try:
            html_text = html_content.decode('utf-8')
        except UnicodeDecodeError:
            html_text = html_content.decode('latin-1', errors='ignore')

        if not _HAS_BS4:
            logger.warning("BeautifulSoup not available, returning original HTML")
            return html_text.encode('utf-8')

        soup = BeautifulSoup(html_text, 'html.parser')

        # 1. Гиперссылки <a href>
        for tag in soup.find_all('a', href=True):
            new_url = resolve_and_map_url(tag['href'], base_url, url_map, current_file_path)
            if new_url:
                tag['href'] = new_url

        # 2. Изображения <img src>
        for tag in soup.find_all('img', src=True):
            new_url = resolve_and_map_url(tag['src'], base_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # 3. CSS файлы <link href>
        for tag in soup.find_all('link', href=True):
            new_url = resolve_and_map_url(tag['href'], base_url, url_map, current_file_path)
            if new_url:
                tag['href'] = new_url

        # 4. JavaScript файлы <script src>
        for tag in soup.find_all('script', src=True):
            new_url = resolve_and_map_url(tag['src'], base_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # 5. Video <video src>
        for tag in soup.find_all('video', src=True):
            new_url = resolve_and_map_url(tag['src'], base_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # 6. Audio <audio src>
        for tag in soup.find_all('audio', src=True):
            new_url = resolve_and_map_url(tag['src'], base_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # 7. Source <source src>
        for tag in soup.find_all('source', src=True):
            new_url = resolve_and_map_url(tag['src'], base_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # 8. Track <track src>
        for tag in soup.find_all('track', src=True):
            new_url = resolve_and_map_url(tag['src'], base_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # 9. Iframe <iframe src>
        for tag in soup.find_all('iframe', src=True):
            new_url = resolve_and_map_url(tag['src'], base_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # 10. Embed <embed src>
        for tag in soup.find_all('embed', src=True):
            new_url = resolve_and_map_url(tag['src'], base_url, url_map, current_file_path)
            if new_url:
                tag['src'] = new_url

        # 11. Object <object data>
        for tag in soup.find_all('object', data=True):
            new_url = resolve_and_map_url(tag['data'], base_url, url_map, current_file_path)
            if new_url:
                tag['data'] = new_url

        # 12. Video poster <video poster>
        for tag in soup.find_all('video', poster=True):
            new_url = resolve_and_map_url(tag['poster'], base_url, url_map, current_file_path)
            if new_url:
                tag['poster'] = new_url

        # 13. Form action <form action>
        for tag in soup.find_all('form', action=True):
            new_url = resolve_and_map_url(tag['action'], base_url, url_map, current_file_path)
            if new_url:
                tag['action'] = new_url

        # 14. Base href <base href>
        for tag in soup.find_all('base', href=True):
            new_url = resolve_and_map_url(tag['href'], base_url, url_map, current_file_path)
            if new_url:
                tag['href'] = new_url

        # 15. SRCSET <img srcset>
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

                    new_url = resolve_and_map_url(url, base_url, url_map, current_file_path)
                    if new_url:
                        new_srcset_parts.append(f"{new_url} {descriptor}".strip())
                    else:
                        new_srcset_parts.append(part)

            if new_srcset_parts:
                tag['srcset'] = ', '.join(new_srcset_parts)

        # 16. Inline styles (style="...")
        for tag in soup.find_all(style=True):
            style_content = tag['style']
            url_pattern = re.compile(r'url\s*\(\s*[\'"]?([^\'"()]+)[\'"]?\s*\)', re.IGNORECASE)

            def replace_inline_url(match):
                original_url = match.group(1)
                if original_url.startswith(('data:', 'http://', 'https://')):
                    return match.group(0)

                new_url = resolve_and_map_url(original_url, base_url, url_map, current_file_path)
                return f"url('{new_url}')" if new_url else match.group(0)

            modified_style = url_pattern.sub(replace_inline_url, style_content)
            tag['style'] = modified_style

        # 17. <style> блоки
        for style_tag in soup.find_all('style'):
            if style_tag.string:
                css_content = style_tag.string.encode('utf-8')
                modified_css = replace_css_urls(css_content, base_url, url_map, current_file_path)
                style_tag.string = modified_css.decode('utf-8')

        return str(soup).encode('utf-8')

    except Exception as e:
        logger.error(f"Link replacement error: {e}")
        return html_content


def build_simple_url_map_from_files(
    files_mapping: Dict[str, str],
    base_domain: str
) -> Dict[str, Dict]:
    """
    Создает простой URL маппинг из словаря файлов
    Используется для HTTPS где tshark экспортирует файлы напрямую

    Args:
        files_mapping: Словарь {оригинальное_имя_файла: локальный_путь}
        base_domain: Базовый домен для построения URL

    Returns:
        Словарь маппинга в формате {normalized_url: {local_path, ...}}
    """
    from urllib.parse import unquote

    url_map = {}

    for original_name, local_path in files_mapping.items():
        try:
            # Декодируем URL-encoded имя
            decoded_name = unquote(original_name)

            # Пытаемся извлечь путь из имени файла
            # Формат tshark: host%2fpath или host/path
            if '%2f' in decoded_name or '/' in decoded_name:
                parts = decoded_name.replace('%2f', '/').split('/')
                if len(parts) >= 2:
                    # Первая часть - домен, остальное - путь
                    domain = parts[0]
                    path = '/' + '/'.join(parts[1:])
                else:
                    domain = base_domain
                    path = '/' + decoded_name
            else:
                domain = base_domain
                path = '/' + decoded_name

            # Строим нормализованный URL
            normalized_url = f"http://{domain}{path}"
            normalized_url = normalize_url(normalized_url)

            url_map[normalized_url] = {
                'local_path': local_path,
                'original_name': original_name
            }

        except Exception as e:
            logger.warning(f"Failed to map file {original_name}: {e}")
            continue

    return url_map
