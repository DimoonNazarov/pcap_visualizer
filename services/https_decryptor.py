"""
Модуль для расшифровки HTTPS трафика из PCAP с использованием SSL keylog файла
Использует pyshark для декодирования TLS трафика
"""
import logging
from pathlib import Path
from typing import List, Optional
import subprocess
from services.extractor3 import extract_http_pages_from_pcap

       # Второй проход: обрабатываем каждый домен
import shutil
from urllib.parse import unquote

logger = logging.getLogger(__name__)


def check_tshark_available() -> bool:
    """Проверяет, установлен ли tshark в системе"""
    try:
        result = subprocess.run(
            ['tshark', '--version'],
            capture_output=True,
            text=True,
            timeout=5
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def validate_keylog_file(keylog_path: str) -> bool:
    """
    Проверяет валидность SSL keylog файла

    Keylog файл должен быть в формате NSS Key Log:
    CLIENT_RANDOM <random_hex> <master_secret_hex>

    Returns:
        True если файл валиден и содержит хотя бы один ключ
        False если файл пустой или невалидный
    """
    try:
        with open(keylog_path, 'r', encoding='utf-8') as f:
            valid_lines = 0
            for line in f:
                line = line.strip()
                # Пропускаем пустые строки и комментарии
                if not line or line.startswith('#'):
                    continue

                parts = line.split()
                # Проверяем формат: TYPE RANDOM SECRET
                if len(parts) >= 3 and parts[0] in [
                    'CLIENT_RANDOM',
                    'CLIENT_HANDSHAKE_TRAFFIC_SECRET',
                    'SERVER_HANDSHAKE_TRAFFIC_SECRET',
                    'CLIENT_TRAFFIC_SECRET_0',
                    'SERVER_TRAFFIC_SECRET_0',
                    'EXPORTER_SECRET',
                    'CLIENT_EARLY_TRAFFIC_SECRET'
                ]:
                    # Проверяем что это hex значения
                    try:
                        bytes.fromhex(parts[1])
                        bytes.fromhex(parts[2])
                        valid_lines += 1
                    except ValueError:
                        pass

            logger.info(f"Keylog file validation: {valid_lines} valid key entries found")
            return valid_lines > 0

    except Exception as e:
        logger.error(f"Error validating keylog file: {e}")
        return False


def extract_https_pages_from_pcap(
    pcap_path: str,
    output_dir: str,
    keylog_path: str
) -> List[str]:
    """
    Извлекает HTTPS страницы из PCAP используя SSL keylog файл

    ВАЖНО: Эта функция использует tshark напрямую для более надёжной работы

    Args:
        pcap_path: Путь к PCAP файлу
        output_dir: Директория для сохранения извлечённых страниц
        keylog_path: Путь к SSL keylog файлу

    Returns:
        Список имён директорий с извлечёнными HTTPS страницами

    Raises:
        RuntimeError: Если tshark не доступен
    """
    if not check_tshark_available():
        raise RuntimeError(
            "tshark is required for HTTPS decryption. "
            "Install it with: sudo apt-get install tshark (Linux) "
            "or brew install wireshark (macOS)"
        )

    # Проверяем валидность keylog
    if not validate_keylog_file(keylog_path):
        logger.warning("Invalid or empty keylog file, skipping HTTPS extraction")
        return []

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    extracted_pages = []

    try:
        # Используем tshark напрямую для экспорта HTTP объектов
        # Это более надёжно, чем pyshark для извлечения данных

        logger.info("Using tshark to decrypt and extract HTTPS traffic...")

        # Создаём временную директорию для экспорта объектов
        import tempfile
        with tempfile.TemporaryDirectory() as temp_export_dir:
            # Экспортируем HTTP объекты с расшифровкой TLS
            cmd = [
                'tshark',
                '-r', pcap_path,
                '-o', f'tls.keylog_file:{keylog_path}',
                '--export-objects', f'http,{temp_export_dir}',
                '-q'  # Quiet mode
            ]

            logger.info(f"Running: {' '.join(cmd)}")
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=300  # 5 минут максимум
            )

            if result.returncode != 0:
                logger.error(f"tshark error: {result.stderr}")
                return []

            # Проверяем экспортированные файлы
            temp_path = Path(temp_export_dir)
            exported_files = list(temp_path.glob('*'))

            logger.info(f"tshark exported {len(exported_files)} HTTP objects")

            # Извлекаем информацию о доменах из PCAP
            # Используем tshark для получения HTTP Host заголовков
            cmd_hosts = [
                'tshark',
                '-r', pcap_path,
                '-o', f'tls.keylog_file:{keylog_path}',
                '-Y', 'http.request',
                '-T', 'fields',
                '-e', 'http.host',
                '-e', 'http.request.uri',
                '-e', 'frame.number'
            ]

            result_hosts = subprocess.run(
                cmd_hosts,
                capture_output=True,
                text=True,
                timeout=60
            )

            # Создаём маппинг frame.number -> (host, uri)
            frame_to_host = {}
            if result_hosts.returncode == 0 and result_hosts.stdout:
                for line in result_hosts.stdout.strip().split('\n'):
                    parts = line.split('\t')
                    if len(parts) >= 3:
                        host = parts[0].strip()
                        uri = parts[1].strip()
                        frame = parts[2].strip()
                        if host and frame:
                            frame_to_host[frame] = (host, uri)

            logger.info(f"Found {len(frame_to_host)} HTTP requests with hosts")

            # Сначала группируем файлы по доменам
            # Структура: {domain: {'html': [], 'resources': []}}
            domain_files = {}
            domain_counts = {}  # Счётчик для одинаковых доменов

            # Первый проход: классифицируем все файлы
            for exported_file in exported_files:
                try:
                    file_name = exported_file.name

                    # Определяем тип контента
                    with open(exported_file, 'rb') as f:
                        header = f.read(512)

                    is_html = b'<html' in header.lower() or b'<!doctype html' in header.lower()

                    # Извлекаем домен
                    domain = None

                    # Попытка 1: из имени файла
                    if '%2f' in file_name or '/' in file_name:
                        domain_part = file_name.split('%2f')[0].split('/')[0]
                        if domain_part and '.' in domain_part:
                            domain = domain_part

                    # Попытка 2: из маппинга tshark
                    if not domain:
                        import re
                        frame_match = re.search(r'\((\d+)\)', file_name)
                        if frame_match:
                            frame_num = frame_match.group(1)
                            if frame_num in frame_to_host:
                                host, uri = frame_to_host[frame_num]
                                domain = host

                    if not domain:
                        domain = "unknown_domain"

                    # Очистка доменного имени
                    import re
                    domain = re.sub(r'[^\w\.-]', '_', domain)

                    # Инициализация структуры для домена
                    if domain not in domain_files:
                        domain_files[domain] = {'html': [], 'resources': []}

                    # Классифицируем файл
                    if is_html:
                        domain_files[domain]['html'].append(exported_file)
                    else:
                        domain_files[domain]['resources'].append(exported_file)

                except Exception as e:
                    logger.warning(f"Error classifying file {exported_file}: {e}")
                    continue

            logger.info(f"Classified files into {len(domain_files)} domains")

     

            for domain, file_groups in domain_files.items():
                html_files = file_groups['html']
                resource_files = file_groups['resources']

                logger.info(f"Processing domain {domain}: {len(html_files)} HTML, {len(resource_files)} resources")

                # Обрабатываем каждую HTML страницу этого домена
                for html_idx, html_file in enumerate(html_files, 1):
                    try:
                        # Создаём уникальную директорию для страницы
                        if domain in domain_counts:
                            domain_counts[domain] += 1
                        else:
                            domain_counts[domain] = 1

                        page_dir = f"{domain}_{domain_counts[domain]:03d}"
                        page_path = output_path / page_dir
                        page_path.mkdir(exist_ok=True)

                        # Копируем HTML файл
                        html_dest = page_path / "index.html"
                        shutil.copy2(html_file, html_dest)

                        # Копируем все ресурсы этого домена в директорию страницы
                        assets_dir = page_path / "assets"
                        assets_dir.mkdir(exist_ok=True)

                        resource_mapping = {}  # Маппинг старое_имя -> новое_имя

                        for resource_file in resource_files:
                            try:
                                # Генерируем понятное имя для ресурса
                                original_name = resource_file.name
                                # Декодируем URL-encoded имя
                                decoded_name = unquote(original_name)

                                # Определяем расширение
                                if '.' in decoded_name:
                                    ext = decoded_name.rsplit('.', 1)[-1][:10]  # Ограничиваем длину расширения
                                else:
                                    ext = 'bin'

                                # Создаём уникальное имя
                                resource_dest_name = f"resource_{len(resource_mapping)+1:03d}.{ext}"
                                resource_dest = assets_dir / resource_dest_name

                                shutil.copy2(resource_file, resource_dest)
                                resource_mapping[original_name] = f"assets/{resource_dest_name}"

                                logger.debug(f"  Copied resource: {original_name} -> {resource_dest_name}")

                            except Exception as e:
                                logger.warning(f"  Failed to copy resource {resource_file.name}: {e}")
                                continue

                        logger.info(f"  Copied {len(resource_mapping)} resources to {page_dir}")

                        # Заменяем ссылки в HTML на локальные пути
                        try:
                            from bs4 import BeautifulSoup
                            from urllib.parse import urlparse

                            with open(html_dest, 'rb') as f:
                                html_content = f.read()

                            soup = BeautifulSoup(html_content, 'html.parser')

                            # Счётчик замен
                            replacements = 0

                            # Заменяем src атрибуты (img, script, iframe, etc.)
                            for tag in soup.find_all(src=True):
                                original_src = tag['src']

                                # Пытаемся найти соответствующий ресурс
                                # Проверяем по имени файла из URL
                                if original_src:
                                    # Извлекаем имя файла из URL
                                    parsed = urlparse(original_src)
                                    filename = parsed.path.split('/')[-1] if parsed.path else ''

                                    # Ищем в маппинге
                                    for orig_name, local_path in resource_mapping.items():
                                        if filename and filename in orig_name:
                                            tag['src'] = local_path
                                            replacements += 1
                                            break

                            # Заменяем href атрибуты (link для CSS, a для ссылок)
                            for tag in soup.find_all(href=True):
                                original_href = tag['href']

                                # Обрабатываем только CSS и ресурсы, не ссылки на другие страницы
                                if tag.name == 'link':
                                    parsed = urlparse(original_href)
                                    filename = parsed.path.split('/')[-1] if parsed.path else ''

                                    for orig_name, local_path in resource_mapping.items():
                                        if filename and filename in orig_name:
                                            tag['href'] = local_path
                                            replacements += 1
                                            break

                            # Сохраняем изменённый HTML
                            with open(html_dest, 'wb') as f:
                                f.write(soup.encode('utf-8'))

                            logger.info(f"  Replaced {replacements} resource links in HTML")

                        except ImportError:
                            logger.warning("BeautifulSoup not available, skipping link replacement")
                        except Exception as e:
                            logger.warning(f"Failed to replace links in HTML: {e}")

                        # Сохраняем metadata
                        metadata_file = page_path / "metadata.txt"
                        with open(metadata_file, 'w', encoding='utf-8') as f:
                            f.write(f"Protocol: HTTPS\n")
                            f.write(f"Domain: {domain}\n")
                            f.write(f"Source file: {html_file.name}\n")
                            f.write(f"Resources: {len(resource_mapping)}\n")

                            # Добавляем URL если нашли
                            for frame, (host, uri) in frame_to_host.items():
                                if host == domain:
                                    f.write(f"URL: https://{host}{uri}\n")
                                    break

                        extracted_pages.append(page_dir)
                        logger.info(f"Extracted HTTPS page: {page_dir} from {html_file.name}")

                    except Exception as e:
                        logger.warning(f"Error processing HTML file {html_file}: {e}")
                        continue

        logger.info(f"Successfully extracted {len(extracted_pages)} HTTPS pages")

    except subprocess.TimeoutExpired:
        logger.error("tshark timeout while processing PCAP")
        raise
    except Exception as e:
        logger.error(f"Error extracting HTTPS pages: {e}")
        raise

    return extracted_pages


def extract_http_and_https_from_pcap(
    pcap_path: str,
    output_dir: str,
    keylog_path: Optional[str] = None
) -> List[str]:
    """
    Универсальная функция для извлечения HTTP и HTTPS страниц

    Логика работы:
    1. Если keylog_path=None → извлекается только HTTP
    2. Если keylog_path невалидный → извлекается только HTTP
    3. Если keylog_path валидный → извлекается HTTP + HTTPS

    Args:
        pcap_path: Путь к PCAP файлу
        output_dir: Директория для сохранения
        keylog_path: Путь к SSL keylog файлу (опционально)

    Returns:
        Список имён директорий с извлечёнными страницами
    """

    all_pages = []

    # Всегда извлекаем HTTP
    logger.info("Extracting HTTP pages...")
    http_pages = extract_http_pages_from_pcap(pcap_path, output_dir)
    all_pages.extend(http_pages)
    logger.info(f"Extracted {len(http_pages)} HTTP pages")

    # Пытаемся извлечь HTTPS если есть keylog
    if keylog_path:
        logger.info("Checking SSL keylog file...")
        if validate_keylog_file(keylog_path):
            logger.info("SSL keylog is valid, extracting HTTPS pages...")
            try:
                https_pages = extract_https_pages_from_pcap(
                    pcap_path,
                    output_dir,
                    keylog_path
                )
                all_pages.extend(https_pages)
                logger.info(f"Extracted {len(https_pages)} HTTPS pages")
            except Exception as e:
                logger.error(f"Failed to extract HTTPS pages: {e}")
                logger.info("Continuing with HTTP-only extraction")
        else:
            logger.warning("SSL keylog file is invalid or empty, skipping HTTPS extraction")

    return all_pages
