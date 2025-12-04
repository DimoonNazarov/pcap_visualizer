"""
HTTPS Traffic Decryptor Module
Расшифровка HTTPS трафика из PCAP с использованием SSL keylog файла
Использует PyShark (обертка над tshark/Wireshark)

Требования:
    pip install pyshark

    Wireshark/tshark:
    - Ubuntu/Debian: apt-get install tshark
    - macOS: brew install wireshark
    - Windows: скачать с https://www.wireshark.org/download.html
"""

import logging

from pathlib import Path
from typing import List, Dict, Any, Optional
from collections import defaultdict

try:
    import pyshark

    _HAS_PYSHARK = True
except ImportError:
    _HAS_PYSHARK = False

logger = logging.getLogger(__name__)


class HTTPSDecryptor:
    """
    Класс для расшифровки HTTPS трафика с использованием SSL keylog файла

    Example:
        decryptor = HTTPSDecryptor('traffic.pcap', 'sslkeylog.txt')
        https_flows = decryptor.extract_https_flows()

        for flow in https_flows:
            print(flow['url'], flow['method'], flow['status_code'])
    """

    def __init__(self, pcap_path: str, keylog_path: str):
        """
        Args:
            pcap_path: Путь к PCAP файлу
            keylog_path: Путь к SSL keylog файлу (формат NSS Key Log)
        """
        if not _HAS_PYSHARK:
            raise ImportError(
                "PyShark is required for HTTPS decryption.\n"
                "Install it with: pip install pyshark\n"
                "Also install tshark: apt-get install tshark (Linux) or brew install wireshark (macOS)"
            )

        self.pcap_path = Path(pcap_path)
        self.keylog_path = Path(keylog_path)

        if not self.pcap_path.exists():
            raise FileNotFoundError(f"PCAP file not found: {self.pcap_path}")

        if not self.keylog_path.exists():
            raise FileNotFoundError(f"SSL keylog file not found: {self.keylog_path}")

        logger.info(f"HTTPS Decryptor initialized:")
        logger.info(f"  PCAP: {self.pcap_path}")
        logger.info(f"  Keylog: {self.keylog_path}")

    def extract_https_flows(self) -> List[Dict[str, Any]]:
        """
        Извлекает расшифрованные HTTPS потоки (HTTP/1.1, HTTP/2)

        Returns:
            List of dictionaries with HTTP request/response data:
            {
                'stream_id': '0',
                'src_ip': '192.168.1.100',
                'dst_ip': '142.250.185.46',
                'src_port': '54321',
                'dst_port': '443',
                'method': 'GET',
                'host': 'example.com',
                'uri': '/api/data',
                'url': 'https://example.com/api/data',
                'status_code': '200',
                'content_type': 'application/json',
                'request_headers': {...},
                'response_headers': {...},
                'request_body': b'...',
                'response_body': b'...',
                'protocol': 'HTTP/1.1'  # or 'HTTP/2'
            }
        """
        logger.info("Starting HTTPS decryption with PyShark...")

        flows = []

        try:
            # Открываем PCAP с SSL keylog
            cap = pyshark.FileCapture(
                str(self.pcap_path),
                override_prefs={
                    'tls.keylog_file': str(self.keylog_path.absolute())
                },
                display_filter='http or http2',  # Фильтр на HTTP/HTTPS трафик
                decode_as={'tcp.port==443': 'http,http2'},  # Декодируем 443 порт как HTTP
                use_json=True,
                include_raw=True
            )

            # Группируем пакеты по TCP stream
            streams = defaultdict(lambda: {
                'requests': [],
                'responses': [],
                'packets': []
            })

            for packet in cap:
                try:
                    # Получаем TCP stream ID
                    if hasattr(packet, 'tcp'):
                        stream_id = packet.tcp.stream

                        # Сохраняем базовую информацию о соединении
                        if 'src_ip' not in streams[stream_id]:
                            streams[stream_id]['src_ip'] = packet.ip.src
                            streams[stream_id]['dst_ip'] = packet.ip.dst
                            streams[stream_id]['src_port'] = packet.tcp.srcport
                            streams[stream_id]['dst_port'] = packet.tcp.dstport

                        # HTTP/1.1 трафик
                        if hasattr(packet, 'http'):
                            http_data = self._parse_http_packet(packet, stream_id)
                            if http_data:
                                if 'method' in http_data:
                                    streams[stream_id]['requests'].append(http_data)
                                elif 'status_code' in http_data:
                                    streams[stream_id]['responses'].append(http_data)

                        # HTTP/2 трафик
                        elif hasattr(packet, 'http2'):
                            http2_data = self._parse_http2_packet(packet, stream_id)
                            if http2_data:
                                streams[stream_id]['packets'].append(http2_data)

                except AttributeError as e:
                    logger.debug(f"Packet parsing skipped: {e}")
                    continue

            cap.close()

            # Собираем flows из streams
            flows = self._assemble_flows_from_streams(streams)

            logger.info(f"✓ Extracted {len(flows)} HTTPS flows")

        except Exception as e:
            logger.error(f"HTTPS decryption failed: {e}")
            raise

        return flows

    def _parse_http_packet(self, packet, stream_id: str) -> Optional[Dict[str, Any]]:
        """Парсинг HTTP/1.1 пакета"""
        http = packet.http
        data = {'stream_id': stream_id, 'protocol': 'HTTP/1.1'}

        # Request
        if hasattr(http, 'request_method'):
            data['method'] = http.request_method
            data['uri'] = getattr(http, 'request_uri', '/')
            data['host'] = getattr(http, 'host', '')
            data['url'] = f"https://{data['host']}{data['uri']}" if data['host'] else data['uri']

            # Request headers
            data['request_headers'] = self._extract_headers(http, 'request')

            # Request body
            if hasattr(http, 'file_data'):
                data['request_body'] = bytes.fromhex(http.file_data.replace(':', ''))
            else:
                data['request_body'] = b''

        # Response
        elif hasattr(http, 'response_code'):
            data['status_code'] = http.response_code
            data['content_type'] = getattr(http, 'content_type', '')

            # Response headers
            data['response_headers'] = self._extract_headers(http, 'response')

            # Response body
            if hasattr(http, 'file_data'):
                data['response_body'] = bytes.fromhex(http.file_data.replace(':', ''))
            else:
                data['response_body'] = b''

        return data if len(data) > 2 else None

    def _parse_http2_packet(self, packet, stream_id: str) -> Optional[Dict[str, Any]]:
        """Парсинг HTTP/2 пакета"""
        http2 = packet.http2
        data = {'stream_id': stream_id, 'protocol': 'HTTP/2'}

        # HTTP/2 использует headers frames и data frames
        if hasattr(http2, 'header'):
            # Извлекаем заголовки (они в формате ":method: GET")
            headers = {}
            for field in dir(http2):
                if field.startswith('header_'):
                    value = getattr(http2, field)
                    headers[field.replace('header_', '')] = value

            data['headers'] = headers

            # Стандартные псевдо-заголовки HTTP/2
            if 'method' in headers:
                data['method'] = headers['method']
            if 'path' in headers:
                data['uri'] = headers['path']
            if 'authority' in headers:
                data['host'] = headers['authority']
            if 'status' in headers:
                data['status_code'] = headers['status']

        if hasattr(http2, 'data_data'):
            data['body'] = bytes.fromhex(http2.data_data.replace(':', ''))

        return data if len(data) > 2 else None

    def _extract_headers(self, http_layer, req_or_resp: str) -> Dict[str, str]:
        """Извлечение HTTP заголовков из пакета"""
        headers = {}

        # PyShark представляет заголовки как атрибуты
        for field in dir(http_layer):
            if field.startswith(f'{req_or_resp}_'):
                key = field.replace(f'{req_or_resp}_', '').replace('_', '-')
                value = getattr(http_layer, field)
                headers[key] = value

        return headers

    def _assemble_flows_from_streams(self, streams: Dict) -> List[Dict[str, Any]]:
        """Собирает полные HTTP flows из TCP streams"""
        flows = []

        for stream_id, stream_data in streams.items():
            requests = stream_data.get('requests', [])
            responses = stream_data.get('responses', [])

            # HTTP/1.1: паримся requests с responses
            for i, req in enumerate(requests):
                flow = {
                    'stream_id': stream_id,
                    'src_ip': stream_data.get('src_ip', ''),
                    'dst_ip': stream_data.get('dst_ip', ''),
                    'src_port': stream_data.get('src_port', ''),
                    'dst_port': stream_data.get('dst_port', ''),
                    **req
                }

                # Добавляем response если есть
                if i < len(responses):
                    flow.update(responses[i])

                flows.append(flow)

            # HTTP/2: более сложная логика (multiplex streams)
            # Упрощенная версия - просто добавляем все пакеты
            for packet in stream_data.get('packets', []):
                if 'method' in packet:  # Это request
                    flows.append({
                        'stream_id': stream_id,
                        'src_ip': stream_data.get('src_ip', ''),
                        'dst_ip': stream_data.get('dst_ip', ''),
                        'src_port': stream_data.get('src_port', ''),
                        'dst_port': stream_data.get('dst_port', ''),
                        **packet
                    })

        return flows

    def create_decrypted_pcap(self, output_path: str) -> str:
        """
        Создает новый PCAP файл с расшифрованным HTTPS трафиком
        Использует tshark для экспорта

        Args:
            output_path: Путь для сохранения расшифрованного PCAP

        Returns:
            Путь к созданному файлу
        """
        import subprocess

        try:
            # Проверяем наличие tshark
            subprocess.run(['tshark', '-v'], capture_output=True, check=True)

            cmd = [
                'tshark',
                '-r', str(self.pcap_path),
                '-o', f'tls.keylog_file:{self.keylog_path.absolute()}',
                '-w', output_path,
                '-F', 'pcap'
            ]

            logger.info(f"Creating decrypted PCAP: {output_path}")
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)

            logger.info(f"✓ Decrypted PCAP saved: {output_path}")
            return output_path

        except FileNotFoundError:
            raise RuntimeError(
                "tshark not found. Please install Wireshark:\n"
                "  Ubuntu/Debian: sudo apt-get install tshark\n"
                "  macOS: brew install wireshark\n"
                "  Windows: https://www.wireshark.org/download.html"
            )
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"tshark failed: {e.stderr}")


# ========== ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ==========

def validate_keylog_file(keylog_path: str) -> bool:
    """
    Проверка валидности SSL keylog файла

    Keylog файл должен быть в формате NSS Key Log:
    CLIENT_RANDOM <random_hex> <master_secret_hex>
    """
    try:
        with open(keylog_path, 'r') as f:
            valid_lines = 0
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue

                parts = line.split()
                if len(parts) >= 3 and parts[0] in [
                    'CLIENT_RANDOM',
                    'CLIENT_HANDSHAKE_TRAFFIC_SECRET',
                    'SERVER_HANDSHAKE_TRAFFIC_SECRET',
                    'CLIENT_TRAFFIC_SECRET_0',
                    'SERVER_TRAFFIC_SECRET_0',
                ]:
                    # Проверяем что это hex
                    try:
                        bytes.fromhex(parts[1])
                        bytes.fromhex(parts[2])
                        valid_lines += 1
                    except ValueError:
                        pass

            logger.info(f"Keylog file valid: {valid_lines} key entries found")
            return valid_lines > 0

    except Exception as e:
        logger.error(f"Keylog validation failed: {e}")
        return False


def check_tshark_available() -> bool:
    """Проверка доступности tshark"""
    import subprocess
    try:
        subprocess.run(['tshark', '-v'], capture_output=True, check=True)
        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        return False


def get_tshark_version() -> Optional[str]:
    """Получение версии tshark"""
    import subprocess
    try:
        result = subprocess.run(['tshark', '-v'], capture_output=True, text=True, check=True)
        # Первая строка обычно: "TShark (Wireshark) 3.6.2 ..."
        return result.stdout.split('\n')[0]
    except:
        return None


# ========== ИНТЕГРАЦИЯ С ОСНОВНЫМ КОДОМ ==========

def extract_http_and_https_from_pcap(
        pcap_path: str,
        output_dir: str,
        keylog_path: Optional[str] = None,
        replace_links: bool = True
):
    """
    ГЛАВНАЯ ФУНКЦИЯ ДЛЯ ИНТЕГРАЦИИ

    Извлекает как HTTP так и HTTPS трафик из PCAP файла

    Args:
        pcap_path: Путь к PCAP файлу
        output_dir: Директория для сохранения страниц
        keylog_path: Путь к SSL keylog файлу (если None - только HTTP)
        replace_links: Заменять ли ссылки на локальные

    Returns:
        Список путей к сохраненным HTML страницам
    """
    from pathlib import Path

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    all_pages = []

    # 1. Извлекаем HTTP трафик (как раньше)
    logger.info("=" * 80)
    logger.info("STEP 1: Extracting HTTP traffic")
    logger.info("=" * 80)

    from extractor_with_replacer_html_links import extract_http_pages_from_pcap

    try:
        http_pages = extract_http_pages_from_pcap(
            pcap_path,
            str(output_dir / 'http'),
            replace_links=replace_links
        )
        all_pages.extend(http_pages)
        logger.info(f"✓ Extracted {len(http_pages)} HTTP pages")
    except Exception as e:
        logger.error(f"HTTP extraction failed: {e}")

    # 2. Извлекаем HTTPS трафик (если есть keylog)
    if keylog_path:
        logger.info("=" * 80)
        logger.info("STEP 2: Extracting HTTPS traffic")
        logger.info("=" * 80)

        try:
            # Проверяем keylog файл
            if not validate_keylog_file(keylog_path):
                logger.error("Invalid or empty SSL keylog file - skipping HTTPS")
                return all_pages

            # Создаем расшифрованный PCAP
            decryptor = HTTPSDecryptor(pcap_path, keylog_path)

            # Вариант 1: Создаем расшифрованный PCAP и извлекаем из него
            temp_pcap = output_dir / 'temp_decrypted.pcap'
            decryptor.create_decrypted_pcap(str(temp_pcap))

            # Теперь обрабатываем как обычный HTTP
            https_pages = extract_http_pages_from_pcap(
                str(temp_pcap),
                str(output_dir / 'https'),
                replace_links=replace_links
            )

            all_pages.extend(https_pages)
            logger.info(f"✓ Extracted {len(https_pages)} HTTPS pages")

            # Удаляем временный файл
            temp_pcap.unlink()

        except ImportError as e:
            logger.error(f"HTTPS decryption not available: {e}")
            logger.info("Install PyShark: pip install pyshark")
            logger.info("Install tshark: apt-get install tshark (Linux)")
        except Exception as e:
            logger.error(f"HTTPS extraction failed: {e}")
    else:
        logger.info("No SSL keylog file provided - skipping HTTPS decryption")

    logger.info("=" * 80)
    logger.info(f"TOTAL: Extracted {len(all_pages)} pages (HTTP + HTTPS)")
    logger.info("=" * 80)

    return all_pages


if __name__ == '__main__':
    import sys
    import argparse

    # Настройка логирования
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s [%(levelname)s] %(message)s'
    )

    parser = argparse.ArgumentParser(
        description='HTTPS Traffic Decryptor using SSL keylog file',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Проверить keylog файл
  python https_decryptor.py --check-keylog sslkeylog.txt

  # Извлечь HTTPS flows
  python https_decryptor.py traffic.pcap sslkeylog.txt

  # Создать расшифрованный PCAP
  python https_decryptor.py traffic.pcap sslkeylog.txt --output decrypted.pcap

  # Извлечь HTTP + HTTPS в папку
  python https_decryptor.py traffic.pcap sslkeylog.txt --extract-to ./output
        """
    )

    parser.add_argument('pcap', nargs='?', help='PCAP file path')
    parser.add_argument('keylog', nargs='?', help='SSL keylog file path')
    parser.add_argument('--check-keylog', metavar='FILE', help='Validate keylog file')
    parser.add_argument('--check-tshark', action='store_true', help='Check if tshark is available')
    parser.add_argument('--output', '-o', metavar='FILE', help='Output decrypted PCAP file')
    parser.add_argument('--extract-to', metavar='DIR', help='Extract pages to directory')

    args = parser.parse_args()

    # Проверка tshark
    if args.check_tshark:
        if check_tshark_available():
            version = get_tshark_version()
            print(f"✓ tshark is available: {version}")
            sys.exit(0)
        else:
            print("✗ tshark is not available")
            print("\nInstall instructions:")
            print("  Ubuntu/Debian: sudo apt-get install tshark")
            print("  macOS: brew install wireshark")
            print("  Windows: https://www.wireshark.org/download.html")
            sys.exit(1)

    # Проверка keylog файла
    if args.check_keylog:
        if validate_keylog_file(args.check_keylog):
            print(f"✓ SSL keylog file is valid: {args.check_keylog}")
            sys.exit(0)
        else:
            print(f"✗ Invalid or empty SSL keylog file: {args.check_keylog}")
            sys.exit(1)

    # Основная функциональность
    if not args.pcap or not args.keylog:
        parser.print_help()
        sys.exit(1)

    try:
        decryptor = HTTPSDecryptor(args.pcap, args.keylog)

        if args.output:
            # Создаем расшифрованный PCAP
            decryptor.create_decrypted_pcap(args.output)
            print(f"\n✓ Decrypted PCAP saved: {args.output}")

        elif args.extract_to:
            # Извлекаем страницы
            pages = extract_http_and_https_from_pcap(
                args.pcap,
                args.extract_to,
                args.keylog,
                replace_links=True
            )
            print(f"\n✓ Extracted {len(pages)} pages to: {args.extract_to}")

        else:
            # Просто показываем flows
            flows = decryptor.extract_https_flows()

            print(f"\n{'=' * 80}")
            print(f"Found {len(flows)} HTTPS flows:")
            print(f"{'=' * 80}\n")

            for i, flow in enumerate(flows[:10], 1):  # Показываем первые 10
                print(f"{i}. {flow.get('method', '?')} {flow.get('url', '?')}")
                print(f"   Status: {flow.get('status_code', '?')}")
                print(f"   Type: {flow.get('content_type', '?')}")
                print(f"   {flow['src_ip']}:{flow['src_port']} -> {flow['dst_ip']}:{flow['dst_port']}")
                print()

            if len(flows) > 10:
                print(f"... and {len(flows) - 10} more flows")

    except Exception as e:
        logger.error(f"Error: {e}")
        sys.exit(1)