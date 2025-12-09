#!/usr/bin/env python3
"""
Утилита для диагностики PCAP файла
Показывает что содержится в PCAP и можно ли из него извлечь HTTP/HTTPS
"""
import sys
import subprocess
from pathlib import Path


def diagnose_pcap(pcap_path: str, keylog_path: str = None):
    """Диагностика PCAP файла"""

    pcap = Path(pcap_path)
    if not pcap.exists():
        print(f"❌ PCAP файл не найден: {pcap_path}")
        return

    print(f"\n{'='*60}")
    print(f"Диагностика PCAP: {pcap.name}")
    print(f"{'='*60}\n")

    # 1. Общая статистика
    print("📊 Общая статистика пакетов:")
    cmd = ['tshark', '-r', pcap_path, '-q', '-z', 'io,phs']
    result = subprocess.run(cmd, capture_output=True, text=True)
    print(result.stdout)

    # 2. Проверка HTTP трафика
    print("\n🌐 Проверка HTTP трафика:")
    cmd = ['tshark', '-r', pcap_path, '-Y', 'http', '-q']
    result = subprocess.run(cmd, capture_output=True, text=True)

    cmd_count = ['tshark', '-r', pcap_path, '-Y', 'http', '-T', 'fields', '-e', 'frame.number']
    result_count = subprocess.run(cmd_count, capture_output=True, text=True)
    http_packets = len(result_count.stdout.strip().split('\n')) if result_count.stdout.strip() else 0

    if http_packets > 0:
        print(f"✅ Найдено {http_packets} HTTP пакетов")

        # Показываем HTTP запросы
        cmd_requests = ['tshark', '-r', pcap_path, '-Y', 'http.request', '-T', 'fields', '-e', 'http.host', '-e', 'http.request.uri']
        result_requests = subprocess.run(cmd_requests, capture_output=True, text=True)
        if result_requests.stdout:
            print("\nHTTP запросы:")
            for line in result_requests.stdout.strip().split('\n')[:10]:
                print(f"  • {line}")
    else:
        print("❌ HTTP трафик не найден")

    # 3. Проверка TLS трафика
    print("\n🔒 Проверка TLS/HTTPS трафика:")
    cmd = ['tshark', '-r', pcap_path, '-Y', 'tls', '-T', 'fields', '-e', 'frame.number']
    result = subprocess.run(cmd, capture_output=True, text=True)
    tls_packets = len(result.stdout.strip().split('\n')) if result.stdout.strip() else 0

    if tls_packets > 0:
        print(f"✅ Найдено {tls_packets} TLS пакетов")

        # Показываем TLS handshake
        cmd_handshake = ['tshark', '-r', pcap_path, '-Y', 'tls.handshake.type', '-T', 'fields', '-e', 'tls.handshake.extensions_server_name']
        result_handshake = subprocess.run(cmd_handshake, capture_output=True, text=True)
        if result_handshake.stdout:
            server_names = set(filter(None, result_handshake.stdout.strip().split('\n')))
            if server_names:
                print("\nTLS Server Names (SNI):")
                for name in list(server_names)[:10]:
                    print(f"  • {name}")
    else:
        print("❌ TLS трафик не найден")

    # 4. Если есть keylog, проверяем расшифровку
    if keylog_path:
        keylog = Path(keylog_path)
        if not keylog.exists():
            print(f"\n⚠️  Keylog файл не найден: {keylog_path}")
        else:
            print(f"\n🔓 Проверка расшифровки с keylog файлом:")
            print(f"   Keylog: {keylog.name}")

            # Пробуем расшифровать и извлечь HTTP
            cmd = [
                'tshark', '-r', pcap_path,
                '-o', f'tls.keylog_file:{keylog_path}',
                '-Y', 'http',
                '-T', 'fields',
                '-e', 'http.host',
                '-e', 'http.request.uri'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            if result.stdout.strip():
                decrypted_lines = result.stdout.strip().split('\n')
                print(f"✅ Успешно расшифровано! Найдено {len(decrypted_lines)} HTTP запросов после расшифровки")
                print("\nРасшифрованные HTTP запросы:")
                for line in decrypted_lines[:10]:
                    print(f"  • {line}")
            else:
                print("❌ После расшифровки HTTP трафик не обнаружен")
                print("   Возможные причины:")
                print("   - Keylog файл не соответствует этому PCAP")
                print("   - В PCAP нет HTTPS трафика с HTTP данными")
                print("   - Keylog был создан для другой сессии")

    # 5. Итоговая рекомендация
    print(f"\n{'='*60}")
    print("📋 Рекомендации:")
    print(f"{'='*60}")

    if http_packets > 0:
        print("✅ PCAP содержит HTTP трафик - можно извлечь страницы без keylog")

    if tls_packets > 0 and not keylog_path:
        print("⚠️  PCAP содержит TLS трафик - для расшифровки нужен SSL keylog файл")
        print("   Запустите: python diagnose_pcap.py <pcap> <keylog>")

    if http_packets == 0 and tls_packets == 0:
        print("❌ PCAP не содержит HTTP или HTTPS трафика")
        print("   Проверьте, что вы захватили правильный трафик")
        print("   Фильтр для Wireshark: tcp.port==80 or tcp.port==443")

    print()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Использование:")
        print(f"  {sys.argv[0]} <pcap_file>")
        print(f"  {sys.argv[0]} <pcap_file> <keylog_file>")
        sys.exit(1)

    pcap_file = sys.argv[1]
    keylog_file = sys.argv[2] if len(sys.argv) > 2 else None

    try:
        diagnose_pcap(pcap_file, keylog_file)
    except Exception as e:
        print(f"\n❌ Ошибка: {e}")
        import traceback
        traceback.print_exc()
