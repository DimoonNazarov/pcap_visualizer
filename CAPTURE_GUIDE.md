# Руководство по захвату HTTP/HTTPS трафика

## Проблема: "No HTTP/HTTPS pages found in PCAP"

Эта ошибка означает, что в PCAP файле нет HTML страниц. Возможные причины:

1. **Захвачен только API трафик** (JSON, XML) вместо HTML страниц
2. **Захвачены WebSocket/медиа-стримы** вместо веб-страниц
3. **Keylog файл не соответствует** захваченному трафику
4. **В PCAP нет HTTP трафика** вообще

## Правильный захват для извлечения веб-страниц

### Шаг 1: Настройка SSL Keylog

**Firefox:**
```bash
# В ~/.bashrc или ~/.profile добавьте:
export SSLKEYLOGFILE=~/sslkeylog.txt

# Перезапустите терминал или выполните:
source ~/.bashrc

# Запустите Firefox:
firefox
```

**Chrome:**
```bash
export SSLKEYLOGFILE=~/sslkeylog.txt
google-chrome
```

### Шаг 2: Запуск захвата в Wireshark

1. Запустите Wireshark
2. Выберите сетевой интерфейс (обычно `wlp` для WiFi или `enp` для Ethernet)
3. Примените фильтр захвата: `tcp port 80 or tcp port 443`
4. Нажмите "Start capturing packets"

### Шаг 3: Генерация трафика

**ВАЖНО:** Открывайте **простые веб-страницы**, а не сложные веб-приложения!

✅ **Хорошие примеры** (генерируют HTML):
```
http://example.com
http://info.cern.ch
https://httpbin.org/html
https://www.w3.org
http://neverssl.com


https://barnaul126.gosuslugi.ru/
https://barnaul.org/
```

❌ **Плохие примеры** (не генерируют HTML или генерируют только API запросы):
- Социальные сети (VK, OK) - в основном API запросы
- Видео-стримы (YouTube, Dzen) - медиа-контент, не HTML
- Поисковики во время набора - только autocomplete API
- Single Page Applications (SPA) - одна HTML страница + множество API запросов

### Шаг 4: Остановка захвата

1. Подождите 10-15 секунд после загрузки всех страниц
2. Остановите захват в Wireshark
3. Сохраните PCAP: File → Save As → `captured_traffic.pcap`

### Шаг 5: Проверка PCAP

Перед загрузкой в приложение проверьте PCAP:

```bash
python3 diagnose_pcap.py captured_traffic.pcap ~/sslkeylog.txt
```

Должно показать:
```
✅ PCAP содержит HTTP трафик
✅ Успешно расшифровано! Найдено N HTTP запросов
```

## Пример правильного захвата

### Сценарий: Захват HTTP страниц

```bash
# 1. Удалите старый keylog
rm ~/sslkeylog.txt

# 2. Запустите Firefox с keylog
export SSLKEYLOGFILE=~/sslkeylog.txt
firefox &

# 3. Запустите Wireshark с фильтром
# Фильтр: tcp port 80 or tcp port 443

# 4. В Firefox откройте:
#    - http://example.com
#    - http://neverssl.com
#    - https://httpbin.org/html

# 5. Подождите 10 секунд

# 6. Остановите захват в Wireshark

# 7. Сохраните как traffic.pcap

# 8. Проверьте:
python3 diagnose_pcap.py traffic.pcap ~/sslkeylog.txt
```

### Сценарий: Захват HTTPS страниц

```bash
# Аналогично HTTP, но открывайте HTTPS сайты:
# - https://www.w3.org
# - https://httpbin.org/html
# - https://example.com (если есть HTTPS версия)
```

## Распространённые ошибки

### 1. "Keylog файл пустой"

**Причина:** Firefox не создал keylog файл

**Решение:**
```bash
# Проверьте переменную окружения:
echo $SSLKEYLOGFILE

# Запустите Firefox ИЗ ТОГО ЖЕ ТЕРМИНАЛА:
firefox

# НЕ запускайте из GUI меню!
```

### 2. "No HTTPS pages found after decryption"

**Причина:** Keylog не соответствует PCAP

**Решение:**
- Keylog должен быть создан **ДО** захвата
- Keylog и PCAP должны быть из **ОДНОЙ И ТОЙ ЖЕ сессии** браузера
- **НЕ переиспользуйте** старые keylog файлы

### 3. "Found only connectivity checks"

**Причина:** Вы не открыли обычные веб-страницы

**Решение:**
- Откройте простые сайты: example.com, neverssl.com
- Избегайте SPA приложений (Gmail, VK, социальные сети)

### 4. "Found API requests but no HTML"

**Причина:** Современные сайты используют много JavaScript и API

**Решение:**
- Ищите **первый** запрос к сайту - он обычно HTML
- Используйте простые статические сайты для тестов

## Проверка успешности

После загрузки в приложение вы должны увидеть:
- ✅ Список извлечённых страниц (page_001, page_002, ...)
- ✅ Возможность открыть их в браузере
- ✅ HTML контент со стилями и изображениями

Если вместо этого вы видите ошибку "No HTTP/HTTPS pages found" - повторите захват согласно этой инструкции.

## Отладка

Если ничего не помогает:

```bash
# 1. Проверьте что в PCAP есть HTTP трафик:
tshark -r traffic.pcap -Y "http" | head -20

# 2. Проверьте расшифровку HTTPS:
tshark -r traffic.pcap \
  -o "tls.keylog_file:sslkeylog.txt" \
  -Y "http" | head -20

# 3. Экспортируйте HTTP объекты вручную:
tshark -r traffic.pcap \
  -o "tls.keylog_file:sslkeylog.txt" \
  --export-objects "http,./exported"

# 4. Проверьте что экспортировалось:
ls -lh ./exported/
```

## Дополнительные ресурсы

- [Wireshark: SSL/TLS Decryption](https://wiki.wireshark.org/TLS)
- [Firefox: Logging TLS Keys](https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/Key_Log_Format)
- [Chrome: SSL Key Logging](https://www.chromium.org/developers/how-tos/debugging-tls/)
