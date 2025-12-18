# PCAP Visualizer

Простое FastAPI-приложение для:
- извлечения HTTP-страниц из PCAP;
- переписывания внешних ссылок на локальные маршруты;
- конвертации HTML в PDF.

## Установка
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --no-cache-dir --no-index --find-links=./python_packages/ ./python_packages/*.whl
```
# Настройка HTTPS расшифровки

## Зависимости

Для расшифровки HTTPS трафика необходимо установить:



### 1. TShark (системная утилита)

**Ubuntu/Debian/Linux Mint:**
```bash
sudo apt-get update
sudo apt-get install tshark
```

**Fedora/RHEL/CentOS:**
```bash
sudo dnf install wireshark-cli
```

**macOS:**
```bash
brew install wireshark
```


## Логика работы

Программа поддерживает три режима работы:

### 1. Только PCAP (без keylog)
- **Результат:** Извлекается только HTTP трафик
- **Использование:** Просто загрузите PCAP файл

### 2. PCAP + невалидный keylog
- **Результат:** Извлекается только HTTP трафик
- **Поведение:** Программа автоматически проигнорирует невалидный keylog

### 3. PCAP + валидный keylog
- **Результат:** Извлекается HTTP + HTTPS трафик
- **Использование:** Загрузите PCAP и SSL keylog файл




### "Invalid or empty keylog file"

**Причины:**
1. Keylog файл пустой (не было HTTPS трафика)
2. Неправильный формат файла
3. Keylog создан после захвата трафика

**Решение:**
- Убедитесь, что переменная окружения установлена ДО запуска браузера
- Проверьте формат файла (должны быть строки CLIENT_RANDOM)
- Посетите HTTPS сайт после установки переменной

### "No HTTPS pages extracted"

**Возможные причины:**
1. В PCAP нет HTTPS трафика
2. Keylog не соответствует захваченному трафику
3. Использован TLS 1.3 без подходящих секретов

**Решение:**
- Убедитесь, что keylog создан для того же сеанса браузера
- Проверьте, что посещались именно HTTPS сайты
- Для TLS 1.3 нужны дополнительные типы секретов



WeasyPrint требует системные зависимости (libpango, libffi, cairo и т.п.). На Ubuntu:
```bash
sudo apt update
sudo apt install -y libpango-1.0-0 libpangocairo-1.0-0 libcairo2 libffi8 libglib2.0-0 libgdk-pixbuf-2.0-0 libxml2 libxslt1.1 fonts-dejavu-core
```

## Запуск
```bash
uvicorn main:app --reload
```
Откройте `http://127.0.0.1:8000/`.

# Docker инструкции для PCAP Visualizer

## Быстрый старт

### 1. Сборка и запуск с помощью Docker Compose (рекомендуется)

```bash
# Сборка образа и запуск контейнера
docker-compose up -d

# Просмотр логов
docker-compose logs -f

# Остановка
docker-compose down
```

Приложение будет доступно по адресу: http://localhost:8000

### 2. Сборка и запуск с помощью Docker напрямую

```bash
# Сборка образа
docker build -t pcap-visualizer .

# Запуск контейнера
docker run -d \
  --name pcap-visualizer \
  -p 8000:8000 \
  -v $(pwd)/data/sessions:/app/data/sessions \
  pcap-visualizer

# Просмотр логов
docker logs -f pcap-visualizer

# Остановка контейнера
docker stop pcap-visualizer

# Удаление контейнера
docker rm pcap-visualizer
```

## Особенности Docker образа

### Включенные зависимости:
- Python 3.12
- FastAPI и Uvicorn
- WeasyPrint (для генерации PDF)
- TShark (для анализа PCAP с HTTPS)
- Все Python зависимости из requirements.txt

### Volumes (тома):
- `/app/data/sessions` - хранит извлеченные из PCAP данные и сессии
- Рекомендуется монтировать этот том для сохранения данных между перезапусками

## Разработка

Для разработки с автоматической перезагрузкой:

```bash
docker-compose up
```

Или запустите контейнер с монтированием исходного кода:

```bash
docker run -d \
  --name pcap-visualizer-dev \
  -p 8000:8000 \
  -v $(pwd):/app \
  pcap-visualizer \
  uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

## Проверка работы

После запуска контейнера:

1. Откройте браузер: http://localhost:8000
2. Загрузите PCAP файл через веб-интерфейс
3. Просмотрите извлеченные HTTP/HTTPS страницы



### Очистка всех данных
```bash
# Остановка и удаление контейнера
docker-compose down

# Удаление volume с данными
docker-compose down -v

# Удаление образа
docker rmi pcap-visualizer
```



## Использование
1. Загрузите `.pcap` или `.pcapng` файл.
2. Откроется страница сессии с найденными HTML страницами.
3. Нажмите «Открыть все страницы в браузере» или открывайте по одной; можно скачать PDF.

## Логика работы

Программа поддерживает три режима работы:

### 1. Только PCAP (без keylog)
- **Результат:** Извлекается только HTTP трафик
- **Использование:** Просто загрузите PCAP файл

### 2. PCAP + невалидный keylog
- **Результат:** Извлекается только HTTP трафик
- **Поведение:** Программа автоматически проигнорирует невалидный keylog

### 3. PCAP + валидный keylog
- **Результат:** Извлекается HTTP + HTTPS трафик
- **Использование:** Загрузите PCAP и SSL keylog файл


