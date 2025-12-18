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
- Системные библиотеки для рендеринга (Cairo, Pango и т.д.)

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

## Решение проблем

### Проблема с портом 8000
Если порт 8000 уже занят, измените его в docker-compose.yml:
```yaml
ports:
  - "8080:8000"  # Использовать порт 8080 на хосте
```

### Проблема с правами доступа к volumes
Если возникают проблемы с доступом к примонтированным томам:
```bash
# Создайте директорию с правильными правами
mkdir -p data/sessions
chmod -R 777 data/sessions
```

### Просмотр логов контейнера
```bash
docker-compose logs -f pcap-visualizer
```

### Перезапуск контейнера
```bash
docker-compose restart
```

### Очистка всех данных
```bash
# Остановка и удаление контейнера
docker-compose down

# Удаление volume с данными
docker-compose down -v

# Удаление образа
docker rmi pcap-visualizer
```

## Дополнительная настройка

### Использование Playwright
Если требуется Playwright для рендеринга, раскомментируйте в Dockerfile:
```dockerfile
RUN playwright install chromium
```

И пересоберите образ:
```bash
docker-compose build --no-cache
```

### Установка дополнительных системных пакетов
Добавьте нужные пакеты в секцию `RUN apt-get install` в Dockerfile.

## Переменные окружения

В docker-compose.yml можно добавить дополнительные переменные окружения:

```yaml
environment:
  - PYTHONUNBUFFERED=1
  - LOG_LEVEL=info
  - TZ=Europe/Moscow
```
