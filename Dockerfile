# Используем официальный образ Python 3.12
FROM python:3.12-slim

# Устанавливаем переменные окружения
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Устанавливаем рабочую директорию
WORKDIR /app

# Устанавливаем системные зависимости
# WeasyPrint требует: libpango, libcairo, libffi, libgdk-pixbuf и т.д.
# pyshark требует: tshark (из пакета tshark)
# Playwright требует: дополнительные библиотеки для браузеров
RUN apt-get update && apt-get install -y --no-install-recommends \
    # Зависимости для WeasyPrint
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libcairo2 \
    libffi8 \
    libglib2.0-0 \
    libgdk-pixbuf-2.0-0 \
    libxml2 \
    libxslt1.1 \
    fonts-dejavu-core \
    # Зависимости для pyshark (tshark)
    tshark \
    # # Зависимости для Playwright (если потребуется)
    # libnss3 \
    # libnspr4 \
    # libatk1.0-0 \
    # libatk-bridge2.0-0 \
    # libcups2 \
    # libdrm2 \
    # libdbus-1-3 \
    # libxkbcommon0 \
    # libxcomposite1 \
    # libxdamage1 \
    # libxfixes3 \
    # libxrandr2 \
    # libgbm1 \
    # libasound2 \
    # libatspi2.0-0 \
    # Утилиты
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Копируем директорию с Python пакетами
COPY python_packages/ ./python_packages/

# Устанавливаем Python зависимости из локальных wheel файлов
RUN pip install --no-cache-dir --no-index --find-links=./python_packages/ \
    ./python_packages/*.whl

# Устанавливаем браузеры для Playwright (если используется)
# RUN playwright install chromium
# Раскомментируйте строку выше, если Playwright активно используется

# Копируем весь проект
COPY . .

# Создаем необходимые директории
RUN mkdir -p data/sessions static templates

# Открываем порт для FastAPI
EXPOSE 8000

# Команда для запуска приложения
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
