# PCAP Visualizer

Простое FastAPI-приложение для:
- извлечения HTTP-страниц из PCAP;
- переписывания внешних ссылок на локальные маршруты;
- конвертации HTML в PDF.

## Установка
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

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

## Использование
1. Загрузите `.pcap` или `.pcapng` файл.
2. Откроется страница сессии с найденными HTML страницами.
3. Нажмите «Открыть все страницы в браузере» или открывайте по одной; можно скачать PDF.

## Ограничения
- Экстрактор упрощённый (dpkt), может не собрать сложные TCP-потоки.
- Внешние ресурсы подгружаются по запросу через `/proxy/{session_id}?url=...` и кешируются локально.
