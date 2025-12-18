import shutil
import uuid
import webbrowser
import logging
from pathlib import Path
from typing import List, Optional
from fastapi import FastAPI, Request, UploadFile, File, HTTPException
from fastapi.responses import HTMLResponse, FileResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from services.extractor3 import extract_http_pages_from_pcap
from services.print_to_pdf import print_to_pdf_from_html_with_base

try:
    from services.https_decryptor import (
        extract_http_and_https_from_pcap,
        validate_keylog_file,
        check_tshark_available
    )
    HTTPS_SUPPORT_AVAILABLE = True
except ImportError:
    HTTPS_SUPPORT_AVAILABLE = False

logger = logging.getLogger(__name__)


BASE_DIR = Path(__file__).parent.resolve()
DATA_DIR = BASE_DIR / "data"
SESSIONS_DIR = DATA_DIR / "sessions"
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"

SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="PCAP Visualizer")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def list_sessions() -> List[str]:
    """Список всех сессий"""
    sessions = []
    for entry in SESSIONS_DIR.iterdir():
        if entry.is_dir():
            sessions.append(entry.name)
    return sorted(sessions, reverse=True)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Главная страница"""
    https_available = HTTPS_SUPPORT_AVAILABLE and check_tshark_available()
    return templates.TemplateResponse("index.html", {
        "request": request,
        "sessions": list_sessions(),
        "https_support": https_available
    })


@app.post("/upload", response_class=RedirectResponse)
async def upload_pcap(
    file: UploadFile = File(...),
    keylog: Optional[UploadFile] = File(None)
):
    """
    Загрузка и обработка PCAP файла

    Логика работы:
    - Если keylog не предоставлен → извлекается только HTTP
    - Если keylog невалидный → извлекается только HTTP
    - Если keylog валидный → извлекается HTTP + HTTPS
    """
    # Создаем сессию
    session_id = uuid.uuid4().hex
    session_dir = SESSIONS_DIR / session_id
    session_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = session_dir / file.filename

    try:
        # Сохраняем PCAP
        with open(pcap_path, "wb") as f:
            f.write(await file.read())

        # Обработка keylog файла (если предоставлен)
        keylog_path = None
        if keylog and HTTPS_SUPPORT_AVAILABLE:
            temp_keylog = session_dir / "sslkeylog.txt"
            with open(temp_keylog, "wb") as f:
                f.write(await keylog.read())

            # Валидация keylog
            if validate_keylog_file(str(temp_keylog)):
                keylog_path = str(temp_keylog)
                logger.info("Valid SSL keylog file provided, will extract HTTPS")
            else:
                logger.warning("Invalid or empty SSL keylog file, will extract HTTP only")
                temp_keylog.unlink()  # Удаляем невалидный файл

        # Извлекаем страницы
        if keylog_path and HTTPS_SUPPORT_AVAILABLE:
            # HTTP + HTTPS
            pages = extract_http_and_https_from_pcap(
                str(pcap_path),
                str(session_dir),
                keylog_path=keylog_path
            )
        else:
            # Только HTTP
            pages = extract_http_pages_from_pcap(str(pcap_path), str(session_dir))

        if not pages:
            raise HTTPException(status_code=400, detail="No HTTP/HTTPS pages found in PCAP")

    except HTTPException:
        shutil.rmtree(session_dir, ignore_errors=True)
        raise
    except Exception as e:
        # Очистка при ошибке
        shutil.rmtree(session_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail=f"Error processing PCAP: {str(e)}")

    return RedirectResponse(url=f"/session/{session_id}", status_code=303)


@app.get("/session/{session_id}", response_class=HTMLResponse)
async def view_session(request: Request, session_id: str):
    """Просмотр сессии со списком страниц"""
    session_dir = SESSIONS_DIR / session_id
    if not session_dir.exists():
        raise HTTPException(status_code=404, detail="Session not found")

    # Список директорий со страницами
    pages = sorted([
        p.name for p in session_dir.iterdir()
        if p.is_dir() and (p / 'index.html').exists()
    ])

    return templates.TemplateResponse(
        "session.html",
        {"request": request, "session_id": session_id, "pages": pages},
    )


@app.get("/sessions", response_model=List[str])
async def sessions():
    """API: список всех сессий"""
    return list_sessions()


# ========== ИСПРАВЛЕННЫЕ ЭНДПОИНТЫ ДЛЯ РАЗДАЧИ ФАЙЛОВ ==========

@app.get("/view/{session_id}/{page_dir:path}")
async def serve_page_or_resource(session_id: str, page_dir: str):
    """
    ИСПРАВЛЕНО: Универсальный эндпоинт для раздачи страниц и ресурсов.

    Примеры:
    - /view/{session_id}/page_001/index.html  → HTML страница
    - /view/{session_id}/page_001/image_1.gif → Изображение
    - /view/{session_id}/page_001/style_1.css → CSS
    - /view/{session_id}/page_002/index.html  → Другая страница

    Это позволяет относительным ссылкам работать корректно!
    """
    # Проверяем безопасность пути (защита от ../)
    try:
        # Разрешаем полный путь и проверяем, что он внутри session_dir
        session_dir = SESSIONS_DIR / session_id
        full_path = (session_dir / page_dir).resolve()

        # Проверка: файл должен быть внутри session_dir
        if not str(full_path).startswith(str(session_dir.resolve())):
            raise HTTPException(status_code=403, detail="Access denied")

        if not full_path.exists():
            raise HTTPException(status_code=404, detail="File not found")

        if full_path.is_dir():
            # Если это директория, пробуем загрузить index.html
            index_path = full_path / 'index.html'
            if index_path.exists():
                return FileResponse(str(index_path), media_type="text/html")
            else:
                raise HTTPException(status_code=404, detail="index.html not found")

        # Определяем MIME type по расширению
        mime_type = _get_mime_type(full_path.suffix)

        return FileResponse(str(full_path), media_type=mime_type)

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error serving file: {str(e)}")


def _get_mime_type(extension: str) -> str:
    """Определяет MIME type по расширению файла"""
    mime_types = {
        '.html': 'text/html',
        '.css': 'text/css',
        '.js': 'application/javascript',
        '.json': 'application/json',
        '.txt': 'text/plain',
        '.gif': 'image/gif',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.png': 'image/png',
        '.svg': 'image/svg+xml',
        '.webp': 'image/webp',
        '.ico': 'image/x-icon',
        '.pdf': 'application/pdf',
        '.zip': 'application/zip',
    }
    return mime_types.get(extension.lower(), 'application/octet-stream')


# ========== LEGACY ЭНДПОИНТЫ (для обратной совместимости) ==========

@app.get("/page/{session_id}/{page_dir}")
async def serve_page_legacy(session_id: str, page_dir: str):
    """
    УСТАРЕВШИЙ эндпоинт (оставлен для совместимости).
    Редиректит на новый /view/ эндпоинт.
    """
    return RedirectResponse(url=f"/view/{session_id}/{page_dir}/index.html", status_code=301)


@app.get("/asset/{session_id}/{page_dir}/{asset_path:path}")
async def serve_asset_legacy(session_id: str, page_dir: str, asset_path: str):
    """
    УСТАРЕВШИЙ эндпоинт (оставлен для совместимости).
    Редиректит на новый /view/ эндпоинт.
    """
    return RedirectResponse(url=f"/view/{session_id}/{page_dir}/{asset_path}", status_code=301)


# ========== ОСТАЛЬНЫЕ ЭНДПОИНТЫ ==========

# @app.post("/open-in-browser/{session_id}")
# async def open_in_browser(session_id: str):
#     """Открывает все страницы в браузере (локальная разработка)"""
#     session_dir = SESSIONS_DIR / session_id
#     if not session_dir.exists():
#         raise HTTPException(status_code=404, detail="Session not found")

#     pages = sorted([
#         p.name for p in session_dir.iterdir()
#         if p.is_dir() and (p / 'index.html').exists()
#     ])

#     for page_folder in pages:
#         webbrowser.open_new_tab(f"http://127.0.0.1:8000/view/{session_id}/{page_folder}")

#     return RedirectResponse(url=f"/session/{session_id}", status_code=303)
# from fastapi import HTTPException, Response
# from pathlib import Path
# from services.print_to_pdf import print_to_pdf_from_html_with_base


@app.get("/pdf/{session_id}/{page_dir}")
async def page_to_pdf(session_id: str, page_dir: str):
    """Генерация PDF из локальной HTML-страницы полностью оффлайн."""

    base_path = SESSIONS_DIR / session_id / page_dir
    html_path = base_path / "index.html"

    # Проверяем существование HTML
    if not html_path.exists():
        raise HTTPException(status_code=404, detail="HTML page not found")

    try:
        # Конвертация HTML -> PDF
        pdf_bytes = print_to_pdf_from_html_with_base(
            html_path=str(html_path),
            base_dir=str(base_path),
            output_path=None
        )

        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename={page_dir}.pdf"
            }
        )

    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Error generating PDF: {e}"
        )


@app.post("/session/{session_id}/delete")
async def delete_session(session_id: str):
    """Удаление сессии"""
    session_dir = SESSIONS_DIR / session_id
    if not session_dir.exists():
        raise HTTPException(status_code=404, detail="Session not found")

    try:
        shutil.rmtree(session_dir)
        return RedirectResponse(url="/", status_code=303)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error deleting session: {str(e)}")


@app.post("/sessions/delete-all")
async def delete_all_sessions():
    """Удаление всех сессий"""
    try:
        for session_dir in SESSIONS_DIR.iterdir():
            if session_dir.is_dir():
                shutil.rmtree(session_dir)
        return RedirectResponse(url="/", status_code=303)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error deleting sessions: {str(e)}")


# # ========== ДОПОЛНИТЕЛЬНЫЕ ПОЛЕЗНЫЕ ЭНДПОИНТЫ ==========

# @app.get("/api/session/{session_id}/info")
# async def session_info(session_id: str):
#     """API: Информация о сессии"""
#     session_dir = SESSIONS_DIR / session_id
#     if not session_dir.exists():
#         raise HTTPException(status_code=404, detail="Session not found")

#     pages = []
#     for page_dir in sorted([p for p in session_dir.iterdir() if p.is_dir()]):
#         index_path = page_dir / 'index.html'
#         if index_path.exists():
#             # Читаем metadata если есть
#             metadata_path = page_dir / 'metadata.txt'
#             metadata = {}
#             if metadata_path.exists():
#                 try:
#                     with open(metadata_path, 'r', encoding='utf-8') as f:
#                         for line in f:
#                             if ':' in line:
#                                 key, value = line.split(':', 1)
#                                 metadata[key.strip()] = value.strip()
#                 except:
#                     pass

#             pages.append({
#                 'dir': page_dir.name,
#                 'url': metadata.get('URL', ''),
#                 'size': index_path.stat().st_size
#             })

#     return {
#         'session_id': session_id,
#         'pages_count': len(pages),
#         'pages': pages
#     }


# @app.get("/download/{session_id}")
# async def download_session(session_id: str):
#     """Скачать всю сессию как ZIP"""
#     import zipfile
#     import io

#     session_dir = SESSIONS_DIR / session_id
#     if not session_dir.exists():
#         raise HTTPException(status_code=404, detail="Session not found")

#     # Создаем ZIP в памяти
#     zip_buffer = io.BytesIO()
#     with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zip_file:
#         for file_path in session_dir.rglob('*'):
#             if file_path.is_file():
#                 arcname = file_path.relative_to(session_dir)
#                 zip_file.write(file_path, arcname)

#     zip_buffer.seek(0)

#     return Response(
#         zip_buffer.getvalue(),
#         media_type="application/zip",
#         headers={
#             "Content-Disposition": f"attachment; filename=session_{session_id}.zip"
#         }
#     )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)