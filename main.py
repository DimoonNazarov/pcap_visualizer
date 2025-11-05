import shutil
import uuid
import webbrowser
from pathlib import Path
from typing import List
from fastapi import FastAPI, Request, UploadFile, File, Form, HTTPException
from fastapi.responses import HTMLResponse, FileResponse, RedirectResponse, Response, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from services.extractor import extract_http_pages_from_pcap
from services.pdf import html_to_pdf_bytes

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
    sessions = []
    for entry in SESSIONS_DIR.iterdir():
        if entry.is_dir():
            sessions.append(entry.name)
    return sorted(sessions, reverse=True)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request, "sessions": list_sessions()})



@app.post("/upload", response_class=RedirectResponse)
async def upload_pcap(file: UploadFile = File(...)):
    # Create session
    session_id = uuid.uuid4().hex
    session_dir = SESSIONS_DIR / session_id
    session_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = session_dir / file.filename
    with open(pcap_path, "wb") as f:
        f.write(await file.read())

    # Extract pages (each as page_xxx/index.html)
    pages = extract_http_pages_from_pcap(str(pcap_path), str(session_dir))


    return RedirectResponse(url=f"/session/{session_id}", status_code=303)


@app.get("/session/{session_id}", response_class=HTMLResponse)
async def view_session(request: Request, session_id: str):
    session_dir = SESSIONS_DIR / session_id
    if not session_dir.exists():
        return Response(status_code=404)
    # list page directories that contain index.html
    pages = sorted([p.name for p in session_dir.iterdir() if p.is_dir() and (p / 'index.html').exists()])
    return templates.TemplateResponse(
        "session.html",
        {"request": request, "session_id": session_id, "pages": pages},
    )


@app.get("/sessions", response_model=List[str])
async def sessions():
    return list_sessions()


@app.get("/page/{session_id}/{page_dir}")
async def serve_page(session_id: str, page_dir: str):
    path = SESSIONS_DIR / session_id / page_dir / 'index.html'
    if not path.exists():
        return Response(status_code=404)
    return FileResponse(str(path), media_type="text/html")


@app.get("/asset/{session_id}/{page_dir}/{asset_path:path}")
async def serve_asset(session_id: str, page_dir: str, asset_path: str):
    # Serve any saved asset (css, js, images) from the page folder
    path = SESSIONS_DIR / session_id / page_dir / asset_path
    if not path.exists():
        return Response(status_code=404)
    return FileResponse(str(path))



@app.post("/open-in-browser/{session_id}")
async def open_in_browser(session_id: str):
    # Open all extracted pages in the default browser (local environment)
    session_dir = SESSIONS_DIR / session_id
    if not session_dir.exists():
        return Response(status_code=404)
    for page_folder in sorted([p.name for p in session_dir.iterdir() if p.is_dir() and (p / 'index.html').exists()]):
        webbrowser.open_new_tab(f"http://127.0.0.1:8000/page/{session_id}/{page_folder}")
    return RedirectResponse(url=f"/session/{session_id}", status_code=303)




@app.get("/pdf/{session_id}/{page_dir}")
async def page_to_pdf(session_id: str, page_dir: str):
    page_path = SESSIONS_DIR / session_id / page_dir / 'index.html'
    if not page_path.exists():
        return Response(status_code=404)
    with open(page_path, "rb") as f:
        html_bytes = f.read()
    pdf_bytes = html_to_pdf_bytes(html_bytes, base_url=str((SESSIONS_DIR / session_id / page_dir).as_uri()))
    return Response(pdf_bytes, media_type="application/pdf", headers={
        "Content-Disposition": f"attachment; filename={Path(page_dir).name}.pdf"
    })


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

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1:8000", port=8000, reload=True)
