# ======================================================================
# MAIN APP (milik Orang 5)
# Merakit semua router modul menjadi satu aplikasi FastAPI.
# Saat start: siapkan folder data, kunci server, user default, dan watcher.
# ======================================================================
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

from . import collect, detect, extract, protect, report, seal
from .core import BASE_DIR, P


# Dijalankan saat aplikasi start dan stop
@asynccontextmanager
async def lifespan(app):
    P.ensure()
    protect.server_key()
    extract.ensure_default_users()
    detect.start_watcher()
    yield
    detect.stop_watcher()


# Buat aplikasi dan daftarkan router semua modul
app = FastAPI(title="Evidence Locker", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "app" / "static")), name="static")
for r in (extract.router, collect.router, protect.router, seal.router, detect.router, report.router):
    app.include_router(r)


# Halaman sederhana untuk akses ditolak
@app.exception_handler(403)
async def forbidden(request: Request, exc):
    return HTMLResponse(f"<h2>403 Akses ditolak</h2><p>{getattr(exc, 'detail', '')}</p><a href='/'>Kembali</a>",
                        status_code=403)
