"""Local API and web interface host. No login: it only listens on 127.0.0.1."""
import hashlib
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .analyse import analyse
from .message import MAX_BYTES, EmailError
from .report import markdown
from .resolver import LiveDNS, RecordedDNS
from .store import Store

DIST = Path(__file__).resolve().parents[2] / "frontend" / "dist"
LOCAL = ["127.0.0.1", "localhost"]


def create_app(db_path="phishcheck.db", recorded_dns=None) -> FastAPI:
    store = Store(db_path)
    recorded = RecordedDNS.from_file(recorded_dns) if recorded_dns else None
    app = FastAPI(title="phishcheck", docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=LOCAL)

    @app.middleware("http")
    async def same_origin(request: Request, call_next):
        # Another web page open in the browser must not be able to post or delete here.
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD") and origin and urlsplit(origin).hostname not in LOCAL:
            return JSONResponse({"detail": "cross-origin request refused"}, status_code=403)
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > MAX_BYTES + 65_536:  # refuse before reading it
            return JSONResponse({"detail": "request too large"}, status_code=413)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def found(analysis_id):
        result = store.get(analysis_id)
        if not result:
            raise HTTPException(404, "no such analysis")
        return result

    @app.get("/api/config")
    def config():
        return {"recorded_dns": recorded is not None}

    @app.post("/api/analyses")
    def create(file: UploadFile | None = File(None), text: str = Form(""),
               trusted_server: str = Form("", max_length=255), use_dns: bool = Form(False)):
        raw = file.file.read(MAX_BYTES + 1) if file else text.lstrip().encode()
        if not raw:
            raise HTTPException(422, "paste a message or choose an .eml file")
        resolver = recorded if recorded else LiveDNS() if use_dns else None
        try:
            result = analyse(raw, resolver, trusted_server)
        except EmailError as error:
            raise HTTPException(422, str(error)) from error
        return found(store.save(hashlib.sha256(raw).hexdigest(), result))

    @app.get("/api/analyses")
    def history():
        return store.history()

    @app.get("/api/analyses/{analysis_id}")
    def detail(analysis_id: int):
        return found(analysis_id)

    @app.get("/api/analyses/{analysis_id}/report", response_class=PlainTextResponse)
    def report(analysis_id: int):
        return PlainTextResponse(markdown(found(analysis_id)), media_type="text/markdown",
                                 headers={"Content-Disposition": f'attachment; filename="analysis-{analysis_id}.md"'})

    @app.delete("/api/analyses/{analysis_id}")
    def delete(analysis_id: int):
        if not store.delete(analysis_id):
            raise HTTPException(404, "no such analysis")
        return {"ok": True}

    if DIST.is_dir():
        app.mount("/", StaticFiles(directory=DIST, html=True))
    return app
