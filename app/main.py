import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import router
from app.core.errors import AppError
from app.database.session import init_db
from app.ml.model_store import store

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("secureai")
WEB_DIR = Path(__file__).resolve().parents[1] / "web"


@asynccontextmanager
async def lifespan(app):
    init_db()
    store.load()
    yield


def create_app() -> FastAPI:
    app = FastAPI(title="SecureAI", version="1.0", lifespan=lifespan)
    app.include_router(router)

    @app.exception_handler(AppError)
    async def _app(_: Request, e: AppError):
        return JSONResponse({"error": {"code": e.code, "message": e.message}}, e.status)

    @app.exception_handler(RequestValidationError)
    async def _val(_: Request, e):
        return JSONResponse({"error": {"code": "invalid_request", "message": "Request body is invalid."}}, 422)

    @app.exception_handler(Exception)
    async def _any(_: Request, e: Exception):
        log.exception("Unhandled error")
        return JSONResponse({"error": {"code": "server_error", "message": "Something went wrong."}}, 500)

    if WEB_DIR.is_dir():  # the web app lives in backend/web/ and is served at /app/
        app.mount("/app", StaticFiles(directory=WEB_DIR, html=True), name="web")

        @app.get("/", include_in_schema=False)
        def _root():
            return RedirectResponse("/app/")

    return app


app = create_app()
