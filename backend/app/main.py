"""FastAPI application entry point."""

import logging
from collections.abc import Awaitable, Callable

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import Request
from starlette.responses import Response

from app.api.v1.router import router as v1_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.core.request_id import RequestIdMiddleware

configure_logging()
settings = get_settings()
app = FastAPI(title=settings.app_name)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_origin],
    allow_methods=["GET"],
    allow_headers=["*"],
    expose_headers=["X-Data-Mode"],
)
app.add_middleware(RequestIdMiddleware)
app.include_router(v1_router, prefix="/api/v1")


@app.middleware("http")
async def demo_mode_label(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """Mark every HTTP response while the explicitly configured demo is active."""
    response = await call_next(request)
    if settings.live_demo:
        response.headers["X-Data-Mode"] = "Demo data"
    return response


@app.exception_handler(RequestValidationError)
async def request_validation_error(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    """Use the documented 400 error envelope for invalid request parameters."""

    return JSONResponse(
        status_code=400,
        content={"error": {"code": "invalid_parameter", "message": "Invalid parameter."}},
    )


@app.exception_handler(StarletteHTTPException)
async def http_error(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
    """Normalize framework HTTP errors to the documented response envelope."""

    if isinstance(exc.detail, dict) and "error" in exc.detail:
        content = exc.detail
    else:
        code, message = {
            400: ("invalid_parameter", "Invalid parameter."),
            401: ("unauthorized", "Missing or invalid credentials."),
            404: ("not_found", "No CVE with that ID."),
            429: ("rate_limited", "Too many requests."),
        }.get(exc.status_code, ("server_error", "Server error."))
        content = {"error": {"code": code, "message": message}}
    return JSONResponse(status_code=exc.status_code, content=content, headers=exc.headers)


@app.exception_handler(Exception)
async def unhandled_error(_request: Request, exc: Exception) -> JSONResponse:
    """Return a generic server error without logging request or credential data."""

    logging.getLogger(__name__).error("Unhandled API error (%s)", type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"error": {"code": "server_error", "message": "Server error."}},
    )
