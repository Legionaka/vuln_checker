"""Health endpoint for the public API."""

from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.db import get_db

router = APIRouter(tags=["health"])


@router.get(
    "/health",
    response_model=None,
    responses={500: {"description": "Database unavailable"}},
)
def health(db: Annotated[Session, Depends(get_db)]) -> dict[str, str] | JSONResponse:
    """Report service health after checking PostgreSQL connectivity."""

    try:
        db.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "database_unavailable", "message": "Database unavailable."}},
        )
    return {"status": "ok", "database": "ok"}
