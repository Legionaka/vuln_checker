"""Health endpoint for the public API."""

from typing import Annotated

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from redis import Redis
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.redis import get_redis

router = APIRouter(tags=["health"])


@router.get(
    "/health",
    response_model=None,
    responses={
        500: {
            "description": "Database or Redis unavailable",
            "content": {"application/json": {}},
        }
    },
)
def health(
    db: Annotated[Session, Depends(get_db)],
    redis: Annotated[Redis, Depends(get_redis)],
) -> dict[str, str] | JSONResponse:
    """Report service health after checking PostgreSQL and Redis connectivity."""

    try:
        db.execute(text("SELECT 1"))
    except Exception:
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "database_unavailable", "message": "Database unavailable."}},
        )
    try:
        redis.ping()
    except Exception:
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "redis_unavailable", "message": "Redis unavailable."}},
        )
    return {"status": "ok", "database": "ok", "redis": "ok"}
