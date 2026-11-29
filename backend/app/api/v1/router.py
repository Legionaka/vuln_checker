"""Version 1 route registration."""

from fastapi import APIRouter

from app.api.v1.cves import router as cves_router
from app.api.v1.cves import search_router
from app.api.v1.health import router as health_router

router = APIRouter()
router.include_router(health_router)
router.include_router(cves_router)
router.include_router(search_router)
