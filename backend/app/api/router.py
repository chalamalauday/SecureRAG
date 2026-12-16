"""Top-level FastAPI router aggregation."""
from fastapi import APIRouter

from backend.app.api.admin import router as admin_router
from backend.app.api.ask import router as ask_router
from backend.app.api.auth import router as auth_router
from backend.app.api.conversations import router as conversations_router
from backend.app.api.documents import router as documents_router
from backend.app.api.health import router as health_router
from backend.app.api.ingestion import router as ingestion_router
from backend.app.api.me import router as me_router
from backend.app.api.research import router as research_router
from backend.app.api.search import router as search_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(auth_router)
api_router.include_router(me_router)
api_router.include_router(documents_router)
api_router.include_router(ingestion_router)
api_router.include_router(search_router)
api_router.include_router(ask_router)
api_router.include_router(conversations_router)
api_router.include_router(admin_router)
api_router.include_router(research_router)
