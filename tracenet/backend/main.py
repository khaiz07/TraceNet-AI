"""FastAPI application entry point for TraceNet AI."""

from fastapi import FastAPI
import uvicorn

from tracenet.backend.routes import ai, detections, health, investigations, pcap
from tracenet.config import get_settings


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    application = FastAPI(
        title=settings.app_name,
        description=settings.app_full_name,
        version=settings.app_version,
    )
    application.include_router(health.router)
    application.include_router(pcap.router)
    application.include_router(detections.router)
    application.include_router(investigations.router)
    application.include_router(ai.router)
    return application


app = create_app()


if __name__ == "__main__":
    current_settings = get_settings()
    uvicorn.run(
        "tracenet.backend.main:app",
        host=current_settings.api_host,
        port=current_settings.api_port,
        reload=True,
    )
