"""VulnScope FastAPI application entry point."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app.api import auth, dashboard, findings, reports, scans
from app.config import get_settings
from app.database import init_db
from app.utils.logger import get_logger

logger = get_logger("main")
settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize database schema on startup."""
    init_db()
    logger.info("VulnScope backend started (env=%s, local_lab=%s, zap=%s)",
                settings.app_env, settings.local_lab_mode_enabled, settings.zap_enabled)
    yield
    logger.info("VulnScope backend shutting down")


app = FastAPI(
    title="VulnScope API",
    description=(
        "Modular, authorized web application vulnerability assessment platform. "
        "Provides passive/safe HTTP, TLS, cookie, CORS, HTTP method, exposure, "
        "and optional OWASP ZAP Baseline analysis with PDF reporting."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

# Configure CORS for the local frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    """Apply baseline security headers to all API responses."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/auth") else response.headers.get("Cache-Control", "no-cache")
    return response


# Register API routers
app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(findings.router)
app.include_router(dashboard.router)
app.include_router(reports.router)


@app.get("/api/health", tags=["Health"])
def health_check() -> dict[str, str]:
    """Liveness health check endpoint."""
    return {"status": "ok", "service": "VulnScope"}
