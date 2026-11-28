"""
FlagGuard - Feature Flag & Rollout Management System
Main FastAPI Application Entrypoint.
"""

import os
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.database import engine, SessionLocal, Base
from app.models import User
from app.auth import hash_password
from app.routes.auth_routes import router as auth_router
from app.routes.admin_routes import router as admin_router
from app.routes.dev_routes import router as dev_router
from app.routes.public_routes import router as public_router

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"


def seed_default_admin():
    """Seeds the default admin user if not already present in the database."""
    db = SessionLocal()
    try:
        admin_email = os.getenv("ADMIN_EMAIL", "admin@flagguard.io").strip().lower()
        admin_password = os.getenv("ADMIN_PASSWORD", "Admin@123")
        admin = db.query(User).filter(User.email == admin_email).first()
        if not admin:
            admin = User(
                full_name="System Admin",
                email=admin_email,
                password_hash=hash_password(admin_password),
                role="admin",
                is_active=True
            )
            db.add(admin)
            db.commit()
            print(f"[FlagGuard] Seeded default administrator: {admin_email}")
        else:
            print(f"[FlagGuard] Administrator '{admin_email}' already initialized.")
    except Exception as exc:
        print(f"[FlagGuard] Warning during admin seed: {exc}")
        db.rollback()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan handler.
    Auto-creates all PostgreSQL tables on startup and seeds the default admin user.
    """
    print("[FlagGuard] Starting up: initializing database tables...")
    Base.metadata.create_all(bind=engine)
    seed_default_admin()
    yield
    print("[FlagGuard] Shutting down application.")


app = FastAPI(
    title="FlagGuard API",
    description="Production-grade Feature Flag & Rollout Management System with Auto-Kill Switch",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc"
)

# Cross-Origin Resource Sharing (CORS) Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_no_cache_headers(request, call_next):
    """Enforces no-store cache control headers on all API endpoints for real-time consistency."""
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Pragma"] = "no-cache"
    return response

# Include API Routers
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(dev_router)
app.include_router(public_router)


# -----------------------------------------------------------------------------
# Static Files & UI Page Routes
# -----------------------------------------------------------------------------
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    if (STATIC_DIR / "css").exists():
        app.mount("/css", StaticFiles(directory=str(STATIC_DIR / "css")), name="css")
    if (STATIC_DIR / "js").exists():
        app.mount("/js", StaticFiles(directory=str(STATIC_DIR / "js")), name="js")


@app.get("/", include_in_schema=False)
def serve_root():
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/index.html", include_in_schema=False)
def serve_index():
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/admin.html", include_in_schema=False)
def serve_admin():
    return FileResponse(str(STATIC_DIR / "admin.html"))


@app.get("/dashboard.html", include_in_schema=False)
def serve_dashboard():
    return FileResponse(str(STATIC_DIR / "dashboard.html"))


@app.get("/api/health", tags=["Health"], summary="System & Database Health Check")
def health_check():
    """Health check endpoint running a lightweight SELECT 1 against PostgreSQL."""
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "status": "healthy",
                "database": "connected",
                "service": "FlagGuard API",
                "version": "1.0.0"
            }
        )
    except Exception as exc:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "unhealthy",
                "database": "unreachable",
                "service": "FlagGuard API",
                "detail": str(exc)
            }
        )
