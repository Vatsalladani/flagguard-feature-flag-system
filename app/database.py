"""
FlagGuard Database Configuration & Session Management
Compatible with SQLAlchemy 2.0, PostgreSQL (Neon, Supabase, Local), and SQLite.
"""

import os
from pathlib import Path
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy.pool import NullPool
from dotenv import load_dotenv

# Resolve project base directory and load .env (unless DATABASE_URL is pre-configured by tests)
BASE_DIR = Path(__file__).resolve().parent.parent
env_path = BASE_DIR / ".env"
if "DATABASE_URL" not in os.environ:
    if env_path.exists():
        load_dotenv(dotenv_path=env_path)
    else:
        load_dotenv()

# Detect installed PostgreSQL driver (psycopg 2 vs psycopg 3)
try:
    import psycopg2  # type: ignore # noqa: F401
    has_psycopg2 = True
except ImportError:
    has_psycopg2 = False

try:
    import psycopg  # type: ignore # noqa: F401
    has_psycopg3 = True
except ImportError:
    has_psycopg3 = False

# Fetch DATABASE_URL with fallback to local SQLite for instant zero-config runs
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./flagguard.db")

# Neon, Supabase, and Heroku often provide strings starting with postgres:// or postgresql://
# Normalize connection URI to match the installed driver:
if DATABASE_URL.startswith("postgres://"):
    target_driver = "postgresql+psycopg2://" if has_psycopg2 else "postgresql+psycopg://"
    DATABASE_URL = DATABASE_URL.replace("postgres://", target_driver, 1)
elif DATABASE_URL.startswith("postgresql://") and not DATABASE_URL.startswith("postgresql+"):
    target_driver = "postgresql+psycopg2://" if has_psycopg2 else "postgresql+psycopg://"
    DATABASE_URL = DATABASE_URL.replace("postgresql://", target_driver, 1)
elif DATABASE_URL.startswith("postgresql+psycopg://") and not has_psycopg3 and has_psycopg2:
    DATABASE_URL = DATABASE_URL.replace("postgresql+psycopg://", "postgresql+psycopg2://", 1)
elif DATABASE_URL.startswith("postgresql+psycopg2://") and not has_psycopg2 and has_psycopg3:
    DATABASE_URL = DATABASE_URL.replace("postgresql+psycopg2://", "postgresql+psycopg://", 1)

connect_args = {}
engine_kwargs = {
    "echo": False,
}

if DATABASE_URL.startswith("sqlite"):
    connect_args["check_same_thread"] = False
elif os.getenv("VERCEL"):
    # Vercel Serverless environment:
    # Use NullPool with pool_pre_ping to prevent connection leaks across cold/warm lambda invocations
    engine_kwargs.update({
        "poolclass": NullPool,
        "pool_pre_ping": True,
    })
else:
    # Optimized persistent connection pool for long-running servers (uvicorn/localhost)
    engine_kwargs.update({
        "pool_pre_ping": True,
        "pool_recycle": 300,
        "pool_size": 10,
        "max_overflow": 20
    })

engine = create_engine(DATABASE_URL, connect_args=connect_args, **engine_kwargs)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()


def get_db():
    """FastAPI dependency that yields a scoped database session."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
