"""
WillSentinel backend configuration.

Reads everything from environment variables so the same code runs
locally (with .env), in Docker, and on Render.com without changes.
"""
import os
from functools import lru_cache
from pathlib import Path
from dotenv import load_dotenv

# Always resolve .env relative to THIS file (backend/app/core/config.py)
# so it works regardless of which directory uvicorn is launched from.
_env_path = Path(__file__).resolve().parent.parent.parent / ".env"
load_dotenv(dotenv_path=_env_path, override=True)


class Settings:
    APP_NAME: str = "WillSentinel"

    # --- Security ---
    JWT_SECRET: str = os.getenv("JWT_SECRET", "dev-secret-change-me-in-production")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "480"))

    # --- Storage backend ---
    # "memory"   -> in-process store, zero setup, perfect for the cert demo / local dev
    # "firestore" -> real Firestore, used once GOOGLE_APPLICATION_CREDENTIALS is set
    STORAGE_BACKEND: str = os.getenv("STORAGE_BACKEND", "memory")
    GOOGLE_APPLICATION_CREDENTIALS: str | None = os.getenv("GOOGLE_APPLICATION_CREDENTIALS")
    FIRESTORE_PROJECT_ID: str | None = os.getenv("FIRESTORE_PROJECT_ID")

    # --- Celery / Redis (background scoring, retention cleanup) ---
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    CELERY_ENABLED: bool = os.getenv("CELERY_ENABLED", "false").lower() == "true"

    # --- Enforcement backend ---
    # "local"  -> blocks IPs on THIS machine's OS firewall (Windows Firewall / iptables)
    #             this is the only enforcement point that is real on a single dev machine.
    # "router" -> pushes block rules to a router/firewall over SSH or REST API.
    #             not wired to real hardware yet -- stubbed, ready for credentials later.
    ENFORCEMENT_BACKEND: str = os.getenv("ENFORCEMENT_BACKEND", "local")
    ROUTER_HOST: str | None = os.getenv("ROUTER_HOST")
    ROUTER_API_KEY: str | None = os.getenv("ROUTER_API_KEY")

    # --- Collector auth ---
    # Shared secret the collector(s) use to push flow data. Simple by design --
    # this is a single-org internal tool, not a multi-tenant SaaS.
    COLLECTOR_API_KEY: str = os.getenv("COLLECTOR_API_KEY", "dev-collector-key-change-me")

    # --- Retention ---
    FLOW_RETENTION_HOURS: int = int(os.getenv("FLOW_RETENTION_HOURS", "72"))

    # --- CORS ---
    ALLOWED_ORIGINS: list[str] = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:5174").split(",")


@lru_cache
def get_settings() -> Settings:
    return Settings()
