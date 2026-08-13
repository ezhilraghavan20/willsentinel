import asyncio
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings
from app.core.seed import seed_default_admin
from app.services.retention import retention_loop
from app.routes import auth, flows, dashboard, security, services, live, devices, threat_intel

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await seed_default_admin()
    task = asyncio.create_task(retention_loop())
    yield
    task.cancel()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title=settings.APP_NAME, version="1.0.0", lifespan=lifespan)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(auth.router)
    app.include_router(flows.router)
    app.include_router(dashboard.router)
    app.include_router(security.router)
    app.include_router(services.router)
    app.include_router(live.router)
    app.include_router(devices.router)
    app.include_router(threat_intel.router)

    @app.get("/api/health")
    async def health():
        return {"status": "ok", "app": settings.APP_NAME}

    return app


app = create_app()
