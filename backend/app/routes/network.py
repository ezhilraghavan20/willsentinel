"""
Network-wide device inventory — powered by nmap scan results pushed
by the collector's NetworkScanner module.
"""
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Header

from app.core.config import get_settings
from app.core.storage_factory import get_storage
from app.core.auth import require_page_access, get_current_user
from app.models.schemas import NetworkScanPayload, DiscoveredDevice, UserAccount

router = APIRouter(prefix="/api/network", tags=["network"])


async def verify_collector_key(x_collector_key: str = Header(...)) -> None:
    settings = get_settings()
    if x_collector_key != settings.COLLECTOR_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid collector API key")


@router.post("/devices", status_code=202)
async def ingest_scan_results(
    payload: NetworkScanPayload,
    _: None = Depends(verify_collector_key),
):
    """
    Receives nmap scan results from the collector's NetworkScanner.
    Stores each discovered device, preserving first_seen timestamps.
    """
    storage  = get_storage()
    now      = datetime.now(timezone.utc)
    upserted = 0

    for device in payload.devices:
        existing = await storage.get_discovered_device(device.ip)
        device.first_seen = existing.first_seen if existing else now
        device.last_seen  = now
        await storage.upsert_discovered_device(device)
        upserted += 1

    return {"accepted": upserted}


@router.get("/devices", response_model=list[DiscoveredDevice])
async def list_discovered_devices(
    user: UserAccount = Depends(require_page_access("devices")),
):
    """Returns all network-wide devices discovered by nmap."""
    storage = get_storage()
    devices = await storage.get_discovered_devices()

    # Non-admin users: only return devices in their allowed_devices list
    if user.role.value != "admin" and user.permissions.allowed_devices is not None:
        allowed = set(user.permissions.allowed_devices)
        devices = [d for d in devices if d.ip in allowed or d.hostname in allowed]

    return sorted(devices, key=lambda d: d.ip)
