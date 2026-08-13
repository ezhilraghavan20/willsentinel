from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException

from app.core.auth import require_admin
from app.core.storage_factory import get_storage
from app.core.ws_manager import manager
from app.models.schemas import BlockedIP, UserAccount
from app.services import enforcement
from app.core.config import get_settings

router = APIRouter(prefix="/api/security", tags=["security"])


@router.post("/block-ip", response_model=BlockedIP)
async def block_ip(ip: str, reason: str = "Manually blocked by admin", admin: UserAccount = Depends(require_admin)):
    storage = get_storage()
    settings = get_settings()

    result = enforcement.block_ip(ip)
    if not result.success:
        raise HTTPException(
            status_code=422,
            detail=f"Could not enforce block: {result.detail}",
        )

    record = BlockedIP(
        ip=ip,
        reason=reason,
        blocked_by=admin.username,
        blocked_at=datetime.now(timezone.utc),
        active=True,
        enforcement_backend=result.backend,
        enforcement_detail=result.detail,
    )
    await storage.block_ip(record)
    await manager.broadcast({"type": "ip_blocked", "ip": ip, "reason": reason})
    return record


@router.post("/unblock-ip")
async def unblock_ip(ip: str, admin: UserAccount = Depends(require_admin)):
    storage = get_storage()
    result = enforcement.unblock_ip(ip)
    await storage.unblock_ip(ip)
    await manager.broadcast({"type": "ip_unblocked", "ip": ip})
    return {"ip": ip, "enforcement_success": result.success, "detail": result.detail}


@router.get("/blocked-ips", response_model=list[BlockedIP])
async def list_blocked_ips(admin: UserAccount = Depends(require_admin)):
    storage = get_storage()
    return await storage.get_blocked_ips()
