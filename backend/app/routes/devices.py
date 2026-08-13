"""
Device management routes — isolation, diagnostics, and recovery.
"""
import asyncio
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from app.core.auth import require_admin, get_current_user
from app.core.storage_factory import get_storage
from app.models.schemas import UserAccount
from app.services import enforcement
from app.services.diagnostics_engine import run_diagnostics

router = APIRouter(prefix="/api/devices", tags=["devices"])


@router.post("/{device_id}/isolate")
async def isolate_device(device_id: str, admin: UserAccount = Depends(require_admin)):
    storage = get_storage()
    device = await storage.get_device(device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    recent_flows = await storage.get_flows_for_device(device_id, limit=500)
    device_ips = list({f.local_ip for f in recent_flows if f.local_ip})
    if not device_ips:
        raise HTTPException(status_code=422, detail="No IP addresses found for this device")

    block_results = []
    for ip in device_ips:
        result = await asyncio.to_thread(enforcement.block_ip, ip)
        block_results.append({"ip": ip, "success": result.success, "detail": result.detail})

    isolation = {
        "device_id":    device_id,
        "isolated_by":  admin.username,
        "isolated_at":  datetime.now(timezone.utc).isoformat(),
        "device_ips":   device_ips,
        "block_results": block_results,
        "status":       "isolated",
    }
    await storage.set_device_isolation(device_id, isolation)

    return {
        "message":   f"Device '{device_id}' isolated from the network.",
        "isolation": isolation,
        "commands": {
            "windows": [f'netsh advfirewall firewall add rule name="WillSentinel-Isolate-{ip}" '
                        f'dir=out action=block remoteip={ip} enable=yes' for ip in device_ips],
            "linux":   [f"iptables -A OUTPUT -d {ip} -j DROP" for ip in device_ips],
        },
    }


@router.get("/{device_id}/diagnostics")
async def run_device_diagnostics(device_id: str, _: UserAccount = Depends(require_admin)):
    storage = get_storage()
    device = await storage.get_device(device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    flows = await storage.get_flows_for_device(device_id, limit=5000)
    report = await asyncio.to_thread(run_diagnostics, device_id, flows)
    return report


@router.post("/{device_id}/recover")
async def recover_device(device_id: str, admin: UserAccount = Depends(require_admin)):
    storage = get_storage()
    isolation = await storage.get_device_isolation(device_id)
    if not isolation:
        raise HTTPException(status_code=422, detail="Device is not currently isolated")

    device_ips = isolation.get("device_ips", [])
    unblock_results = []
    for ip in device_ips:
        result = await asyncio.to_thread(enforcement.unblock_ip, ip)
        unblock_results.append({"ip": ip, "success": result.success})

    await storage.clear_device_isolation(device_id)

    return {
        "message":         f"Device '{device_id}' recovered and re-added to network monitoring.",
        "unblock_results": unblock_results,
        "recovered_by":    admin.username,
        "recovered_at":    datetime.now(timezone.utc).isoformat(),
        "checklist": [
            "Confirm AV/EDR scan shows clean",
            "Patch the vulnerability that was exploited",
            "Reset all credentials used on this device",
            "Monitor device closely for 48 hours post-recovery",
            "Review and close any open incident tickets",
        ],
    }


@router.get("/{device_id}/isolation-status")
async def get_isolation_status(device_id: str, _: UserAccount = Depends(get_current_user)):
    storage = get_storage()
    isolation = await storage.get_device_isolation(device_id)
    return {"device_id": device_id, "isolated": isolation is not None, "isolation": isolation}
