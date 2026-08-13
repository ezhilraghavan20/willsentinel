from datetime import datetime, timedelta, timezone
from collections import Counter
from fastapi import APIRouter, Depends, Query, HTTPException

from app.core.auth import get_current_user, require_page_access
from app.core.storage_factory import get_storage
from app.models.schemas import DashboardStats, FlowRecord, DeviceSummary, UserAccount, MarkFalsePositiveRequest
from app.services import threat_engine
from app.services.anomaly_engine import get_model_status

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/stats", response_model=DashboardStats)
async def get_dashboard_stats(user: UserAccount = Depends(require_page_access("dashboard"))):
    storage = get_storage()
    devices = await storage.get_devices()
    since = datetime.now(timezone.utc) - timedelta(hours=1)
    recent_flows = await storage.get_recent_flows(limit=5000, since=since)

    # Apply device-level access scoping for restricted users
    if user.role.value != "admin" and user.permissions.allowed_devices is not None:
        allowed = set(user.permissions.allowed_devices)
        devices = [d for d in devices if d.device_id in allowed]
        recent_flows = [f for f in recent_flows if f.device_id in allowed]

    blocked = await storage.get_blocked_ips()

    threat_counts = Counter(f.threat_level.value for f in recent_flows)
    type_counts = Counter(f.threat_type.value for f in recent_flows if f.threat_type.value != "none")
    talker_counts = Counter(f.remote_ip for f in recent_flows)
    top_talkers = [
        {"ip": ip, "connections": count}
        for ip, count in talker_counts.most_common(8)
    ]
    critical = [f for f in recent_flows if f.threat_level.value in ("high", "critical")][:10]

    return DashboardStats(
        total_devices=len(devices),
        active_connections=sum(d.active_connections for d in devices),
        flows_last_hour=len(recent_flows),
        blocked_ips_count=len(blocked),
        threats_by_level=dict(threat_counts),
        threats_by_type=dict(type_counts),
        top_talkers=top_talkers,
        recent_critical=critical,
    )


@router.get("/flows", response_model=list[FlowRecord])
async def get_flows(
    limit: int = Query(100, le=1000),
    device_id: str | None = None,
    threat_level: str | None = None,
    threat_type: str | None = None,
    min_confidence: float | None = Query(None, ge=0, le=1),
    user: UserAccount = Depends(require_page_access("flows")),
):
    storage = get_storage()
    if device_id:
        flows = await storage.get_flows_for_device(device_id, limit=limit)
    else:
        flows = await storage.get_recent_flows(limit=limit)

    # Device-level access scoping
    if user.role.value != "admin" and user.permissions.allowed_devices is not None:
        allowed = set(user.permissions.allowed_devices)
        flows = [f for f in flows if f.device_id in allowed]

    if threat_level:
        flows = [f for f in flows if f.threat_level.value == threat_level]
    if threat_type:
        flows = [f for f in flows if f.threat_type.value == threat_type]
    if min_confidence is not None:
        flows = [f for f in flows if f.confidence >= min_confidence]

    return flows


@router.get("/flows/{flow_id}", response_model=FlowRecord)
async def get_flow_detail(flow_id: str, user: UserAccount = Depends(require_page_access("flows"))):
    storage = get_storage()
    flow = await storage.get_flow_by_id(flow_id)
    if not flow:
        raise HTTPException(status_code=404, detail="Flow not found")
    if user.role.value != "admin" and user.permissions.allowed_devices is not None:
        if flow.device_id not in user.permissions.allowed_devices:
            raise HTTPException(status_code=403, detail="You don't have access to this device's data.")
    return flow


@router.post("/flows/{flow_id}/false-positive", response_model=FlowRecord)
async def mark_false_positive(flow_id: str, admin: UserAccount = Depends(require_page_access("flows"))):
    """
    Admin feedback loop: marking a flow as a false positive actually
    suppresses future scoring for this exact (remote_ip, threat_type)
    pattern -- not just a cosmetic flag. This is the real mechanism behind
    "the system adapts" promised for error reduction.
    """
    storage = get_storage()
    flow = await storage.get_flow_by_id(flow_id)
    if not flow:
        raise HTTPException(status_code=404, detail="Flow not found")

    updated = await storage.mark_flow_false_positive(flow_id, admin.username)
    if flow.threat_type.value != "none":
        threat_engine.mark_false_positive(flow.remote_ip, flow.threat_type.value)
    return updated


@router.get("/devices", response_model=list[DeviceSummary])
async def get_devices(user: UserAccount = Depends(require_page_access("devices"))):
    storage = get_storage()
    devices = await storage.get_devices()
    if user.role.value != "admin" and user.permissions.allowed_devices is not None:
        allowed = set(user.permissions.allowed_devices)
        devices = [d for d in devices if d.device_id in allowed]
    return devices


@router.get("/anomaly-model-status")
async def anomaly_model_status(_: UserAccount = Depends(get_current_user)):
    """Lets the dashboard show whether the ML layer is actually active yet,
    rather than silently doing nothing during its cold-start period."""
    return get_model_status()
