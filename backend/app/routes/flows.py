"""
Flow ingestion endpoint — receives data from collector agents.
Protected by a shared API key (X-Collector-Key header).

Optimisations:
  - Accepts gzip Content-Encoding — 70-80% smaller payloads
  - Blocked IP set pre-loaded once per batch (not per flow)
  - All scoring in a single asyncio.to_thread() call (CPU-bound)
  - GeoIP resolved concurrently via asyncio.gather()
  - Device summary throttled: max once per device per 30s
  - WebSocket broadcast only on critical alerts or large batches
  - Hard batch cap: 500 flows
"""
import asyncio
import gzip
import json
import time
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Header, Depends, Request

from app.core.config import get_settings
from app.core.storage_factory import get_storage
from app.core.storage import new_flow_id
from app.core.ws_manager import manager
from app.models.schemas import FlowIn, FlowRecord, DeviceSummary
from app.services.hybrid_scorer import score_flow
from app.services.geoip import lookup_ip

router = APIRouter(prefix="/api/flows", tags=["flows"])

_device_summary_ts: dict[str, float] = {}
SUMMARY_THROTTLE   = 30.0
MAX_BATCH          = 500


async def verify_collector_key(x_collector_key: str = Header(...)) -> None:
    if x_collector_key != get_settings().COLLECTOR_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid collector API key")


@router.post("/ingest", status_code=202)
async def ingest_flows(request: Request, _: None = Depends(verify_collector_key)):
    raw = await request.body()
    enc = request.headers.get("content-encoding", "").lower()
    try:
        if "gzip" in enc:
            raw = await asyncio.to_thread(gzip.decompress, raw)
        flows_raw: list[dict] = json.loads(raw)
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Could not decode body: {e}")

    if not flows_raw:
        return {"accepted": 0, "alerts_raised": 0}

    flows_raw = flows_raw[:MAX_BATCH]
    try:
        flows = [FlowIn(**f) for f in flows_raw]
    except Exception as e:
        raise HTTPException(status_code=422, detail=f"Validation error: {e}")

    storage = get_storage()

    # Pre-load blocked IPs once per batch
    blocked_list = await storage.get_blocked_ips()
    blocked_ips  = {b.ip for b in blocked_list if b.active}

    # Batch GeoIP — all unique public IPs in one parallel round
    unique_ips  = list({f.remote_ip for f in flows})
    geo_results = await asyncio.gather(*[lookup_ip(ip) for ip in unique_ips])
    geo_cache   = dict(zip(unique_ips, geo_results))

    # Score all flows in thread pool — CPU-bound, must not block event loop
    def _score_batch(flow_list):
        return [score_flow(f) for f in flow_list]

    scores = await asyncio.to_thread(_score_batch, flows)

    # Build records + persist
    accepted, critical_alerts = 0, []
    device_counts: dict[str, int] = {}

    for flow_in, scoring in zip(flows, scores):
        country, org = geo_cache.get(flow_in.remote_ip, (None, None))
        record = FlowRecord(
            id=new_flow_id(),
            **flow_in.model_dump(),
            **scoring,
            remote_country=country,
            remote_org=org,
            is_blocked=flow_in.remote_ip in blocked_ips,
        )
        await storage.save_flow(record)
        accepted += 1
        device_counts[flow_in.device_id] = device_counts.get(flow_in.device_id, 0) + 1
        if record.threat_level.value in ("high", "critical"):
            critical_alerts.append(record)

    # Device summary — throttled to once per 30s per device
    now_ts = time.monotonic()
    for device_id in device_counts:
        if now_ts - _device_summary_ts.get(device_id, 0) < SUMMARY_THROTTLE:
            continue
        _device_summary_ts[device_id] = now_ts
        recent  = await storage.get_flows_for_device(device_id, limit=500)
        active  = sum(1 for f in recent if f.state.value == "ESTABLISHED")
        flagged = sum(1 for f in recent if f.threat_level.value != "none")
        await storage.upsert_device(DeviceSummary(
            device_id=device_id,
            last_seen=datetime.now(timezone.utc),
            active_connections=active,
            flagged_connections=flagged,
            total_bytes_sent=sum(f.bytes_sent or 0 for f in recent),
            total_bytes_recv=sum(f.bytes_recv or 0 for f in recent),
        ))

    # WebSocket — only on alerts or large batches
    if critical_alerts:
        await manager.broadcast({"type": "flows_ingested", "count": accepted})
        for alert in critical_alerts:
            await manager.broadcast({"type": "threat_alert", "flow": alert.model_dump(mode="json")})
    elif accepted >= 50:
        await manager.broadcast({"type": "flows_ingested", "count": accepted})

    return {"accepted": accepted, "alerts_raised": len(critical_alerts)}
