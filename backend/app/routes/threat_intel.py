"""
Threat Intelligence — enriches flagged IPs from live flow data.
Aggregates suspicious IPs from recent flows, enriches with geo/ASN/WHOIS,
and shows which devices contacted them and how.
"""
import asyncio
from collections import defaultdict
from datetime import datetime, timezone, timedelta

import httpx
from fastapi import APIRouter, Depends, HTTPException

from app.core.auth import get_current_user, require_page_access
from app.core.storage_factory import get_storage
from app.models.schemas import UserAccount
from app.services.geoip import lookup_ip

router = APIRouter(prefix="/api/threat-intel", tags=["threat-intel"])


async def _ip_reputation(ip: str, client: httpx.AsyncClient) -> dict:
    """ip-api.com — free, no key, returns org/ASN/proxy/hosting flags."""
    try:
        r = await client.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,countryCode,city,isp,org,as,asname,proxy,hosting,mobile,reverse"},
            timeout=3.0,
        )
        if r.status_code == 200:
            d = r.json()
            if d.get("status") == "success":
                return d
    except Exception:
        pass
    return {}


@router.get("/flagged-ips")
async def get_flagged_ips(
    hours: int = 24,
    user: UserAccount = Depends(require_page_access("threat_intel")),
):
    """
    Returns all unique IPs that appeared in high/critical flows in the last N hours,
    enriched with geo, ASN, org, and risk flags.
    Each entry includes which devices contacted it and the highest threat level seen.
    """
    storage = get_storage()
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    flows = await storage.get_recent_flows(limit=50000, since=since)

    # Only care about flagged flows to external IPs
    def is_private(ip):
        try:
            p = [int(x) for x in ip.split(".")]
            return p[0] in (10, 127) or (p[0]==172 and 16<=p[1]<=31) or (p[0]==192 and p[1]==168)
        except Exception:
            return False

    flagged = [f for f in flows if f.threat_level.value in ("medium","high","critical") and not is_private(f.remote_ip)]

    # Aggregate per IP
    ip_data: dict[str, dict] = defaultdict(lambda: {
        "ip": "", "hit_count": 0, "devices": set(),
        "highest_level": "medium", "threat_types": set(),
        "reasons": [], "first_seen": None, "last_seen": None,
    })
    level_order = {"medium": 0, "high": 1, "critical": 2}

    for f in flagged:
        entry = ip_data[f.remote_ip]
        entry["ip"] = f.remote_ip
        entry["hit_count"] += 1
        entry["devices"].add(f.device_id)
        if level_order.get(f.threat_level.value, 0) > level_order.get(entry["highest_level"], 0):
            entry["highest_level"] = f.threat_level.value
        if f.threat_type and f.threat_type.value != "none":
            entry["threat_types"].add(f.threat_type.value)
        if f.threat_reasons:
            for r in f.threat_reasons[:2]:
                if r not in entry["reasons"]:
                    entry["reasons"].append(r)
        ts = f.observed_at
        if entry["first_seen"] is None or ts < entry["first_seen"]:
            entry["first_seen"] = ts
        if entry["last_seen"] is None or ts > entry["last_seen"]:
            entry["last_seen"] = ts

    if not ip_data:
        return {"flagged_ips": [], "total": 0, "hours": hours}

    # Sort by severity then hit count
    sorted_ips = sorted(
        ip_data.values(),
        key=lambda x: (level_order.get(x["highest_level"], 0), x["hit_count"]),
        reverse=True,
    )[:50]  # top 50

    # Enrich with geo/reputation in parallel
    unique_ips = [e["ip"] for e in sorted_ips]
    async with httpx.AsyncClient() as client:
        rep_results = await asyncio.gather(*[_ip_reputation(ip, client) for ip in unique_ips])
    rep_map = dict(zip(unique_ips, rep_results))

    result = []
    for entry in sorted_ips:
        ip = entry["ip"]
        rep = rep_map.get(ip, {})
        flags = []
        if rep.get("proxy"): flags.append("Proxy/VPN/Tor")
        if rep.get("hosting"): flags.append("Datacenter/Hosting")
        is_blocked = await storage.is_blocked(ip)
        result.append({
            "ip":             ip,
            "hit_count":      entry["hit_count"],
            "devices":        list(entry["devices"]),
            "highest_level":  entry["highest_level"],
            "threat_types":   list(entry["threat_types"]),
            "reasons":        entry["reasons"][:3],
            "first_seen":     entry["first_seen"].isoformat() if entry["first_seen"] else None,
            "last_seen":      entry["last_seen"].isoformat() if entry["last_seen"] else None,
            "country":        rep.get("country"),
            "country_code":   rep.get("countryCode"),
            "city":           rep.get("city"),
            "isp":            rep.get("isp"),
            "org":            rep.get("org"),
            "asn":            rep.get("as"),
            "asn_name":       rep.get("asname"),
            "reverse_dns":    rep.get("reverse"),
            "is_proxy":       rep.get("proxy", False),
            "is_hosting":     rep.get("hosting", False),
            "flags":          flags,
            "is_blocked":     is_blocked,
        })

    return {
        "flagged_ips": result,
        "total":       len(result),
        "hours":       hours,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/ip/{ip}")
async def get_ip_detail(ip: str, _: UserAccount = Depends(get_current_user)):
    """
    Deep-dive on a single IP: all flows involving it, full reputation data,
    block status, and timeline.
    """
    storage = get_storage()
    flows = await storage.get_recent_flows(limit=50000)
    ip_flows = [f for f in flows if f.remote_ip == ip]

    async with httpx.AsyncClient() as client:
        rep = await _ip_reputation(ip, client)

    is_blocked = await storage.is_blocked(ip)

    timeline = sorted([
        {
            "ts":           f.observed_at.isoformat(),
            "device":       f.device_id,
            "port":         f.remote_port,
            "protocol":     f.protocol,
            "threat_level": f.threat_level.value,
            "threat_type":  f.threat_type.value if f.threat_type else None,
            "score":        f.threat_score,
        }
        for f in ip_flows
    ], key=lambda x: x["ts"], reverse=True)[:200]

    devices = list({f.device_id for f in ip_flows})
    ports   = list({f.remote_port for f in ip_flows})
    levels  = {f.threat_level.value for f in ip_flows}
    highest = max(levels, key=lambda l: {"none":0,"low":1,"medium":2,"high":3,"critical":4}.get(l,0)) if levels else "none"

    return {
        "ip":           ip,
        "is_blocked":   is_blocked,
        "total_flows":  len(ip_flows),
        "devices":      devices,
        "ports_used":   sorted(ports),
        "highest_level": highest,
        "reputation":   rep,
        "flags":        [
            "Proxy/VPN/Tor" if rep.get("proxy") else None,
            "Datacenter/Hosting IP" if rep.get("hosting") else None,
        ],
        "timeline":     timeline,
    }
