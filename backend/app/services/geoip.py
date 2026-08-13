"""
Best-effort IP geolocation for the dashboard ("this connection is going to
Russia" is a lot more useful to look at than a bare IP). Uses ip-api.com's
free tier (45 req/min, no key needed) -- fine for a 20-50 device org, not
fine for high-frequency production use, where you'd swap in a paid feed or
a local MaxMind GeoLite2 database (also a clean swap point later).

Private/local IPs are skipped immediately -- no point looking up 192.168.x.x.
"""
import ipaddress
import logging
from typing import Optional
import httpx

logger = logging.getLogger("willsentinel.geoip")

_cache: dict[str, dict] = {}


def is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return True  # malformed -- treat as non-lookupable rather than crash


async def lookup_ip(ip: str) -> tuple[Optional[str], Optional[str]]:
    """Returns (country, org) for a public IP, or (None, None) if unavailable."""
    if is_private_ip(ip):
        return None, None

    if ip in _cache:
        cached = _cache[ip]
        return cached.get("country"), cached.get("org")

    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(f"http://ip-api.com/json/{ip}?fields=status,country,org")
            data = resp.json()
            if data.get("status") == "success":
                _cache[ip] = data
                return data.get("country"), data.get("org")
    except Exception:
        logger.debug("GeoIP lookup failed for %s", ip)

    _cache[ip] = {}
    return None, None
