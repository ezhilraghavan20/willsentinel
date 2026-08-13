"""
WillSentinel Network Scanner — pure Python, no nmap/wireshark required.

Discovery pipeline (runs in order, fastest first):
  1. Read OS ARP cache  (arp -a) — instant, shows recently seen devices
  2. TCP connect sweep  — probes common ports on all IPs in the subnet
  3. Resolve names      — reverse DNS, NetBIOS (Windows), mDNS fallback
  4. Port probe         — checks which common services are open per device
  5. Push to backend    — each discovered device + open ports → flow records

The subnet is re-detected on every scan cycle so network changes
(VPN connect, WiFi switch, DHCP renewal) are picked up automatically.

No elevated privileges required for ARP + TCP sweep.
Admin/root improves ICMP ping accuracy but is NOT mandatory.
"""
import ipaddress
import logging
import os
import re
import socket
import subprocess
import sys
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Optional

import psutil
import requests
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger("willsentinel.network_scanner")

# ─── Config ──────────────────────────────────────────────────────────────────
BACKEND_URL       = os.getenv("WILLSENTINEL_BACKEND_URL",    "http://localhost:8000")
COLLECTOR_API_KEY = os.getenv("WILLSENTINEL_COLLECTOR_KEY",  "dev-collector-key-change-me")
DEVICE_ID         = os.getenv("WILLSENTINEL_DEVICE_ID",      socket.gethostname())
SCAN_INTERVAL     = float(os.getenv("WILLSENTINEL_SCAN_INTERVAL",  "120"))   # seconds between scans
SWEEP_TIMEOUT     = float(os.getenv("WILLSENTINEL_SWEEP_TIMEOUT",  "0.4"))   # TCP connect timeout per port
SWEEP_WORKERS     = int(os.getenv("WILLSENTINEL_SWEEP_WORKERS",    "80"))    # parallel threads for sweep
RESOLVE_TIMEOUT   = float(os.getenv("WILLSENTINEL_RESOLVE_TIMEOUT","1.5"))   # DNS resolve timeout per IP
SKIP_SELF         = os.getenv("WILLSENTINEL_SKIP_SELF", "true").lower() == "true"

# Ports to probe during TCP sweep (fast check — enough to confirm host is alive)
ALIVE_PORTS  = [80, 443, 22, 445, 8080, 135, 139, 3389]
# Full service port list for open-port reporting
SERVICE_PORTS = {
    21:    "FTP",      22:   "SSH",        23:   "Telnet",
    25:    "SMTP",     53:   "DNS",         80:   "HTTP",
    110:   "POP3",     135:  "RPC",         139:  "NetBIOS",
    143:   "IMAP",     443:  "HTTPS",       445:  "SMB",
    3306:  "MySQL",    3389: "RDP",         5432: "PostgreSQL",
    5900:  "VNC",      6379: "Redis",       8080: "HTTP-alt",
    8443:  "HTTPS-alt",27017:"MongoDB",     9200: "Elasticsearch",
}


# ─── Network interface / subnet detection ────────────────────────────────────

def get_local_interfaces() -> list[dict]:
    """
    Returns all active non-loopback IPv4 interfaces with their subnet.
    Re-called every scan so VPN / WiFi changes are picked up automatically.
    """
    ifaces = []
    stats   = psutil.net_if_stats()
    for iface, addrs in psutil.net_if_addrs().items():
        # Skip interfaces that are down
        if iface in stats and not stats[iface].isup:
            continue
        for addr in addrs:
            if addr.family != socket.AF_INET:
                continue
            if addr.address.startswith("127.") or addr.address.startswith("169.254."):
                continue
            try:
                net = ipaddress.IPv4Network(
                    f"{addr.address}/{addr.netmask}", strict=False
                )
                # Skip huge networks (datacenter ranges) — only scan /16 or smaller
                if net.prefixlen < 16:
                    continue
                ifaces.append({
                    "interface":  iface,
                    "local_ip":   addr.address,
                    "network":    str(net),
                    "prefix":     net.prefixlen,
                    "host_count": net.num_addresses - 2,
                })
            except Exception:
                pass
    return ifaces


def all_subnet_ips(ifaces: list[dict]) -> list[str]:
    """All host IPs across all detected subnets, deduplicated."""
    seen = set()
    ips  = []
    for iface in ifaces:
        net = ipaddress.IPv4Network(iface["network"])
        for ip in net.hosts():
            s = str(ip)
            if s not in seen:
                seen.add(s)
                ips.append(s)
    return ips


# ─── ARP cache reader ─────────────────────────────────────────────────────────

def read_arp_cache() -> list[dict]:
    """
    Reads the OS ARP cache — instant, no packets sent.
    Returns list of {ip, mac} for all recently seen LAN devices.
    Windows: arp -a     Linux/Mac: arp -a or /proc/net/arp
    """
    devices = []
    try:
        result = subprocess.run(
            ["arp", "-a"],
            capture_output=True, text=True, timeout=5
        )
        for line in result.stdout.splitlines():
            ip_m  = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
            mac_m = re.search(r"([0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}", line)
            if not ip_m:
                continue
            ip = ip_m.group(1)
            # Skip broadcasts and invalid entries
            if ip.endswith(".255") or ip == "255.255.255.255":
                continue
            mac = mac_m.group(0).replace("-", ":").lower() if mac_m else None
            # Skip incomplete / ff:ff:ff:ff:ff:ff broadcast MAC entries
            if mac in (None, "ff:ff:ff:ff:ff:ff"):
                mac = None
            devices.append({"ip": ip, "mac": mac})
    except Exception as e:
        logger.debug("ARP cache read error: %s", e)

    # Also try /proc/net/arp on Linux for richer data
    try:
        with open("/proc/net/arp") as f:
            for line in f.readlines()[1:]:  # skip header
                parts = line.split()
                if len(parts) < 4:
                    continue
                ip, _, flags, mac = parts[0], parts[1], parts[2], parts[3]
                if flags == "0x0" or mac == "00:00:00:00:00:00":
                    continue
                if not any(d["ip"] == ip for d in devices):
                    devices.append({"ip": ip, "mac": mac})
    except FileNotFoundError:
        pass  # Windows — expected
    except Exception as e:
        logger.debug("/proc/net/arp read error: %s", e)

    return devices


# ─── TCP connect sweep ────────────────────────────────────────────────────────

def _tcp_alive(ip: str, ports: list[int], timeout: float) -> bool:
    """Returns True if ANY of the given ports accepts a TCP connection."""
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                s.close()
                return True
            s.close()
        except Exception:
            pass
    return False


def _ping_alive(ip: str) -> bool:
    """
    ICMP ping — works without root on Windows (uses system ping).
    On Linux needs root for raw ICMP; falls back to False gracefully.
    """
    try:
        flag = "-n" if sys.platform == "win32" else "-c"
        result = subprocess.run(
            ["ping", flag, "1", "-W", "1", ip] if sys.platform != "win32"
            else ["ping", "-n", "1", "-w", "500", ip],
            capture_output=True, timeout=3
        )
        return result.returncode == 0
    except Exception:
        return False


def sweep_subnet(ips: list[str], local_ips: set[str]) -> set[str]:
    """
    Parallel TCP connect sweep — finds live hosts without nmap.
    Returns set of IP addresses that responded.
    """
    live = set()
    # Always include IPs already in ARP cache
    arp_ips = {d["ip"] for d in read_arp_cache()}
    live.update(arp_ips & set(ips))

    # Skip self
    if SKIP_SELF:
        to_probe = [ip for ip in ips if ip not in local_ips and ip not in live]
    else:
        to_probe = [ip for ip in ips if ip not in live]

    logger.info("Sweeping %d IPs on the network (TCP connect + ARP) ...", len(to_probe))

    def probe(ip):
        if _tcp_alive(ip, ALIVE_PORTS, SWEEP_TIMEOUT) or _ping_alive(ip):
            return ip
        return None

    with ThreadPoolExecutor(max_workers=SWEEP_WORKERS) as pool:
        futures = {pool.submit(probe, ip): ip for ip in to_probe}
        for fut in as_completed(futures):
            result = fut.result()
            if result:
                live.add(result)

    return live


# ─── Name resolution ──────────────────────────────────────────────────────────

def resolve_name(ip: str) -> str:
    """
    Tries multiple strategies to get a human-readable name for an IP.
    1. Reverse DNS (socket.gethostbyaddr)
    2. NetBIOS name query (Windows `nbtstat -A` — Windows hostnames)
    3. Falls back to IP string if nothing resolves
    """
    # 1. Reverse DNS
    try:
        socket.setdefaulttimeout(RESOLVE_TIMEOUT)
        hostname, _, _ = socket.gethostbyaddr(ip)
        socket.setdefaulttimeout(None)
        # Strip trailing domain if it's just the IP as hostname
        if hostname and not hostname[0].isdigit():
            return hostname.split(".")[0]   # short hostname only
    except (socket.herror, socket.gaierror, socket.timeout):
        socket.setdefaulttimeout(None)

    # 2. NetBIOS on Windows — resolves Windows machine names that don't have DNS
    if sys.platform == "win32":
        try:
            result = subprocess.run(
                ["nbtstat", "-A", ip],
                capture_output=True, text=True, timeout=3
            )
            # Look for <00> UNIQUE entry = the machine name
            m = re.search(r"^\s*(\S+)\s+<00>\s+UNIQUE", result.stdout, re.M | re.I)
            if m:
                return m.group(1).strip()
        except Exception:
            pass

    # 3. mDNS / Bonjour (.local resolution) — works on most modern OSes
    try:
        mdns_host = f"{ip.replace('.', '-')}.in-addr.arpa"
        socket.setdefaulttimeout(1.0)
        hostname, _, _ = socket.gethostbyaddr(mdns_host)
        socket.setdefaulttimeout(None)
        if hostname:
            return hostname
    except Exception:
        socket.setdefaulttimeout(None)

    return ip   # last resort: show IP


def resolve_names_parallel(ips: list[str]) -> dict[str, str]:
    """Resolve all IPs to names in parallel."""
    result = {}
    with ThreadPoolExecutor(max_workers=30) as pool:
        futures = {pool.submit(resolve_name, ip): ip for ip in ips}
        for fut in as_completed(futures):
            ip = futures[fut]
            try:
                result[ip] = fut.result()
            except Exception:
                result[ip] = ip
    return result


# ─── Open port probe ──────────────────────────────────────────────────────────

def probe_open_ports(ip: str) -> list[dict]:
    """
    Checks which common service ports are open on a discovered device.
    Returns list of {port, service} dicts.
    """
    open_ports = []
    for port, service in SERVICE_PORTS.items():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(SWEEP_TIMEOUT)
            if s.connect_ex((ip, port)) == 0:
                open_ports.append({"port": port, "service": service})
            s.close()
        except Exception:
            pass
    return open_ports


# ─── Convert discovered hosts → flows ────────────────────────────────────────

def build_flows(
    ip: str,
    hostname: str,
    open_ports: list[dict],
    collector_ip: str,
    mac: Optional[str],
) -> list[dict]:
    """
    Converts a discovered device + its open ports into FlowIn-compatible
    dicts that the backend can ingest and score.

    Each open port = one flow record:
      - device_id  = hostname (or IP if unresolved)
      - local_ip   = discovered device's IP
      - local_port = the open service port
      - remote_ip  = this collector's IP (the observer)
      - state      = LISTEN
      - process    = service name
    """
    now = datetime.now(timezone.utc).isoformat()
    device_label = hostname if hostname != ip else ip

    if not open_ports:
        # Device is alive but no common ports open — send a heartbeat flow
        return [{
            "device_id":    device_label,
            "local_ip":     ip,
            "local_port":   0,
            "remote_ip":    collector_ip,
            "remote_port":  0,
            "protocol":     "ICMP",
            "state":        "OTHER",
            "process_name": f"[network device]{' MAC:' + mac if mac else ''}",
            "pid":          None,
            "bytes_sent":   0,
            "bytes_recv":   0,
            "observed_at":  now,
        }]

    flows = []
    for p in open_ports:
        flows.append({
            "device_id":    device_label,
            "local_ip":     ip,
            "local_port":   p["port"],
            "remote_ip":    collector_ip,
            "remote_port":  0,
            "protocol":     "TCP",
            "state":        "LISTEN",
            "process_name": p["service"] + (f" | MAC:{mac}" if mac else ""),
            "pid":          None,
            "bytes_sent":   0,
            "bytes_recv":   0,
            "observed_at":  now,
        })
    return flows


# ─── Push to backend (gzip) ──────────────────────────────────────────────────

def push_flows(flows: list[dict], backend_url: str, api_key: str) -> bool:
    if not flows:
        return True
    import gzip as _gzip
    payload    = json.dumps(flows).encode()
    compressed = _gzip.compress(payload, compresslevel=6)
    try:
        resp = requests.post(
            f"{backend_url}/api/flows/ingest",
            data=compressed,
            headers={
                "X-Collector-Key":  api_key,
                "Content-Type":     "application/json",
                "Content-Encoding": "gzip",
            },
            timeout=15,
        )
        if resp.status_code == 202:
            r = resp.json()
            logger.info(
                "Network scan: pushed %d flows → %d alert(s)  [%.0fB gzip]",
                len(flows), r.get("alerts_raised", 0), len(compressed),
            )
            return True
        else:
            logger.error("Backend returned %d: %s", resp.status_code, resp.text[:200])
    except requests.exceptions.ConnectionError:
        logger.error("Cannot reach backend at %s", backend_url)
    except requests.exceptions.Timeout:
        logger.error("Backend request timed out during network scan push")
    return False


# ─── Main scanner class ───────────────────────────────────────────────────────

class NetworkScanner:
    """
    Discovers and monitors all devices on the local network.
    Pure Python — no nmap or wireshark required.
    Runs as a background thread alongside the psutil collector.
    """

    def __init__(self, backend_url: str = BACKEND_URL, api_key: str = COLLECTOR_API_KEY):
        self._backend_url = backend_url
        self._api_key     = api_key
        self._known_devices: dict[str, str] = {}   # ip → hostname cache
        self._check_backend_reachable()

    def _check_backend_reachable(self):
        try:
            resp = requests.get(f"{self._backend_url}/api/health", timeout=5)
            if resp.status_code != 200:
                raise RuntimeError(f"Backend health check failed: {resp.status_code}")
        except requests.exceptions.ConnectionError:
            raise RuntimeError(f"Backend not reachable at {self._backend_url}")

    def run(self):
        logger.info(
            "Network scanner started — scanning every %.0fs, timeout=%.1fs, workers=%d",
            SCAN_INTERVAL, SWEEP_TIMEOUT, SWEEP_WORKERS
        )
        while True:
            try:
                self._scan_cycle()
            except Exception:
                logger.exception("Network scan cycle error")
            time.sleep(SCAN_INTERVAL)

    def _scan_cycle(self):
        cycle_start = time.time()

        # ── 1. Re-detect network every cycle (handles VPN/WiFi changes) ───────
        ifaces = get_local_interfaces()
        if not ifaces:
            logger.warning("No active non-loopback interfaces found — skipping scan")
            return

        local_ips    = {iface["local_ip"] for iface in ifaces}
        collector_ip = next(iter(local_ips))

        logger.info(
            "Interfaces: %s",
            ", ".join(f"{i['interface']}={i['local_ip']}/{i['prefix']} ({i['host_count']} hosts)" for i in ifaces)
        )

        # ── 2. Build IP list + discover live hosts ────────────────────────────
        all_ips  = all_subnet_ips(ifaces)
        live_ips = sweep_subnet(all_ips, local_ips)
        logger.info("Found %d live host(s) across %d address(es) checked", len(live_ips), len(all_ips))

        if not live_ips:
            return

        # ── 3. Resolve names in parallel ──────────────────────────────────────
        unresolved = [ip for ip in live_ips if ip not in self._known_devices]
        if unresolved:
            self._known_devices.update(resolve_names_parallel(unresolved))

        # ── 4. ARP cache for MAC addresses ────────────────────────────────────
        arp_entries = {d["ip"]: d.get("mac") for d in read_arp_cache()}

        # ── 5. Probe open ports + build flows (parallel) ──────────────────────
        all_flows = []

        def process_device(ip):
            hostname   = self._known_devices.get(ip, ip)
            mac        = arp_entries.get(ip)
            open_ports = probe_open_ports(ip)
            flows      = build_flows(ip, hostname, open_ports, collector_ip, mac)
            svc_names  = [p["service"] for p in open_ports] or ["alive, no common ports open"]
            logger.info("  %-16s %-30s MAC=%-17s %s", ip, hostname, mac or "unknown", ", ".join(svc_names))
            return flows

        with ThreadPoolExecutor(max_workers=20) as pool:
            futures = {pool.submit(process_device, ip): ip for ip in live_ips}
            for fut in as_completed(futures):
                try:
                    all_flows.extend(fut.result())
                except Exception as e:
                    logger.debug("Device probe error for %s: %s", futures[fut], e)

        # ── 6. Push to backend ────────────────────────────────────────────────
        if all_flows:
            push_flows(all_flows, self._backend_url, self._api_key)

        elapsed = time.time() - cycle_start
        logger.info(
            "Scan complete — %d device(s), %d flow(s) in %.1fs. Next scan in %.0fs.",
            len(live_ips), len(all_flows), elapsed, SCAN_INTERVAL
        )
