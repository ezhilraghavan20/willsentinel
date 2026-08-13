"""
WillSentinel Collector

Polls REAL, LIVE connection state from this machine's operating system using
psutil (no scapy/pyshark, no raw sockets, no root required for read-only
connection listing on most platforms -- though process-name resolution may
need elevated privileges for connections owned by other users).

This is genuinely real-time: every cycle reads the OS's actual current
connection table (same data `netstat` shows you), tags each connection with
basic metadata, and pushes it to the backend for scoring and storage.

WHY THIS ARCHITECTURE SCALES TO "THE REAL DEAL":
Today this collector watches ONE machine. When you get access to real
network hardware, you have two clean upgrade paths that don't require
touching this scoring/storage/dashboard code at all:
  1. Run this same collector on each of the 20-50 org machines (multi-agent).
  2. Replace this file with a NetFlow/IPFIX listener that ingests flow
     exports from a switch/router -- it just needs to produce the same
     FlowIn JSON shape and POST to the same /api/flows/ingest endpoint.

Run with: python collector.py
Configure via environment variables (see bottom of file / .env.example).
"""
import os
import time
import socket
import logging
from datetime import datetime, timezone

import psutil
import requests
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("willsentinel.collector")

# --- Configuration ---
BACKEND_URL = os.getenv("WILLSENTINEL_BACKEND_URL", "http://localhost:8000")
COLLECTOR_API_KEY = os.getenv("WILLSENTINEL_COLLECTOR_KEY", "dev-collector-key-change-me")
POLL_INTERVAL_SECONDS = float(os.getenv("WILLSENTINEL_POLL_INTERVAL", "5"))
DEVICE_ID = os.getenv("WILLSENTINEL_DEVICE_ID", socket.gethostname())

STATE_MAP = {
    "ESTABLISHED": "ESTABLISHED",
    "LISTEN": "LISTEN",
    "TIME_WAIT": "TIME_WAIT",
    "CLOSE_WAIT": "CLOSE_WAIT",
    "SYN_SENT": "SYN_SENT",
}


def _map_state(raw_state: str) -> str:
    return STATE_MAP.get(raw_state, "OTHER")


def _map_protocol(conn) -> str:
    if conn.type == socket.SOCK_STREAM:
        return "TCP"
    if conn.type == socket.SOCK_DGRAM:
        return "UDP"
    return "OTHER"


def _process_name(pid: int | None) -> str | None:
    if pid is None:
        return None
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


def collect_current_flows() -> list[dict]:
    """Reads the OS's live connection table right now. This is real data,
    not simulated -- it reflects whatever this machine is actually doing
    at this exact moment."""
    flows = []
    now = datetime.now(timezone.utc).isoformat()

    try:
        connections = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        logger.error(
            "Permission denied reading connection table. On Linux, run with sudo. "
            "On Windows, run as Administrator. Some connection data needs elevated access."
        )
        return []

    for conn in connections:
        # Skip connections with no remote endpoint (e.g. bare LISTEN sockets
        # with no peer yet) -- nothing meaningful to score there.
        if not conn.raddr:
            continue
        if not conn.laddr:
            continue

        flows.append({
            "device_id": DEVICE_ID,
            "local_ip": conn.laddr.ip,
            "local_port": conn.laddr.port,
            "remote_ip": conn.raddr.ip,
            "remote_port": conn.raddr.port,
            "protocol": _map_protocol(conn),
            "state": _map_state(conn.status),
            "process_name": _process_name(conn.pid),
            "pid": conn.pid,
            "bytes_sent": 0,   # psutil doesn't expose per-connection byte counts;
            "bytes_recv": 0,   # left at 0 here, real NetFlow export would populate these.
            "observed_at": now,
        })

    return flows


def push_flows(flows: list[dict]) -> bool:
    if not flows:
        return True
    try:
        resp = requests.post(
            f"{BACKEND_URL}/api/flows/ingest",
            json=flows,
            headers={"X-Collector-Key": COLLECTOR_API_KEY},
            timeout=10,
        )
        if resp.status_code == 202:
            result = resp.json()
            if result.get("alerts_raised"):
                logger.warning("%d threat alert(s) raised this cycle", result["alerts_raised"])
            return True
        elif resp.status_code == 401:
            logger.error("Backend rejected collector key -- check WILLSENTINEL_COLLECTOR_KEY matches backend's COLLECTOR_API_KEY")
        else:
            logger.error("Backend returned %d: %s", resp.status_code, resp.text)
    except requests.exceptions.ConnectionError:
        logger.error("Could not reach backend at %s -- is it running?", BACKEND_URL)
    except requests.exceptions.Timeout:
        logger.error("Backend request timed out")
    return False


def run():
    logger.info("WillSentinel Collector starting -- device_id=%s, backend=%s", DEVICE_ID, BACKEND_URL)
    logger.info("Polling real OS connection table every %.0fs", POLL_INTERVAL_SECONDS)

    while True:
        start = time.time()
        try:
            flows = collect_current_flows()
            if flows:
                logger.info("Collected %d live connections", len(flows))
                push_flows(flows)
            else:
                logger.debug("No active connections with remote peers this cycle")
        except Exception:
            logger.exception("Error during collection cycle")

        elapsed = time.time() - start
        sleep_for = max(0.0, POLL_INTERVAL_SECONDS - elapsed)
        time.sleep(sleep_for)


if __name__ == "__main__":
    run()
