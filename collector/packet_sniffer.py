"""
WillSentinel Packet Sniffer
Captures live network traffic using tshark (Wireshark's CLI engine)
via pyshark, aggregates packets into flows, and pushes them to the
WillSentinel backend — making ALL visible network devices show up
in the Live Traffic dashboard.

WHAT IT CAPTURES:
  - All traffic from/to this machine (augments psutil)
  - All broadcast/multicast/ARP traffic (reveals other devices)
  - On a hub or mirrored switch port: ALL network traffic
  - On a standard managed switch: only traffic involving this machine
    + broadcasts (this is the common home/office case)

REQUIREMENTS:
  System:  Install Wireshark (includes tshark)
    Windows: https://www.wireshark.org/download.html
    Linux:   sudo apt install tshark
             sudo usermod -aG wireshark $USER   (then re-login)
  Python:  pip install pyshark
  Access:  Admin (Windows) or root/wireshark group (Linux)

The sniffer runs in its own thread alongside the psutil collector.
"""
import logging
import os
import socket
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

import requests
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger("willsentinel.sniffer")

try:
    import pyshark
    PYSHARK_AVAILABLE = True
except ImportError:
    PYSHARK_AVAILABLE = False

try:
    import netifaces
    NETIFACES_AVAILABLE = True
except ImportError:
    NETIFACES_AVAILABLE = False

# ── Configuration ──────────────────────────────────────────────────────────────
BACKEND_URL   = os.getenv("WILLSENTINEL_BACKEND_URL",  "http://localhost:8000")
COLLECTOR_KEY = os.getenv("WILLSENTINEL_COLLECTOR_KEY", "dev-collector-key-change-me")
DEVICE_ID     = os.getenv("WILLSENTINEL_DEVICE_ID", socket.gethostname())
INTERFACE     = os.getenv("WILLSENTINEL_INTERFACE", "")     # blank = auto-detect
FLUSH_EVERY   = int(os.getenv("WILLSENTINEL_SNIFFER_FLUSH", "30"))  # seconds


def detect_interface() -> Optional[str]:
    """Auto-detect the default network interface."""
    if INTERFACE:
        return INTERFACE
    if NETIFACES_AVAILABLE:
        try:
            gws = netifaces.gateways()
            if "default" in gws and netifaces.AF_INET in gws["default"]:
                return gws["default"][netifaces.AF_INET][1]
        except Exception:
            pass
    return None   # None = pyshark picks 'any'


class FlowAggregator:
    """
    Aggregates individual packets into per-connection flow records.
    A flow = unique (src_ip, src_port, dst_ip, dst_port, protocol) 5-tuple.
    Every FLUSH_EVERY seconds the aggregated flows are pushed to the backend.
    """

    def __init__(self):
        self._flows: dict = defaultdict(lambda: {
            "bytes":        0,
            "packets":      0,
            "first_seen":   None,
            "last_seen":    None,
            "state":        "ESTABLISHED",
        })
        self._lock = threading.Lock()

    def record(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int,
               protocol: str, length: int, state: str = "ESTABLISHED") -> None:
        key = (src_ip, src_port, dst_ip, dst_port, protocol)
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            f = self._flows[key]
            f["bytes"]   += length
            f["packets"] += 1
            f["state"]    = state
            if not f["first_seen"]:
                f["first_seen"] = now
            f["last_seen"] = now

    def flush(self) -> list[dict]:
        """Snapshot current flows, clear buffer, return as FlowIn-compatible dicts."""
        with self._lock:
            snapshot = dict(self._flows)
            self._flows.clear()

        flows = []
        for (src_ip, src_port, dst_ip, dst_port, proto), stats in snapshot.items():
            # Skip localhost-only traffic
            if src_ip.startswith("127.") and dst_ip.startswith("127."):
                continue
            flows.append({
                # Each source IP becomes its own device_id so the Devices page
                # shows one card per network device, not just the collector.
                "device_id":    src_ip,
                "local_ip":     src_ip,
                "local_port":   src_port,
                "remote_ip":    dst_ip,
                "remote_port":  dst_port,
                "protocol":     proto,
                "state":        stats["state"],
                "process_name": "captured",
                "bytes_sent":   stats["bytes"],
                "bytes_recv":   0,
                "observed_at":  stats.get("first_seen") or datetime.now(timezone.utc).isoformat(),
            })
        return flows


class PacketSniffer:
    """
    Captures live packets via pyshark (tshark wrapper).
    Aggregates into flows and pushes to the backend every FLUSH_EVERY seconds.
    """

    def __init__(self):
        if not PYSHARK_AVAILABLE:
            raise RuntimeError(
                "pyshark not installed. Run: pip install pyshark\n"
                "Also install Wireshark/tshark:\n"
                "  Windows: https://www.wireshark.org/download.html\n"
                "  Linux:   sudo apt install tshark"
            )
        self._stop       = threading.Event()
        self._aggregator = FlowAggregator()
        self._iface      = detect_interface()

    # ── Packet processing ──────────────────────────────────────────────────────

    def _handle_packet(self, pkt) -> None:
        """Extract a 5-tuple + length from each captured packet."""
        try:
            if not hasattr(pkt, "ip"):
                return  # skip non-IP (ARP, etc.) for flow purposes

            src_ip = pkt.ip.src
            dst_ip = pkt.ip.dst
            length = int(pkt.length) if hasattr(pkt, "length") else 0

            if hasattr(pkt, "tcp"):
                src_port = int(pkt.tcp.srcport)
                dst_port = int(pkt.tcp.dstport)
                # Derive TCP state from flags
                flags = int(pkt.tcp.flags, 16) if hasattr(pkt.tcp, "flags") else 0
                if flags & 0x01:    state = "CLOSE_WAIT"   # FIN
                elif flags & 0x04:  state = "TIME_WAIT"    # RST
                elif flags & 0x02:  state = "SYN_SENT"     # SYN
                else:               state = "ESTABLISHED"
                proto = "TCP"
            elif hasattr(pkt, "udp"):
                src_port = int(pkt.udp.srcport)
                dst_port = int(pkt.udp.dstport)
                state    = "ESTABLISHED"
                proto    = "UDP"
            else:
                return  # skip non-TCP/UDP

            self._aggregator.record(src_ip, src_port, dst_ip, dst_port, proto, length, state)

        except Exception:
            pass   # silently drop malformed packets

    # ── Push ──────────────────────────────────────────────────────────────────

    def _push_flows(self) -> None:
        flows = self._aggregator.flush()
        if not flows:
            return
        try:
            resp = requests.post(
                f"{BACKEND_URL}/api/flows/ingest",
                json=flows,
                headers={"X-Collector-Key": COLLECTOR_KEY},
                timeout=10,
            )
            if resp.status_code == 202:
                result = resp.json()
                logger.info("Sniffer pushed %d captured flows (%d alerts)",
                            len(flows), result.get("alerts_raised", 0))
            else:
                logger.warning("Backend returned %d for sniffer flows", resp.status_code)
        except requests.exceptions.ConnectionError:
            logger.error("Backend unreachable — captured flows dropped")
        except Exception as e:
            logger.error("Push failed: %s", e)

    def _flush_loop(self) -> None:
        """Background thread: push accumulated flows every FLUSH_EVERY seconds."""
        while not self._stop.is_set():
            self._stop.wait(timeout=FLUSH_EVERY)
            self._push_flows()

    # ── Main capture loop ──────────────────────────────────────────────────────

    def run(self) -> None:
        iface_str = self._iface or "all interfaces"
        logger.info("Packet sniffer starting on %s (flushing every %ds)", iface_str, FLUSH_EVERY)

        # Start background flush thread
        flush_thread = threading.Thread(target=self._flush_loop, daemon=True)
        flush_thread.start()

        # BPF/display filter: only IPv4 TCP and UDP, skip localhost
        display_filter = "ip and (tcp or udp) and not loopback"

        try:
            capture = pyshark.LiveCapture(
                interface=self._iface,
                display_filter=display_filter,
            )
            for pkt in capture.sniff_continuously():
                if self._stop.is_set():
                    capture.close()
                    break
                self._handle_packet(pkt)

        except Exception as e:
            logger.error("Packet capture error: %s", e)
            logger.info(
                "Troubleshooting:\n"
                "  Windows: Run collector terminal as Administrator\n"
                "  Linux:   Run as root or add user to 'wireshark' group:\n"
                "           sudo usermod -aG wireshark $USER  (then re-login)\n"
                "           Also: sudo setcap cap_net_raw+eip $(which tshark)\n"
                "  Verify tshark is installed: tshark --version"
            )

    def stop(self) -> None:
        self._stop.set()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    PacketSniffer().run()
