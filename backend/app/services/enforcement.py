"""
IP enforcement -- where "block this IP" actually takes effect.

Two backends, selected by settings.ENFORCEMENT_BACKEND:

  "local"  (default, what actually works today)
      Blocks the IP on THIS machine's OS firewall:
        - Windows: `netsh advfirewall firewall add rule ...`
        - Linux:   `iptables -I INPUT -s <ip> -j DROP`
      This is real enforcement -- traffic from that IP to this machine is
      genuinely dropped. It's scoped to one machine because that's the only
      enforcement point that exists without real network hardware.

  "router" (stub, ready for credentials later)
      Intended to push a block rule to a router/firewall (e.g. pfSense/
      OPNsense REST API, or iptables over SSH to a gateway box) so the block
      applies to the WHOLE organization network, not just one machine.
      Not wired to real hardware -- raises a clear NotImplementedError-style
      result so the dashboard can show "queued, no router configured" rather
      than silently pretending it worked.

Both backends require the process to run with sufficient privileges
(Administrator on Windows, root/sudo on Linux) to modify firewall rules.
If those privileges are missing, the failure is caught and surfaced --
never swallowed into a false "success".
"""
import platform
import subprocess
import logging
from dataclasses import dataclass

from app.core.config import get_settings

logger = logging.getLogger("willsentinel.enforcement")


@dataclass
class EnforcementResult:
    success: bool
    detail: str
    backend: str


def _is_valid_ip_format(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def block_ip_local(ip: str) -> EnforcementResult:
    """Blocks an IP on this machine's own OS firewall. Real, immediate effect."""
    if not _is_valid_ip_format(ip):
        return EnforcementResult(False, f"'{ip}' is not a valid IPv4 address.", "local")

    system = platform.system()
    try:
        if system == "Windows":
            rule_name = f"WillSentinel-Block-{ip}"
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=in", "action=block",
                f"remoteip={ip}", "enable=yes",
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                return EnforcementResult(True, f"Blocked via Windows Firewall (rule: {rule_name})", "local")
            return EnforcementResult(
                False,
                f"netsh failed (exit {result.returncode}): {result.stderr.strip() or result.stdout.strip()}. "
                "This usually means the app isn't running as Administrator.",
                "local",
            )

        elif system == "Linux":
            cmd = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                return EnforcementResult(True, f"Blocked via iptables (INPUT DROP rule added for {ip})", "local")
            return EnforcementResult(
                False,
                f"iptables failed (exit {result.returncode}): {result.stderr.strip()}. "
                "This usually means the app isn't running with sudo/root.",
                "local",
            )

        else:
            return EnforcementResult(False, f"Local enforcement isn't implemented for {system}.", "local")

    except FileNotFoundError:
        return EnforcementResult(
            False,
            "Firewall command not found on this system (netsh/iptables unavailable).",
            "local",
        )
    except subprocess.TimeoutExpired:
        return EnforcementResult(False, "Firewall command timed out.", "local")
    except Exception as e:
        logger.exception("Unexpected error during local IP block")
        return EnforcementResult(False, f"Unexpected error: {e}", "local")


def unblock_ip_local(ip: str) -> EnforcementResult:
    system = platform.system()
    try:
        if system == "Windows":
            rule_name = f"WillSentinel-Block-{ip}"
            cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return EnforcementResult(result.returncode == 0, result.stdout or result.stderr, "local")

        elif system == "Linux":
            cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return EnforcementResult(result.returncode == 0, result.stdout or result.stderr, "local")

        return EnforcementResult(False, f"Local enforcement isn't implemented for {system}.", "local")
    except Exception as e:
        return EnforcementResult(False, f"Unexpected error: {e}", "local")


def block_ip_router(ip: str) -> EnforcementResult:
    """
    Stub for org-wide blocking via a real router/firewall API.
    Wire this up once you have router credentials -- e.g. pfSense/OPNsense
    REST API, or paramiko SSH + iptables on a gateway box.
    """
    settings = get_settings()
    if not settings.ROUTER_HOST:
        return EnforcementResult(
            False,
            "No router configured (ROUTER_HOST not set). Add router credentials to "
            ".env to enable organization-wide blocking. Falling back to local enforcement.",
            "router",
        )
    # Real implementation goes here once hardware is available, e.g.:
    #   requests.post(f"https://{settings.ROUTER_HOST}/api/firewall/rule", ...)
    return EnforcementResult(False, "Router backend configured but not yet implemented.", "router")


def block_ip(ip: str) -> EnforcementResult:
    settings = get_settings()
    if settings.ENFORCEMENT_BACKEND == "router":
        result = block_ip_router(ip)
        if result.success:
            return result
        # graceful fallback so the demo still does something real
        logger.info("Router enforcement unavailable, falling back to local firewall for %s", ip)
        return block_ip_local(ip)
    return block_ip_local(ip)


def unblock_ip(ip: str) -> EnforcementResult:
    settings = get_settings()
    if settings.ENFORCEMENT_BACKEND == "router":
        # Same fallback logic would apply here once router unblock is implemented.
        pass
    return unblock_ip_local(ip)
