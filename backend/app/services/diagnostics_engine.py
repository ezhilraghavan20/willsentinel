"""
Diagnostics Engine — predefined attack pattern analysis on device flow history.
Runs post-incident forensics when a device is isolated.
"""
from collections import defaultdict, Counter
from datetime import datetime, timezone, timedelta
from typing import Optional
from app.models.schemas import FlowRecord

# Known mining pool ports
MINING_PORTS = {3333, 4444, 5555, 7777, 9999, 14444, 45560, 3334}
# Common C2/RAT ports
C2_PORTS = {4444, 1234, 8888, 31337, 6666, 12345, 54321}
# Admin/lateral movement ports
ADMIN_PORTS = {22, 23, 135, 139, 445, 3389, 5900, 5985, 5986}
# Suspicious exfil threshold — bytes
EXFIL_THRESHOLD_MB = 50

def _is_private(ip: str) -> bool:
    try:
        parts = [int(x) for x in ip.split(".")]
        return (parts[0] == 10 or
                (parts[0] == 172 and 16 <= parts[1] <= 31) or
                (parts[0] == 192 and parts[1] == 168) or
                parts[0] == 127)
    except Exception:
        return False


def run_diagnostics(device_id: str, flows: list[FlowRecord]) -> dict:
    """
    Runs 10 predefined attack detection algorithms against the device's flow history.
    Returns a structured diagnostic report with findings, risk score, and recommendations.
    """
    if not flows:
        return {
            "device_id": device_id,
            "analysed_flows": 0,
            "findings": [],
            "risk_score": 0,
            "risk_level": "clean",
            "summary": "No flow data available for analysis.",
            "recommendations": [],
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    findings = []

    # ── 1. Outbound Port Scan ─────────────────────────────────────────────────
    outbound_ports_per_dest: dict[str, set] = defaultdict(set)
    for f in flows:
        if not _is_private(f.remote_ip) and f.protocol == "TCP":
            outbound_ports_per_dest[f.remote_ip].add(f.remote_port)
    scanners = {ip: ports for ip, ports in outbound_ports_per_dest.items() if len(ports) >= 15}
    if scanners:
        top = max(scanners, key=lambda x: len(scanners[x]))
        findings.append({
            "id": "port_scan",
            "name": "Outbound Port Scan Detected",
            "severity": "high",
            "confidence": "high",
            "detail": f"Device contacted {len(scanners[top])} distinct ports on {top}. "
                      f"Affected targets: {len(scanners)}.",
            "evidence": [f"{ip}: {len(p)} ports" for ip, p in list(scanners.items())[:5]],
            "mitre": "T1046 — Network Service Discovery",
        })

    # ── 2. Brute Force Outbound ───────────────────────────────────────────────
    conn_rate: dict[tuple, list] = defaultdict(list)
    for f in flows:
        conn_rate[(f.remote_ip, f.remote_port)].append(f.observed_at)
    brute = {}
    for key, times in conn_rate.items():
        times_sorted = sorted(times)
        for i in range(len(times_sorted) - 7):
            window = (times_sorted[i+7] - times_sorted[i]).total_seconds()
            if window <= 60:
                brute[key] = len(times_sorted)
                break
    if brute:
        top_target = max(brute, key=lambda x: brute[x])
        findings.append({
            "id": "brute_force",
            "name": "Brute Force / Credential Stuffing",
            "severity": "critical",
            "confidence": "high",
            "detail": f"Rapid repeated connections detected. "
                      f"Top target: {top_target[0]}:{top_target[1]} ({brute[top_target]} attempts).",
            "evidence": [f"{ip}:{port} × {cnt}" for (ip, port), cnt in list(brute.items())[:5]],
            "mitre": "T1110 — Brute Force",
        })

    # ── 3. Data Exfiltration ──────────────────────────────────────────────────
    exfil: dict[str, int] = defaultdict(int)
    for f in flows:
        if not _is_private(f.remote_ip) and f.bytes_sent:
            exfil[f.remote_ip] += f.bytes_sent
    large_transfers = {ip: b for ip, b in exfil.items() if b > EXFIL_THRESHOLD_MB * 1024 * 1024}
    if large_transfers:
        top_ip = max(large_transfers, key=lambda x: large_transfers[x])
        mb = large_transfers[top_ip] / (1024 * 1024)
        findings.append({
            "id": "data_exfiltration",
            "name": "Potential Data Exfiltration",
            "severity": "critical",
            "confidence": "medium",
            "detail": f"Large outbound data transfers detected. "
                      f"Largest: {mb:.1f} MB to {top_ip}.",
            "evidence": [f"{ip}: {b/(1024*1024):.1f} MB" for ip, b in list(large_transfers.items())[:5]],
            "mitre": "T1041 — Exfiltration Over C2 Channel",
        })

    # ── 4. Lateral Movement ───────────────────────────────────────────────────
    internal_admin_targets: dict[str, set] = defaultdict(set)
    for f in flows:
        if _is_private(f.remote_ip) and f.remote_port in ADMIN_PORTS:
            internal_admin_targets[f.remote_ip].add(f.remote_port)
    lateral = {ip: ports for ip, ports in internal_admin_targets.items() if len(ports) >= 2 or 445 in ports or 3389 in ports}
    if len(lateral) >= 2:
        findings.append({
            "id": "lateral_movement",
            "name": "Lateral Movement Indicators",
            "severity": "critical",
            "confidence": "high",
            "detail": f"Device is accessing admin ports on {len(lateral)} internal hosts — "
                      f"indicative of lateral movement or worm activity.",
            "evidence": [f"{ip}: {', '.join(str(p) for p in ports)}" for ip, ports in list(lateral.items())[:5]],
            "mitre": "T1021 — Remote Services",
        })

    # ── 5. C2 Beacon Detection ────────────────────────────────────────────────
    beacon_candidates = {}
    for key, times in conn_rate.items():
        if len(times) < 5:
            continue
        times_sorted = sorted(times)
        intervals = [(times_sorted[i+1] - times_sorted[i]).total_seconds()
                     for i in range(len(times_sorted) - 1)]
        if not intervals:
            continue
        avg = sum(intervals) / len(intervals)
        variance = sum((x - avg) ** 2 for x in intervals) / len(intervals)
        # Low variance (< 20% of mean) and regular interval = beacon
        if avg > 0 and (variance ** 0.5) / avg < 0.2 and 10 <= avg <= 3600:
            beacon_candidates[key] = {"interval": avg, "count": len(times), "target": key[0]}
    if beacon_candidates:
        top = max(beacon_candidates, key=lambda x: beacon_candidates[x]["count"])
        info = beacon_candidates[top]
        findings.append({
            "id": "c2_beacon",
            "name": "C2 Beacon / Malware Callback",
            "severity": "critical",
            "confidence": "high",
            "detail": f"Highly regular connection pattern detected to {info['target']} — "
                      f"avg interval {info['interval']:.0f}s, {info['count']} callbacks. "
                      f"Strongly suggests C2 malware.",
            "evidence": [f"{ip}:{port} every ~{beacon_candidates[(ip,port)]['interval']:.0f}s"
                         for (ip, port) in list(beacon_candidates.keys())[:3]],
            "mitre": "T1071 — Application Layer Protocol (C2)",
        })

    # ── 6. Cryptomining ───────────────────────────────────────────────────────
    mining_conns = [f for f in flows if f.remote_port in MINING_PORTS and not _is_private(f.remote_ip)]
    if mining_conns:
        targets = {f.remote_ip for f in mining_conns}
        findings.append({
            "id": "cryptomining",
            "name": "Cryptomining Activity",
            "severity": "high",
            "confidence": "high",
            "detail": f"Connections to known mining pool ports detected. "
                      f"{len(mining_conns)} connections to {len(targets)} mining pools.",
            "evidence": list({f"{f.remote_ip}:{f.remote_port}" for f in mining_conns})[:5],
            "mitre": "T1496 — Resource Hijacking",
        })

    # ── 7. Suspicious C2 Ports ────────────────────────────────────────────────
    c2_port_conns = [f for f in flows if f.remote_port in C2_PORTS and not _is_private(f.remote_ip)]
    if c2_port_conns and not any(f["id"] == "c2_beacon" for f in findings):
        targets = {f.remote_ip for f in c2_port_conns}
        findings.append({
            "id": "c2_ports",
            "name": "Known Malware / RAT Ports",
            "severity": "high",
            "confidence": "medium",
            "detail": f"Connections on ports commonly used by RATs and backdoors "
                      f"(4444, 1234, 8888, 31337 etc.). {len(c2_port_conns)} connections.",
            "evidence": list({f"{f.remote_ip}:{f.remote_port}" for f in c2_port_conns})[:5],
            "mitre": "T1219 — Remote Access Software",
        })

    # ── 8. Ransomware Indicators ──────────────────────────────────────────────
    smb_conns = [f for f in flows if f.remote_port == 445]
    internal_smb = [f for f in smb_conns if _is_private(f.remote_ip)]
    if len(internal_smb) >= 5 and any(f["id"] == "lateral_movement" for f in findings):
        findings.append({
            "id": "ransomware",
            "name": "Ransomware / Worm Propagation Indicators",
            "severity": "critical",
            "confidence": "medium",
            "detail": f"High-volume SMB connections ({len(internal_smb)}) to internal hosts combined "
                      f"with lateral movement pattern — consistent with ransomware propagation.",
            "evidence": [f.remote_ip for f in internal_smb[:5]],
            "mitre": "T1021.002 — SMB/Windows Admin Shares",
        })

    # ── 9. DNS Anomaly ────────────────────────────────────────────────────────
    dns_conns = [f for f in flows if f.remote_port == 53]
    unique_dns_servers = {f.remote_ip for f in dns_conns}
    if len(unique_dns_servers) > 5:
        findings.append({
            "id": "dns_anomaly",
            "name": "Suspicious DNS Activity",
            "severity": "medium",
            "confidence": "medium",
            "detail": f"Device is querying {len(unique_dns_servers)} different DNS servers — "
                      f"unusual for a normal workstation. May indicate DNS tunneling or malware.",
            "evidence": list(unique_dns_servers)[:5],
            "mitre": "T1071.004 — DNS (C2 channel)",
        })

    # ── 10. Process Anomaly ───────────────────────────────────────────────────
    suspicious_procs = {"powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
                        "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe",
                        "bitsadmin.exe", "wmic.exe", "psexec.exe", "nc.exe", "ncat.exe"}
    proc_conns = [f for f in flows if f.process_name and f.process_name.lower() in suspicious_procs
                  and not _is_private(f.remote_ip)]
    if proc_conns:
        proc_counts = Counter(f.process_name.lower() for f in proc_conns)
        findings.append({
            "id": "suspicious_process",
            "name": "Suspicious Process Network Activity",
            "severity": "high",
            "confidence": "high",
            "detail": f"Living-off-the-land binaries (LOLBins) making external network connections. "
                      f"Processes: {', '.join(proc_counts.keys())}",
            "evidence": [f"{proc} × {cnt} connections" for proc, cnt in proc_counts.most_common(5)],
            "mitre": "T1218 — System Binary Proxy Execution",
        })

    # ── Risk Score ────────────────────────────────────────────────────────────
    severity_weights = {"critical": 35, "high": 20, "medium": 10, "low": 5}
    raw_score = sum(severity_weights.get(f["severity"], 0) for f in findings)
    risk_score = min(100, raw_score)

    if risk_score >= 70:    risk_level = "critical"
    elif risk_score >= 45:  risk_level = "high"
    elif risk_score >= 20:  risk_level = "medium"
    elif risk_score > 0:    risk_level = "low"
    else:                   risk_level = "clean"

    # ── Recommendations ───────────────────────────────────────────────────────
    recs = []
    finding_ids = {f["id"] for f in findings}
    if "c2_beacon" in finding_ids or "c2_ports" in finding_ids:
        recs.append("Kill all network connections from the device immediately and run a full AV scan.")
        recs.append("Capture a memory dump before powering down for forensic analysis.")
    if "ransomware" in finding_ids:
        recs.append("Disconnect shared drives immediately. Do NOT pay the ransom before consulting incident response.")
        recs.append("Check all SMB-connected hosts for encryption indicators.")
    if "data_exfiltration" in finding_ids:
        recs.append("Identify what data was sent and to whom. File a data breach report if PII was involved.")
    if "lateral_movement" in finding_ids:
        recs.append("Audit all internal hosts this device contacted. Check for persistence mechanisms.")
    if "cryptomining" in finding_ids:
        recs.append("Remove mining software and check scheduled tasks / startup entries for persistence.")
    if "suspicious_process" in finding_ids:
        recs.append("Review PowerShell and cmd.exe execution logs. Check for malicious scripts.")
    if not recs:
        recs.append("No immediate action required. Continue monitoring for 24 hours.")

    return {
        "device_id":       device_id,
        "analysed_flows":  len(flows),
        "findings":        findings,
        "risk_score":      risk_score,
        "risk_level":      risk_level,
        "summary":         f"{len(findings)} finding(s) across {len(flows)} flows analysed." if findings
                           else f"No attack patterns detected across {len(flows)} flows.",
        "recommendations": recs,
        "generated_at":    datetime.now(timezone.utc).isoformat(),
    }
