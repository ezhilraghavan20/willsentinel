"""
Rule-based detection layer (layer 1 of the hybrid detector).

WHY A HYBRID SYSTEM, AND WHAT "ERROR-FREE" ACTUALLY MEANS HERE:
No intrusion detection system -- rule-based, ML-based, or both -- can
guarantee zero false positives or false negatives. That's not a limitation
of this implementation; it's a property of the problem itself, true of
every real security product (Snort, Suricata, CrowdStrike, Darktrace all
publish false-positive rates, they don't claim zero). What's actually
achievable, and what this engine does:
  1. Numeric, weighted scoring instead of a single binary "bad/not bad" --
     so severity reflects how much evidence accumulated, not just one rule firing.
  2. Every contributing signal is named and explained (see ThreatReason) --
     nothing is a black box.
  3. A confidence value distinct from severity -- "this is definitely a risky
     port" (high confidence) vs "this pattern is unusual" (lower confidence,
     comes from the anomaly model in anomaly_engine.py).
  4. An admin feedback loop (mark_false_positive) that actually suppresses
     future false alarms from a specific source, rather than just logging
     the complaint and doing nothing with it.

This layer (rules) catches KNOWN bad patterns reliably and explainably.
The anomaly_engine.py layer catches UNKNOWN/novel patterns the rules don't
have a name for. Combined, they cover more ground than either alone --
that's the actual, honest case for "hybrid."
"""
from datetime import datetime, timedelta
from collections import defaultdict
from app.models.schemas import FlowIn, ThreatLevel, ThreatType, ThreatReason, DetectionSource

# Ports commonly associated with risky exposure or known attack surface.
SUSPICIOUS_PORTS = {
    23: ("Telnet (unencrypted, legacy admin access)", 25),
    135: ("MS-RPC (common lateral movement target)", 20),
    139: ("NetBIOS (common SMB attack surface)", 20),
    445: ("SMB (EternalBlue / ransomware propagation vector)", 30),
    3389: ("RDP (common brute-force / ransomware entry point)", 30),
    4444: ("Common Metasploit default listener port", 45),
    5900: ("VNC (often unauthenticated, high-risk remote access)", 25),
    6667: ("IRC (common botnet C2 channel)", 30),
}

# Seed blocklist for cert-demo purposes. In production this is where a real
# threat-intel feed (AbuseIPDB, Spamhaus, etc.) would plug in.
KNOWN_BAD_IP_PREFIXES = {
    "0.": 50,
    "198.51.100.": 40,  # TEST-NET-2, documentation range -- flagged here as a stand-in example
}

# Sliding-window state for rate-based detection (port scans, brute force).
_recent_connections: dict[str, list[datetime]] = defaultdict(list)
WINDOW_SECONDS = 60
PORT_SCAN_THRESHOLD = 15
BRUTE_FORCE_THRESHOLD = 8

# Admin feedback: (remote_ip, threat_type) pairs marked as false positives.
# Future flows matching this exact combination get their score dampened --
# a real, working suppression mechanism, not just a logged complaint.
_suppressed_patterns: set[tuple[str, str]] = set()

# Score thresholds -> severity level. Tunable: lower these to be more
# sensitive (catch more, more false positives); raise them to be more
# conservative (catch less, fewer false positives). This tradeoff is
# fundamental to detection systems, not a flaw to hide.
LEVEL_THRESHOLDS = [
    (80, ThreatLevel.CRITICAL),
    (55, ThreatLevel.HIGH),
    (30, ThreatLevel.MEDIUM),
    (12, ThreatLevel.LOW),
    (0, ThreatLevel.NONE),
]


def _prune_window(key: str, now: datetime) -> None:
    cutoff = now - timedelta(seconds=WINDOW_SECONDS)
    _recent_connections[key] = [t for t in _recent_connections[key] if t >= cutoff]


def mark_false_positive(remote_ip: str, threat_type: str) -> None:
    """Admin feedback: dampen future scoring for this exact (ip, type) pattern."""
    _suppressed_patterns.add((remote_ip, threat_type))


def is_suppressed(remote_ip: str, threat_type: str) -> bool:
    return (remote_ip, threat_type) in _suppressed_patterns


def _score_to_level(score: float) -> ThreatLevel:
    for threshold, level in LEVEL_THRESHOLDS:
        if score >= threshold:
            return level
    return ThreatLevel.NONE


def score_flow_rules(flow: FlowIn) -> tuple[float, ThreatType, list[ThreatReason], float]:
    """
    Returns (raw_score 0-100ish, dominant_threat_type, reasons, confidence 0-1).
    Confidence is high for rule-based hits because each rule is a known,
    well-understood pattern -- that's the strength of this layer.
    """
    reasons: list[ThreatReason] = []
    score = 0.0
    dominant_type = ThreatType.NONE
    now = flow.observed_at

    if flow.remote_port in SUSPICIOUS_PORTS:
        desc, points = SUSPICIOUS_PORTS[flow.remote_port]
        if not is_suppressed(flow.remote_ip, ThreatType.RISKY_PORT.value):
            reasons.append(ThreatReason(
                code="risky_port", description=f"Connection to high-risk port {flow.remote_port} ({desc})",
                points=points, source=DetectionSource.RULE_ENGINE,
            ))
            score += points
            dominant_type = ThreatType.RISKY_PORT

    for prefix, points in KNOWN_BAD_IP_PREFIXES.items():
        if flow.remote_ip.startswith(prefix) and not is_suppressed(flow.remote_ip, ThreatType.KNOWN_BAD_IP.value):
            reasons.append(ThreatReason(
                code="known_bad_ip", description=f"Remote IP matches flagged range ({prefix}x)",
                points=points, source=DetectionSource.RULE_ENGINE,
            ))
            score += points
            dominant_type = ThreatType.KNOWN_BAD_IP

    scan_key = f"scan:{flow.remote_ip}"
    _prune_window(scan_key, now)
    _recent_connections[scan_key].append(now)
    scan_count = len(_recent_connections[scan_key])
    if scan_count >= PORT_SCAN_THRESHOLD and not is_suppressed(flow.remote_ip, ThreatType.PORT_SCAN.value):
        points = min(70, 30 + (scan_count - PORT_SCAN_THRESHOLD) * 3)
        reasons.append(ThreatReason(
            code="port_scan",
            description=f"Possible port scan: {scan_count} connections from {flow.remote_ip} within {WINDOW_SECONDS}s",
            points=points, source=DetectionSource.RULE_ENGINE,
        ))
        score += points
        dominant_type = ThreatType.PORT_SCAN

    if flow.remote_port in (22, 3389, 21, 23, 5900):
        bf_key = f"bruteforce:{flow.remote_ip}:{flow.remote_port}"
        _prune_window(bf_key, now)
        _recent_connections[bf_key].append(now)
        bf_count = len(_recent_connections[bf_key])
        if bf_count >= BRUTE_FORCE_THRESHOLD and not is_suppressed(flow.remote_ip, ThreatType.BRUTE_FORCE.value):
            points = min(75, 35 + (bf_count - BRUTE_FORCE_THRESHOLD) * 4)
            reasons.append(ThreatReason(
                code="brute_force",
                description=f"Possible brute-force: {bf_count} attempts on port {flow.remote_port} from {flow.remote_ip} within {WINDOW_SECONDS}s",
                points=points, source=DetectionSource.RULE_ENGINE,
            ))
            score += points
            dominant_type = ThreatType.BRUTE_FORCE

    total_bytes = (flow.bytes_sent or 0) + (flow.bytes_recv or 0)
    if total_bytes > 500_000_000 and not is_suppressed(flow.remote_ip, ThreatType.DATA_EXFILTRATION.value):
        reasons.append(ThreatReason(
            code="data_volume", description=f"Unusually high data volume: {total_bytes / 1_000_000:.0f}MB in one connection",
            points=25, source=DetectionSource.RULE_ENGINE,
        ))
        score += 25
        dominant_type = ThreatType.DATA_EXFILTRATION

    confidence = 0.9 if reasons else 0.0
    return score, dominant_type, reasons, confidence
