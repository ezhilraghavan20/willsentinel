"""
Core data models for WillSentinel.

These describe a "flow" -- a connection record, not a raw packet.
This is intentional: real production network monitors (NetFlow/IPFIX-based
tools like SolarWinds, ntopng) work on flow records, not raw packet bytes,
because raw capture doesn't scale and usually isn't legally/operationally
necessary. This schema is shaped so it accepts data identically whether it
comes from this project's local psutil-based collector, or later from a
real NetFlow/IPFIX exporter on a router or switch.
"""
from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class Protocol(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    OTHER = "OTHER"


class ConnectionState(str, Enum):
    ESTABLISHED = "ESTABLISHED"
    LISTEN = "LISTEN"
    TIME_WAIT = "TIME_WAIT"
    CLOSE_WAIT = "CLOSE_WAIT"
    SYN_SENT = "SYN_SENT"
    OTHER = "OTHER"


class ThreatLevel(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatType(str, Enum):
    """
    Specific category of suspicious behavior, independent of severity.
    Lets the UI filter by *what kind* of thing was flagged, not just how bad it is.
    """
    NONE = "none"
    RISKY_PORT = "risky_port"
    KNOWN_BAD_IP = "known_bad_ip"
    PORT_SCAN = "port_scan"
    BRUTE_FORCE = "brute_force"
    DATA_EXFILTRATION = "data_exfiltration"
    ANOMALY = "anomaly"  # flagged by the ML model, not a named rule


class DetectionSource(str, Enum):
    """Which layer of the hybrid detector raised this -- shown to the user
    so the reasoning is never a black box."""
    RULE_ENGINE = "rule_engine"
    ANOMALY_MODEL = "anomaly_model"
    BOTH = "both"


class FlowIn(BaseModel):
    """A single connection record as reported by a collector."""
    device_id: str = Field(..., description="Hostname or device identifier of the reporting machine")
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    protocol: Protocol
    state: ConnectionState
    process_name: Optional[str] = None
    pid: Optional[int] = None
    bytes_sent: Optional[int] = 0
    bytes_recv: Optional[int] = 0
    observed_at: datetime


class ThreatReason(BaseModel):
    """One named signal that contributed to a flow's score -- this is what
    makes the scoring explainable rather than a black-box number."""
    code: str
    description: str
    points: float
    source: DetectionSource


class FlowRecord(FlowIn):
    """A flow record once it's been scored and stored."""
    id: str
    threat_level: ThreatLevel = ThreatLevel.NONE
    threat_type: ThreatType = ThreatType.NONE
    threat_score: float = 0.0          # raw weighted score, 0-100
    confidence: float = 0.0            # 0-1, how sure the detector is
    detection_source: DetectionSource = DetectionSource.RULE_ENGINE
    threat_reasons: list[ThreatReason] = []
    anomaly_score: Optional[float] = None  # raw isolation forest score, if model was applied
    remote_country: Optional[str] = None
    remote_org: Optional[str] = None
    is_blocked: bool = False
    marked_false_positive: bool = False
    false_positive_by: Optional[str] = None
    false_positive_at: Optional[datetime] = None


class BlockedIP(BaseModel):
    ip: str
    reason: str
    blocked_by: str
    blocked_at: datetime
    active: bool = True
    enforcement_backend: str = "local"
    enforcement_detail: Optional[str] = None


class DeviceSummary(BaseModel):
    device_id: str
    last_seen: datetime
    active_connections: int
    flagged_connections: int
    total_bytes_sent: int
    total_bytes_recv: int


class DashboardStats(BaseModel):
    total_devices: int
    active_connections: int
    flows_last_hour: int
    blocked_ips_count: int
    threats_by_level: dict[str, int]
    threats_by_type: dict[str, int]
    top_talkers: list[dict]
    recent_critical: list[FlowRecord]


class UserRole(str, Enum):
    ADMIN = "admin"
    USER = "user"


# Pages a normal user's access can be scoped to. Admins always see everything;
# this only restricts USER-role accounts.
AVAILABLE_PAGES = ["dashboard", "flows", "devices", "services"]


class UserPermissions(BaseModel):
    """
    Per-user access scoping, settable by an admin. Defaults to full access
    (all pages, all devices) so existing accounts aren't suddenly locked out
    when this feature is added.
    """
    allowed_pages: list[str] = Field(default_factory=lambda: list(AVAILABLE_PAGES))
    allowed_devices: Optional[list[str]] = None  # None = all devices allowed
    active: bool = True  # False = access revoked, login blocked entirely


class UserAccount(BaseModel):
    username: str
    role: UserRole
    display_name: str
    created_at: datetime
    permissions: UserPermissions = Field(default_factory=UserPermissions)


class UserLogin(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: UserRole
    display_name: str
    permissions: UserPermissions


class UpdatePermissionsRequest(BaseModel):
    allowed_pages: Optional[list[str]] = None
    allowed_devices: Optional[list[str]] = None
    active: Optional[bool] = None


class MarkFalsePositiveRequest(BaseModel):
    flow_id: str
