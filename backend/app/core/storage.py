"""
Storage abstraction layer.

WHY THIS EXISTS:
WillSentinel needs to run two very different lives:
  1. Right now -- a cert project running on a laptop, no cloud setup, instant start.
  2. Later -- "the real deal" on Firestore, deployed properly.

Rather than write Firestore calls directly into route handlers (which would
mean a rewrite later), every route talks to this interface. Swapping
STORAGE_BACKEND=memory -> STORAGE_BACKEND=firestore in the .env file is the
entire migration -- no route code changes.
"""
from abc import ABC, abstractmethod
from datetime import datetime, timedelta
from typing import Optional
import uuid

from app.models.schemas import FlowRecord, FlowIn, BlockedIP, DeviceSummary, UserAccount, UserPermissions


class Storage(ABC):
    @abstractmethod
    async def save_flow(self, flow: FlowRecord) -> None: ...

    @abstractmethod
    async def get_recent_flows(self, limit: int = 200, since: Optional[datetime] = None) -> list[FlowRecord]: ...

    @abstractmethod
    async def get_flows_for_device(self, device_id: str, limit: int = 200) -> list[FlowRecord]: ...

    @abstractmethod
    async def get_flow_by_id(self, flow_id: str) -> Optional[FlowRecord]: ...

    @abstractmethod
    async def mark_flow_false_positive(self, flow_id: str, by_username: str) -> Optional[FlowRecord]: ...

    @abstractmethod
    async def prune_old_flows(self, older_than: datetime) -> int: ...

    @abstractmethod
    async def block_ip(self, blocked: BlockedIP) -> None: ...

    @abstractmethod
    async def unblock_ip(self, ip: str) -> None: ...

    @abstractmethod
    async def get_blocked_ips(self, active_only: bool = True) -> list[BlockedIP]: ...

    @abstractmethod
    async def is_blocked(self, ip: str) -> bool: ...

    @abstractmethod
    async def upsert_device(self, summary: DeviceSummary) -> None: ...

    @abstractmethod
    async def get_devices(self) -> list[DeviceSummary]: ...

    @abstractmethod
    async def get_user(self, username: str) -> Optional[UserAccount]: ...

    @abstractmethod
    async def get_user_password_hash(self, username: str) -> Optional[str]: ...

    @abstractmethod
    async def create_user(self, account: UserAccount, password_hash: str) -> None: ...

    @abstractmethod
    async def get_all_users(self) -> list[UserAccount]: ...

    @abstractmethod
    async def update_user_permissions(self, username: str, permissions: "UserPermissions") -> Optional[UserAccount]: ...


class InMemoryStorage(Storage):
    """
    Default backend. Zero setup -- holds everything in process memory.
    Perfect for the cert demo and local development. Data resets on restart,
    which is fine: this is a monitoring tool, not a system of record.
    """

    def __init__(self):
        self._flows: list[FlowRecord] = []
        self._blocked: dict[str, BlockedIP] = {}
        self._devices: dict[str, DeviceSummary] = {}
        self._users: dict[str, UserAccount] = {}
        self._password_hashes: dict[str, str] = {}

    async def save_flow(self, flow: FlowRecord) -> None:
        self._flows.append(flow)
        # keep memory bounded even between prune cycles
        if len(self._flows) > 50_000:
            self._flows = self._flows[-30_000:]

    async def get_recent_flows(self, limit: int = 200, since: Optional[datetime] = None) -> list[FlowRecord]:
        flows = self._flows
        if since:
            flows = [f for f in flows if f.observed_at >= since]
        return list(reversed(flows[-limit:]))

    async def get_flows_for_device(self, device_id: str, limit: int = 200) -> list[FlowRecord]:
        device_flows = [f for f in self._flows if f.device_id == device_id]
        return list(reversed(device_flows[-limit:]))

    async def get_flow_by_id(self, flow_id: str) -> Optional[FlowRecord]:
        for f in self._flows:
            if f.id == flow_id:
                return f
        return None

    async def mark_flow_false_positive(self, flow_id: str, by_username: str) -> Optional[FlowRecord]:
        from datetime import datetime, timezone
        for i, f in enumerate(self._flows):
            if f.id == flow_id:
                updated = f.model_copy(update={
                    "marked_false_positive": True,
                    "false_positive_by": by_username,
                    "false_positive_at": datetime.now(timezone.utc),
                })
                self._flows[i] = updated
                return updated
        return None

    async def prune_old_flows(self, older_than: datetime) -> int:
        before = len(self._flows)
        self._flows = [f for f in self._flows if f.observed_at >= older_than]
        return before - len(self._flows)

    async def block_ip(self, blocked: BlockedIP) -> None:
        self._blocked[blocked.ip] = blocked

    async def unblock_ip(self, ip: str) -> None:
        if ip in self._blocked:
            self._blocked[ip].active = False

    async def get_blocked_ips(self, active_only: bool = True) -> list[BlockedIP]:
        items = list(self._blocked.values())
        if active_only:
            items = [b for b in items if b.active]
        return sorted(items, key=lambda b: b.blocked_at, reverse=True)

    async def is_blocked(self, ip: str) -> bool:
        b = self._blocked.get(ip)
        return bool(b and b.active)

    async def upsert_device(self, summary: DeviceSummary) -> None:
        self._devices[summary.device_id] = summary

    async def get_devices(self) -> list[DeviceSummary]:
        return list(self._devices.values())

    async def get_user(self, username: str) -> Optional[UserAccount]:
        return self._users.get(username)

    async def get_user_password_hash(self, username: str) -> Optional[str]:
        return self._password_hashes.get(username)

    async def create_user(self, account: UserAccount, password_hash: str) -> None:
        self._users[account.username] = account
        self._password_hashes[account.username] = password_hash

    async def get_all_users(self) -> list[UserAccount]:
        return list(self._users.values())

    async def update_user_permissions(self, username: str, permissions: UserPermissions) -> Optional[UserAccount]:
        user = self._users.get(username)
        if not user:
            return None
        updated = user.model_copy(update={"permissions": permissions})
        self._users[username] = updated
        return updated


def new_flow_id() -> str:
    return uuid.uuid4().hex

    # ── Device isolation ───────────────────────────────────────────────────────
    _isolation_store: dict = {}

    async def get_device(self, device_id: str):
        return self._devices.get(device_id)

    async def set_device_isolation(self, device_id: str, record: dict) -> None:
        InMemoryStorage._isolation_store[device_id] = record

    async def get_device_isolation(self, device_id: str) -> dict | None:
        return InMemoryStorage._isolation_store.get(device_id)

    async def clear_device_isolation(self, device_id: str) -> None:
        InMemoryStorage._isolation_store.pop(device_id, None)
