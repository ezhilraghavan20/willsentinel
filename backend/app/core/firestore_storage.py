"""
Firestore implementation of the Storage interface.

This is the "upgrade to the real deal" path. It is only imported and
instantiated when STORAGE_BACKEND=firestore -- the google-cloud-firestore
package is an optional dependency, not required to run the project locally.

Collections used:
  flows/{flow_id}
  blocked_ips/{ip}
  devices/{device_id}
  users/{username}
"""
from datetime import datetime
from typing import Optional

from app.models.schemas import FlowRecord, BlockedIP, DeviceSummary, UserAccount
from app.core.storage import Storage


class FirestoreStorage(Storage):
    def __init__(self, project_id: Optional[str] = None):
        try:
            from google.cloud import firestore
        except ImportError as e:
            raise RuntimeError(
                "google-cloud-firestore is not installed. "
                "Run: pip install google-cloud-firestore --break-system-packages"
            ) from e
        self._db = firestore.AsyncClient(project=project_id) if project_id else firestore.AsyncClient()

    async def save_flow(self, flow: FlowRecord) -> None:
        await self._db.collection("flows").document(flow.id).set(flow.model_dump(mode="json"))

    async def get_recent_flows(self, limit: int = 200, since: Optional[datetime] = None) -> list[FlowRecord]:
        query = self._db.collection("flows").order_by(
            "observed_at", direction="DESCENDING"
        ).limit(limit)
        if since:
            query = query.where("observed_at", ">=", since.isoformat())
        docs = await query.get()
        return [FlowRecord(**d.to_dict()) for d in docs]

    async def get_flows_for_device(self, device_id: str, limit: int = 200) -> list[FlowRecord]:
        query = (
            self._db.collection("flows")
            .where("device_id", "==", device_id)
            .order_by("observed_at", direction="DESCENDING")
            .limit(limit)
        )
        docs = await query.get()
        return [FlowRecord(**d.to_dict()) for d in docs]

    async def get_flow_by_id(self, flow_id: str) -> Optional[FlowRecord]:
        doc = await self._db.collection("flows").document(flow_id).get()
        if not doc.exists:
            return None
        return FlowRecord(**doc.to_dict())

    async def mark_flow_false_positive(self, flow_id: str, by_username: str) -> Optional[FlowRecord]:
        from datetime import datetime, timezone
        ref = self._db.collection("flows").document(flow_id)
        doc = await ref.get()
        if not doc.exists:
            return None
        update = {
            "marked_false_positive": True,
            "false_positive_by": by_username,
            "false_positive_at": datetime.now(timezone.utc).isoformat(),
        }
        await ref.update(update)
        data = doc.to_dict()
        data.update(update)
        return FlowRecord(**data)

    async def prune_old_flows(self, older_than: datetime) -> int:
        query = self._db.collection("flows").where("observed_at", "<", older_than.isoformat()).limit(500)
        docs = await query.get()
        count = 0
        for d in docs:
            await d.reference.delete()
            count += 1
        return count

    async def block_ip(self, blocked: BlockedIP) -> None:
        await self._db.collection("blocked_ips").document(blocked.ip).set(blocked.model_dump(mode="json"))

    async def unblock_ip(self, ip: str) -> None:
        await self._db.collection("blocked_ips").document(ip).update({"active": False})

    async def get_blocked_ips(self, active_only: bool = True) -> list[BlockedIP]:
        query = self._db.collection("blocked_ips")
        if active_only:
            query = query.where("active", "==", True)
        docs = await query.get()
        return [BlockedIP(**d.to_dict()) for d in docs]

    async def is_blocked(self, ip: str) -> bool:
        doc = await self._db.collection("blocked_ips").document(ip).get()
        if not doc.exists:
            return False
        return bool(doc.to_dict().get("active"))

    async def upsert_device(self, summary: DeviceSummary) -> None:
        await self._db.collection("devices").document(summary.device_id).set(summary.model_dump(mode="json"))

    async def get_devices(self) -> list[DeviceSummary]:
        docs = await self._db.collection("devices").get()
        return [DeviceSummary(**d.to_dict()) for d in docs]

    async def get_user(self, username: str) -> Optional[UserAccount]:
        doc = await self._db.collection("users").document(username).get()
        if not doc.exists:
            return None
        data = doc.to_dict()
        return UserAccount(
            username=data["username"],
            role=data["role"],
            display_name=data["display_name"],
            created_at=data["created_at"],
        )

    async def get_user_password_hash(self, username: str) -> Optional[str]:
        doc = await self._db.collection("users").document(username).get()
        if not doc.exists:
            return None
        return doc.to_dict().get("password_hash")

    async def create_user(self, account: UserAccount, password_hash: str) -> None:
        data = account.model_dump(mode="json")
        data["password_hash"] = password_hash
        await self._db.collection("users").document(account.username).set(data)

    async def get_all_users(self) -> list[UserAccount]:
        docs = await self._db.collection("users").get()
        users = []
        for d in docs:
            data = d.to_dict()
            data.pop("password_hash", None)
            users.append(UserAccount(**data))
        return users

    async def update_user_permissions(self, username: str, permissions) -> Optional[UserAccount]:
        ref = self._db.collection("users").document(username)
        doc = await ref.get()
        if not doc.exists:
            return None
        await ref.update({"permissions": permissions.model_dump(mode="json")})
        data = doc.to_dict()
        data["permissions"] = permissions.model_dump(mode="json")
        data.pop("password_hash", None)
        return UserAccount(**data)
