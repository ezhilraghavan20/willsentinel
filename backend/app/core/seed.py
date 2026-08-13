"""
Seeds a default admin account on first startup so there's always a way in,
without baking real credentials into source code.

Reads from env vars WILLSENTINEL_ADMIN_USER / WILLSENTINEL_ADMIN_PASSWORD.
If unset, falls back to admin / change-me-now (logged loudly at startup
so it's impossible to miss in a production deploy).
"""
import os
import logging
from datetime import datetime, timezone

from app.core.auth import hash_password
from app.core.storage_factory import get_storage
from app.models.schemas import UserAccount, UserRole

logger = logging.getLogger("willsentinel.seed")


async def seed_default_admin() -> None:
    storage = get_storage()
    username = os.getenv("WILLSENTINEL_ADMIN_USER", "admin")
    password = os.getenv("WILLSENTINEL_ADMIN_PASSWORD", "change-me-now")

    existing = await storage.get_user(username)
    if existing:
        return

    account = UserAccount(
        username=username,
        role=UserRole.ADMIN,
        display_name="Administrator",
        created_at=datetime.now(timezone.utc),
    )
    await storage.create_user(account, hash_password(password))

    if password == "change-me-now":
        logger.warning(
            "=" * 70 + "\n"
            "  No WILLSENTINEL_ADMIN_PASSWORD set -- using default 'change-me-now'.\n"
            "  Set WILLSENTINEL_ADMIN_USER and WILLSENTINEL_ADMIN_PASSWORD in your\n"
            "  .env file before running this anywhere but your own laptop.\n"
            + "=" * 70
        )
