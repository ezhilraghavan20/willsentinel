"""
Simple JWT-based auth -- intentionally NOT OTP/email-verified (per project spec,
this differs from the WILLHUNTER platform's auth flow). Two roles: admin, user.

Admin is seeded on first startup from env vars so there's always a way in;
see app/core/seed.py.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
import bcrypt

from app.core.config import get_settings
from app.core.storage_factory import get_storage
from app.models.schemas import UserAccount, UserRole

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


def hash_password(password: str) -> str:
    # bcrypt has a 72-byte input limit; truncate defensively rather than error.
    pw_bytes = password.encode("utf-8")[:72]
    return bcrypt.hashpw(pw_bytes, bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    pw_bytes = password.encode("utf-8")[:72]
    try:
        return bcrypt.checkpw(pw_bytes, password_hash.encode("utf-8"))
    except ValueError:
        return False


def create_access_token(username: str, role: UserRole) -> str:
    settings = get_settings()
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {"sub": username, "role": role.value, "exp": expire}
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


async def get_current_user(token: str = Depends(oauth2_scheme)) -> UserAccount:
    settings = get_settings()
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        username: Optional[str] = payload.get("sub")
        if username is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    storage = get_storage()
    user = await storage.get_user(username)
    if user is None:
        raise credentials_exception

    # An admin can revoke access after a token was already issued -- this
    # check makes revocation actually take effect immediately, not just on
    # next login, since otherwise a revoked user could keep using a
    # still-valid JWT until it naturally expires.
    if not user.permissions.active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account's access has been revoked. Contact an administrator.",
        )
    return user


async def require_admin(user: UserAccount = Depends(get_current_user)) -> UserAccount:
    if user.role != UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This action requires admin privileges.",
        )
    return user


def require_page_access(page: str):
    """Dependency factory: blocks USER-role accounts from pages not in their
    allowed_pages list. Admins always pass through regardless of page scoping."""
    async def checker(user: UserAccount = Depends(get_current_user)) -> UserAccount:
        if user.role == UserRole.ADMIN:
            return user
        if page not in user.permissions.allowed_pages:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"You don't have access to the '{page}' section. Contact an administrator.",
            )
        return user
    return checker


def filter_devices_for_user(user: UserAccount, device_ids: list[str]) -> list[str]:
    """Applies a user's device-scoping restriction to a list of device IDs.
    Admins and users with allowed_devices=None (full access) see everything."""
    if user.role == UserRole.ADMIN or user.permissions.allowed_devices is None:
        return device_ids
    allowed = set(user.permissions.allowed_devices)
    return [d for d in device_ids if d in allowed]
