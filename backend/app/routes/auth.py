from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm

from app.core.auth import verify_password, create_access_token, hash_password, require_admin
from app.core.storage_factory import get_storage
from app.models.schemas import TokenResponse, UserAccount, UserRole, UserPermissions, UpdatePermissionsRequest

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    storage = get_storage()
    user = await storage.get_user(form_data.username)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect username or password")

    password_hash = await storage.get_user_password_hash(form_data.username)
    if not password_hash or not verify_password(form_data.password, password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect username or password")

    if not user.permissions.active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account's access has been revoked. Contact an administrator.",
        )

    token = create_access_token(user.username, user.role)
    return TokenResponse(
        access_token=token, role=user.role, display_name=user.display_name,
        permissions=user.permissions,
    )


@router.post("/users", response_model=UserAccount)
async def create_user(
    username: str,
    password: str,
    display_name: str,
    role: UserRole = UserRole.USER,
    _admin: UserAccount = Depends(require_admin),
):
    """Admin-only: create additional accounts (e.g. for the org's other staff)."""
    storage = get_storage()
    existing = await storage.get_user(username)
    if existing:
        raise HTTPException(status_code=400, detail="Username already exists")

    account = UserAccount(
        username=username, role=role, display_name=display_name,
        created_at=datetime.now(timezone.utc),
    )
    await storage.create_user(account, hash_password(password))
    return account


@router.get("/users", response_model=list[UserAccount])
async def list_users(_admin: UserAccount = Depends(require_admin)):
    """Admin-only: list all accounts, used by the access management UI."""
    storage = get_storage()
    return await storage.get_all_users()


@router.patch("/users/{username}/permissions", response_model=UserAccount)
async def update_permissions(
    username: str,
    update: UpdatePermissionsRequest,
    admin: UserAccount = Depends(require_admin),
):
    """
    Admin-only: tailor a user's page access and device access, or revoke
    their access entirely (active=False). Revocation takes effect
    immediately -- a logged-in user with a still-valid token will be
    rejected on their very next request, not just on their next login.
    """
    storage = get_storage()
    target = await storage.get_user(username)
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    if target.role == UserRole.ADMIN and update.active is False:
        raise HTTPException(status_code=400, detail="Cannot revoke an admin account's access.")

    current = target.permissions
    new_permissions = UserPermissions(
        allowed_pages=update.allowed_pages if update.allowed_pages is not None else current.allowed_pages,
        allowed_devices=update.allowed_devices if update.allowed_devices is not None else current.allowed_devices,
        active=update.active if update.active is not None else current.active,
    )
    updated = await storage.update_user_permissions(username, new_permissions)
    if not updated:
        raise HTTPException(status_code=404, detail="User not found")
    return updated
