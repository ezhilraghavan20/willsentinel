"""
Returns the active Storage implementation based on settings.STORAGE_BACKEND.
Cached as a singleton so the whole app shares one store.
"""
from functools import lru_cache

from app.core.config import get_settings
from app.core.storage import Storage, InMemoryStorage


@lru_cache
def get_storage() -> Storage:
    settings = get_settings()
    if settings.STORAGE_BACKEND == "firestore":
        from app.core.firestore_storage import FirestoreStorage
        return FirestoreStorage(project_id=settings.FIRESTORE_PROJECT_ID)
    return InMemoryStorage()
