"""
Periodically prunes flow records older than FLOW_RETENTION_HOURS, so memory
(or Firestore storage cost) doesn't grow unbounded on a long-running collector.
Runs as a simple asyncio background task -- no Celery/Redis required for this
one, since it's lightweight and doesn't need a task queue's retry semantics.
"""
import asyncio
import logging
from datetime import datetime, timedelta, timezone

from app.core.config import get_settings
from app.core.storage_factory import get_storage

logger = logging.getLogger("willsentinel.retention")


async def retention_loop():
    settings = get_settings()
    while True:
        try:
            storage = get_storage()
            cutoff = datetime.now(timezone.utc) - timedelta(hours=settings.FLOW_RETENTION_HOURS)
            pruned = await storage.prune_old_flows(cutoff)
            if pruned:
                logger.info("Pruned %d flow records older than %dh", pruned, settings.FLOW_RETENTION_HOURS)
        except Exception:
            logger.exception("Retention cleanup failed")
        await asyncio.sleep(3600)  # once an hour
