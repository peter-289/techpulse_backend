import asyncio
import logging
from contextlib import asynccontextmanager

from arq.connections import ArqRedis, create_pool
from fastapi import FastAPI

from app.core.app_cycle_manger import LifecycleManager
from app.core.config import settings
from app.infrastructure.database.db_setup import SessionLocal
from app.infrastructure.email.queue_service import EmailQueueService
from app.infrastructure.queue.arq_config import REDIS_SETTINGS
from app.infrastructure.redis.client import redis_manager
from app.infrastructure.scripts.superuser_seeder import seed_superuser
from app.modules.shared.container import storage_backend
from app.modules.shared.enums import AppState

logger = logging.getLogger(__name__)


async def _ensure_artifact_buckets(
    attempts: int = 5, delay_seconds: float = 2.0
) -> None:
    """Create the quarantine and published buckets if they are missing.

    Called only under ``S3_AUTO_CREATE_BUCKETS``; ``ensure_buckets`` itself
    refuses when the flag is off, so production buckets stay an IaC concern.
    Retried because the API can be ordered up by compose before the object
    store is accepting requests, and the first upload would otherwise die on
    a missing bucket.
    """
    last: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            await asyncio.to_thread(storage_backend.ensure_buckets)
            logger.info("[lifespan] Artifact storage buckets ready")
            return
        except Exception as exc:  # noqa: BLE001 -- startup retry boundary
            last = exc
            logger.warning(
                "[lifespan] Bucket bootstrap attempt %d/%d failed: %s",
                attempt,
                attempts,
                exc,
            )
            if attempt < attempts:
                await asyncio.sleep(delay_seconds)
    raise RuntimeError(
        "Artifact storage buckets could not be created."
    ) from last


@asynccontextmanager
async def app_lifespan(app: FastAPI):
    lifecycle = LifecycleManager()
    app.state.lifecycle = lifecycle
    app.state.email_recovery_task = None
    app.state.arq_pool: ArqRedis | None = None
    app.state.email_queue = None

    try:
        logger.info("[lifespan] Starting application...")

        lifecycle.set_state(AppState.BOOTING)
        settings.validate_security()
        lifecycle.set_state(AppState.CONFIG_VALIDATED)

        lifecycle.set_state(AppState.SEEDING_STARTED)
        logger.info("[lifespan] Seeding superuser...")
        async with SessionLocal() as db:
            await seed_superuser(db)
        logger.info("[lifespan] Seeding completed successfully")
        lifecycle.set_state(AppState.SEEDING_COMPLETE)
        lifecycle.mark_db_ready()

        # Redis is optional; the client falls back to in-memory behavior.
        await redis_manager.connect()

        # Artifact storage readiness (development only; see the guard above).
        if settings.S3_AUTO_CREATE_BUCKETS:
            await _ensure_artifact_buckets()

        # Pool creation in app lifecycle
        logger.info("[Lifespan] Connecting ARQ producer pool ...")
        app.state.arq_pool = await create_pool(REDIS_SETTINGS)
        app.state.email_queue = EmailQueueService(app.state.arq_pool)
        logger.info("[Lifespan] ARQ producer pool connected")

        lifecycle.set_state(AppState.SERVICES_READY)
        lifecycle.set_state(AppState.RUNNING)
        logger.info(
            "[lifespan] Application startup complete. Ready to accept requests."
        )
        yield

    except Exception:
        logger.exception("[lifespan] Startup failed")
        lifecycle.set_state(AppState.FAILED)
        raise
    finally:
        logger.info("[lifespan] Shutting down...")

        try:
            await lifecycle.shutdown()
        finally:
            try:
                if app.state.arq_pool is not None:
                    await app.state.arq_pool.close(close_connection_pool=True)
                    app.state.arq_pool = None
                    logger.info("[Lifespan] ARQ producer pool closed")
            finally:
                await redis_manager.disconnect()
