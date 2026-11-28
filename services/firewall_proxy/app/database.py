"""Async SQLAlchemy audit trace writer (PostgreSQL in production) and Redis session counters."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Iterable

from sqlalchemy import BigInteger, DateTime, Float, Integer, String, Text, func, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from .models import AuditRecord, TraceOut

logger = logging.getLogger("firewall.database")


class Base(DeclarativeBase):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AuditTrace(Base):
    __tablename__ = "audit_traces"

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    trace_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    session_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(64), nullable=False)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    tool_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    layer_triggered: Mapped[str | None] = mapped_column(String(32), nullable=True)
    decision: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now(), index=True, nullable=False
    )


class AuditLogger:
    """Writes audit records; designed to be invoked from FastAPI BackgroundTasks."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self.engine: AsyncEngine = create_async_engine(database_url, pool_pre_ping=True)
        self._sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    @property
    def dialect(self) -> str:
        return self.engine.dialect.name

    async def init(self, retries: int = 30, delay_s: float = 1.0) -> None:
        """Create the audit table, retrying while the database container starts."""
        attempt = 0
        while True:
            attempt += 1
            try:
                async with self.engine.begin() as conn:
                    await conn.run_sync(Base.metadata.create_all)
                logger.info("audit store ready (%s)", self.dialect)
                return
            except Exception as exc:  # noqa: BLE001 - driver-specific connection errors
                if attempt >= max(1, retries):
                    raise RuntimeError(f"audit database unavailable after {attempt} attempts: {exc}") from exc
                logger.warning("audit database not ready (attempt %d/%d): %s", attempt, retries, exc)
                await asyncio.sleep(delay_s)

    async def write(self, records: Iterable[AuditRecord]) -> None:
        rows = [AuditTrace(**record.model_dump()) for record in records]
        if not rows:
            return
        try:
            async with self._sessions.begin() as session:
                session.add_all(rows)
        except Exception:  # noqa: BLE001 - auditing must never crash the request path
            logger.exception("failed to persist %d audit record(s)", len(rows))

    async def recent(
        self,
        limit: int = 50,
        session_id: str | None = None,
        decision: str | None = None,
        trace_id: str | None = None,
    ) -> list[TraceOut]:
        stmt = select(AuditTrace).order_by(AuditTrace.id.desc()).limit(limit)
        if session_id:
            stmt = stmt.where(AuditTrace.session_id == session_id)
        if decision:
            stmt = stmt.where(AuditTrace.decision == decision.upper())
        if trace_id:
            stmt = stmt.where(AuditTrace.trace_id == trace_id)
        async with self._sessions() as session:
            result = await session.execute(stmt)
            return [TraceOut.model_validate(row) for row in result.scalars().all()]

    async def close(self) -> None:
        await self.engine.dispose()


class SessionTracker:
    """Per-session decision counters in Redis (optional; disabled when REDIS_URL is unset)."""

    TTL_SECONDS = 86_400

    def __init__(self, redis_url: str | None) -> None:
        self._redis: Any = None
        if redis_url:
            from redis import asyncio as redis_asyncio

            self._redis = redis_asyncio.from_url(redis_url, socket_timeout=0.5, socket_connect_timeout=0.5)

    @property
    def enabled(self) -> bool:
        return self._redis is not None

    async def record(self, session_id: str, counts: dict[str, int]) -> None:
        if self._redis is None or not counts:
            return
        key = f"firewall:session:{session_id}"
        try:
            pipe = self._redis.pipeline(transaction=False)
            for decision, count in counts.items():
                pipe.hincrby(key, decision.lower(), count)
            pipe.hset(key, "last_seen", _utcnow().isoformat())
            pipe.expire(key, self.TTL_SECONDS)
            await pipe.execute()
        except Exception as exc:  # noqa: BLE001 - redis is best-effort telemetry
            logger.warning("redis session counter update failed: %s", exc)

    async def get(self, session_id: str) -> dict[str, Any] | None:
        if self._redis is None:
            return None
        raw = await self._redis.hgetall(f"firewall:session:{session_id}")
        decoded: dict[str, Any] = {}
        for k, v in raw.items():
            key = k.decode() if isinstance(k, bytes) else k
            value = v.decode() if isinstance(v, bytes) else v
            decoded[key] = int(value) if key != "last_seen" and str(value).lstrip("-").isdigit() else value
        return decoded

    async def close(self) -> None:
        if self._redis is not None:
            await self._redis.aclose()
