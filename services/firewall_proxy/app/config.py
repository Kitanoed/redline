"""Environment settings and the hot-reloading YAML policy loader."""

from __future__ import annotations

import hashlib
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Generic, TypeVar

import yaml

logger = logging.getLogger("firewall.config")

T = TypeVar("T")

DEFAULT_MOCK_UPSTREAM = "http://target_sandbox:8001/mock-llm/v1"
DEFAULT_OPENAI_UPSTREAM = "https://api.openai.com/v1"


def _env(name: str, default: str | None = None) -> str | None:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return value.strip()


def _env_float(name: str, default: float) -> float:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"environment variable {name} must be a number, got {raw!r}") from exc


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"environment variable {name} must be an integer, got {raw!r}") from exc


@dataclass(frozen=True, slots=True)
class Settings:
    """Runtime configuration for the firewall proxy."""

    policy_path: str = "/policies/default_policy.yaml"
    database_url: str = "sqlite+aiosqlite:///./audit.db"
    redis_url: str | None = None
    openai_api_key: str | None = None
    upstream_base_url: str = DEFAULT_MOCK_UPSTREAM
    mcp_upstream_url: str = "http://target_sandbox:8001/mcp/rpc"
    upstream_timeout_s: float = 60.0
    policy_reload_interval_s: float = 1.0
    db_init_retries: int = 30
    db_init_delay_s: float = 1.0
    admin_token: str | None = None
    log_level: str = "INFO"

    @property
    def mock_mode(self) -> bool:
        """True when no real OpenAI key is configured (deterministic mock upstream)."""
        return not self.openai_api_key

    @property
    def chat_completions_url(self) -> str:
        return f"{self.upstream_base_url.rstrip('/')}/chat/completions"

    @classmethod
    def from_env(cls) -> "Settings":
        api_key = _env("OPENAI_API_KEY")
        upstream = _env("UPSTREAM_BASE_URL")
        if upstream is None:
            upstream = DEFAULT_OPENAI_UPSTREAM if api_key else _env("MOCK_UPSTREAM_BASE_URL", DEFAULT_MOCK_UPSTREAM)
        return cls(
            policy_path=_env("POLICY_PATH", "/policies/default_policy.yaml"),
            database_url=_env("DATABASE_URL", "sqlite+aiosqlite:///./audit.db"),
            redis_url=_env("REDIS_URL"),
            openai_api_key=api_key,
            upstream_base_url=upstream,
            mcp_upstream_url=_env("MCP_UPSTREAM_URL", "http://target_sandbox:8001/mcp/rpc"),
            upstream_timeout_s=_env_float("UPSTREAM_TIMEOUT_SECONDS", 60.0),
            policy_reload_interval_s=_env_float("POLICY_RELOAD_INTERVAL", 1.0),
            db_init_retries=_env_int("DB_INIT_RETRIES", 30),
            db_init_delay_s=_env_float("DB_INIT_DELAY_SECONDS", 1.0),
            admin_token=_env("ADMIN_TOKEN"),
            log_level=_env("LOG_LEVEL", "INFO"),
        )


class PolicyStore(Generic[T]):
    """Loads a YAML policy file and hot-reloads it when its mtime changes.

    * ``get()`` is called on the request hot path, so the filesystem is only
      stat()-ed once per ``reload_interval_s``.
    * The first load must succeed (raises otherwise). Later reloads that fail
      to parse/compile are logged and the previous known-good policy is kept.
    """

    def __init__(
        self,
        path: str | Path,
        compiler: Callable[[Any, str], T],
        reload_interval_s: float = 1.0,
    ) -> None:
        self._path = Path(path)
        self._compiler = compiler
        self._interval = max(0.0, reload_interval_s)
        self._lock = threading.Lock()
        self._policy: T | None = None
        self._mtime_ns: int | None = None
        self._last_check = 0.0
        self._version = ""
        self.reload(strict=True)

    @property
    def path(self) -> Path:
        return self._path

    @property
    def version_hash(self) -> str:
        return self._version

    def get(self) -> T:
        now = time.monotonic()
        if now - self._last_check >= self._interval:
            self._last_check = now
            try:
                mtime = self._path.stat().st_mtime_ns
            except OSError as exc:
                logger.error("policy file %s is not accessible (%s); keeping last good policy", self._path, exc)
            else:
                if mtime != self._mtime_ns:
                    self.reload(strict=False)
        assert self._policy is not None
        return self._policy

    def reload(self, strict: bool = False) -> bool:
        """Re-read the policy file. Returns True when a new policy was activated."""
        with self._lock:
            try:
                stat = self._path.stat()
                raw = self._path.read_bytes()
                data = yaml.safe_load(raw)
                digest = hashlib.sha256(raw).hexdigest()[:12]
                compiled = self._compiler(data, digest)
            except Exception as exc:  # noqa: BLE001 - any failure must keep the old policy
                if strict or self._policy is None:
                    raise RuntimeError(f"failed to load policy {self._path}: {exc}") from exc
                logger.error("policy reload rejected (%s); keeping version %s", exc, self._version)
                # Remember the mtime so a broken file is not re-parsed on every check.
                try:
                    self._mtime_ns = self._path.stat().st_mtime_ns
                except OSError:
                    pass
                return False
            self._policy = compiled
            self._mtime_ns = stat.st_mtime_ns
            self._version = digest
            self._last_check = time.monotonic()
            logger.info("policy loaded from %s (sha256:%s)", self._path, digest)
            return True
