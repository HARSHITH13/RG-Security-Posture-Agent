"""Background job dispatch.

Phase 2.1 runs jobs in-process on a single worker thread (matches the "worker concurrency 1" control in the threat
model). Phase 2.2 swaps this for Azure Storage queues consumed by the Functions workers; callers only use ``submit``.
"""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Protocol

from app.observability.logging import get_logger

log = get_logger(__name__)


class Dispatcher(Protocol):
    def submit(self, name: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None: ...

    def shutdown(self) -> None: ...


class LocalDispatcher:
    def __init__(self) -> None:
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="rgsec-job")

    def submit(self, name: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        future = self._pool.submit(fn, *args, **kwargs)

        def _done(f: Future[Any]) -> None:
            exc = f.exception()
            if exc is not None:
                log.error("job_failed", job=name, error=type(exc).__name__)
            else:
                log.info("job_succeeded", job=name)

        future.add_done_callback(_done)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)


class InlineDispatcher:
    """Runs jobs synchronously (tests and CLI). Errors are logged, not raised, like the background dispatcher."""

    def submit(self, name: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
        try:
            fn(*args, **kwargs)
        except Exception as exc:
            log.error("job_failed", job=name, error=type(exc).__name__)

    def shutdown(self) -> None:
        return None
