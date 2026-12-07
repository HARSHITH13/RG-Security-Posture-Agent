"""Background job dispatch.

- ``LocalDispatcher``: in-process, one worker thread (the "worker concurrency 1" control from the threat model).
- ``QueueDispatcher``: Azure Storage queues consumed by the Functions workers (``functions/function_app.py``).
  Production authenticates with Managed Identity (``DefaultAzureCredential``); local development can use Azurite.
- ``InlineDispatcher``: synchronous, for tests and the CLI.
All of them run the same ``job_messages.execute``.
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Protocol

from app.core.config import Settings
from app.observability.logging import get_logger
from app.services.job_messages import QUEUE_OF, IngestJob, MatchJob, ScanJob, execute, to_message

log = get_logger(__name__)
AnyJob = ScanJob | IngestJob | MatchJob


class Dispatcher(Protocol):
    def submit(self, job: AnyJob) -> None: ...

    def shutdown(self) -> None: ...


class LocalDispatcher:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="rgsec-job")

    def submit(self, job: AnyJob) -> None:
        future = self._pool.submit(execute, job, self.settings, self)

        def _done(f: Future[Any]) -> None:
            exc = f.exception()
            if exc is not None:
                log.error("job_failed", job=job.type, error=type(exc).__name__)
            else:
                log.info("job_succeeded", job=job.type)

        future.add_done_callback(_done)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)


class InlineDispatcher:
    """Runs jobs synchronously. Errors are logged, not raised, like the background dispatchers."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings

    def submit(self, job: AnyJob) -> None:
        from app.core.config import get_settings

        try:
            execute(job, self.settings or get_settings(), self)
        except Exception as exc:
            log.error("job_failed", job=job.type, error=type(exc).__name__)

    def shutdown(self) -> None:
        return None


def queue_client(settings: Settings, queue_name: str) -> Any:
    from azure.storage.queue import QueueClient, TextBase64EncodePolicy

    if settings.storage_account_url:
        from azure.identity import DefaultAzureCredential

        return QueueClient(settings.storage_account_url, queue_name, credential=DefaultAzureCredential(),
                           message_encode_policy=TextBase64EncodePolicy())
    if settings.storage_connection is None:
        raise RuntimeError("queue dispatch needs RGSEC_STORAGE_ACCOUNT_URL or RGSEC_STORAGE_CONNECTION")
    return QueueClient.from_connection_string(settings.storage_connection.get_secret_value(), queue_name,
                                              message_encode_policy=TextBase64EncodePolicy())


class QueueDispatcher:
    """Base64-encoded JSON messages (the Functions queue trigger default encoding)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._clients: dict[str, Any] = {}

    def _client(self, queue_name: str) -> Any:
        if queue_name not in self._clients:
            client = queue_client(self.settings, queue_name)
            if self.settings.environment == "dev":
                from azure.core.exceptions import ResourceExistsError

                try:
                    client.create_queue()
                except ResourceExistsError:
                    log.debug("queue_exists", queue=queue_name)
            self._clients[queue_name] = client
        return self._clients[queue_name]

    def submit(self, job: AnyJob) -> None:
        self._client(QUEUE_OF[job.type]).send_message(to_message(job))
        log.info("job_enqueued", job=job.type)

    def shutdown(self) -> None:
        for client in self._clients.values():
            client.close()


def make_dispatcher(settings: Settings) -> Dispatcher:
    return QueueDispatcher(settings) if settings.dispatch_mode == "queue" else LocalDispatcher(settings)
