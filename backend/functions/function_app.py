"""Azure Functions workers (Python v2 programming model): scan_worker, ingest_worker, match_worker, ingest_daily.

They consume the Storage queues written by ``app.services.dispatch.QueueDispatcher`` and run the same
``job_messages.execute`` as the in-process dispatcher. Messages are validated strictly before anything runs.
Local run: see the README section "Queue workers (Azure Functions)".
"""

from __future__ import annotations

import sys
from datetime import UTC, datetime
from pathlib import Path

# The worker shares the backend package (``app``) with the web API; it lives one directory up.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import azure.functions as func  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.observability.logging import configure_logging, get_logger  # noqa: E402
from app.services.dispatch import make_dispatcher  # noqa: E402
from app.services.job_messages import (  # noqa: E402
    INGEST_QUEUE,
    MATCH_QUEUE,
    SCAN_QUEUE,
    IngestJob,
    execute,
    from_message,
)

configure_logging("INFO")
log = get_logger("rgsec.functions")
settings = get_settings()
dispatcher = make_dispatcher(settings)
app = func.FunctionApp()


def _run(msg: func.QueueMessage) -> None:
    job = from_message(msg.get_body())
    log.info("job_received", job=job.type, dequeue_count=msg.dequeue_count)
    execute(job, settings, dispatcher)


@app.queue_trigger(arg_name="msg", queue_name=SCAN_QUEUE, connection="RGSEC_STORAGE")
def scan_worker(msg: func.QueueMessage) -> None:
    _run(msg)


@app.queue_trigger(arg_name="msg", queue_name=INGEST_QUEUE, connection="RGSEC_STORAGE")
def ingest_worker(msg: func.QueueMessage) -> None:
    _run(msg)


@app.queue_trigger(arg_name="msg", queue_name=MATCH_QUEUE, connection="RGSEC_STORAGE")
def match_worker(msg: func.QueueMessage) -> None:
    _run(msg)


@app.timer_trigger(arg_name="timer", schedule="0 30 5 * * *", run_on_startup=False, use_monitor=True)
def ingest_daily(timer: func.TimerRequest) -> None:
    """Daily ingest at 05:30 UTC. Idempotent per UTC date (a re-run the same day is skipped)."""
    run_key = datetime.now(UTC).strftime("%Y-%m-%d")
    execute(IngestJob(run_key=run_key), settings, dispatcher)
