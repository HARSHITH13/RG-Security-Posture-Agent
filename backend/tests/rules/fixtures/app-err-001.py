import logging
import traceback

log = logging.getLogger(__name__)


def positive_one(do):
    try:
        return do()
    except Exception as exc:
        # ruleid: APP-ERR-001.python
        return {"error": str(exc)}, 500


def positive_two(do):
    try:
        return do()
    except ValueError as err:
        # ruleid: APP-ERR-001.python
        return traceback.format_exc(), 500


def negative_one(do):
    try:
        return do()
    except Exception as exc:
        log.exception("failure: %s", exc)
        # ok: APP-ERR-001.python
        return {"error": "internal error", "correlation_id": "abc"}, 500


def negative_two(value):
    # ok: APP-ERR-001.python
    return str(value)
