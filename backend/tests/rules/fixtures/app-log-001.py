import logging

log = logging.getLogger(__name__)


def positives(do):
    # ruleid: APP-LOG-001.python
    try:
        do()
    except:
        pass
    # ruleid: APP-LOG-001.python
    try:
        do()
    except Exception:
        pass


def negatives(do):
    # ok: APP-LOG-001.python
    try:
        do()
    except Exception:
        log.exception("do failed")
    # ok: APP-LOG-001.python
    try:
        do()
    except ValueError as exc:
        raise RuntimeError("bad value") from exc
