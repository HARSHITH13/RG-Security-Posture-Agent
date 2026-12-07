from __future__ import annotations

from app.observability.logging import REDACTED, redaction_processor


def test_redacts_sensitive_keys_and_token_patterns() -> None:
    event = {
        "event": "call",
        "authorization": "Bearer abc.def.ghi",
        "path": "/api/findings",
        "headers": {"Cookie": "rgsec_session=xyz", "x-trace": "t1"},
        "msg": "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl leaked",
        "conn": "Server=x;Password=hunter2;",
        # rgsec:ignore CFG-SECRET-001 fake token used to verify log redaction
        "gh": "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    }
    out = redaction_processor(None, "info", dict(event))
    assert out["authorization"] == REDACTED
    assert out["path"] == "/api/findings"  # 'path' must not be mistaken for a PAT key
    assert out["headers"]["Cookie"] == REDACTED and out["headers"]["x-trace"] == "t1"
    assert "eyJ" not in out["msg"]
    assert "hunter2" not in out["conn"]
    assert "ghp_" not in out["gh"]
