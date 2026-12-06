"""Request ID propagation and structured request logging tests."""

import json
import logging
import re
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from app.core.db import get_db
from app.core.logging import JsonFormatter
from app.core.redis import get_redis
from app.main import app


class HealthySession:
    def execute(self, _statement: object) -> None:
        return None


class HealthyRedis:
    def ping(self) -> bool:
        return True


def _override_dependencies() -> None:
    def override_db() -> Generator[HealthySession, None, None]:
        yield HealthySession()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_redis] = lambda: HealthyRedis()


def test_request_id_is_echoed_and_written_to_json_log(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.core import request_id as request_id_module

    entries: list[tuple[str, dict[str, object]]] = []

    def capture(message: str, *args: object, **kwargs: object) -> None:
        extra = kwargs.get("extra", {})
        assert isinstance(extra, dict)
        entries.append((message, extra))

    monkeypatch.setattr(request_id_module.logger, "info", capture)
    _override_dependencies()
    try:
        with TestClient(app) as client:
            response = client.get(
                "/api/v1/health?probe=never-log-this",
                headers={"X-Request-ID": "test.request-42"},
            )
    finally:
        app.dependency_overrides.clear()

    assert response.headers["X-Request-ID"] == "test.request-42"
    message, extra = entries[0]
    assert message == "HTTP request complete"
    assert extra == {
        "http_method": "GET",
        "path": "/api/v1/health",
        "status_code": 200,
        "duration_ms": extra["duration_ms"],
    }
    record = logging.LogRecord(
        name="vulnwatch.request", level=logging.INFO, pathname=__file__,
        lineno=1, msg=message, args=(), exc_info=None,
    )
    record.request_id = "test.request-42"
    for key, value in extra.items():
        setattr(record, key, value)
    payload = json.loads(JsonFormatter().format(record))
    assert payload["request_id"] == "test.request-42"
    assert payload["message"] == "HTTP request complete"
    assert "never-log-this" not in json.dumps(payload)


def test_invalid_request_id_is_replaced_with_a_safe_value() -> None:
    _override_dependencies()
    try:
        with TestClient(app) as client:
            response = client.get("/api/v1/health", headers={"X-Request-ID": "bad\r\nid"})
    finally:
        app.dependency_overrides.clear()

    request_id = response.headers["X-Request-ID"]
    assert re.fullmatch(r"[a-f0-9]{32}", request_id)


def test_json_formatter_redacts_configured_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "json-log-secret-marker"
    monkeypatch.setenv("NVD_API_KEY", secret)
    record = logging.LogRecord(
        name="test.logger",
        level=logging.WARNING,
        pathname=__file__,
        lineno=1,
        msg="request failed with key %s",
        args=(secret,),
        exc_info=None,
    )

    payload = JsonFormatter().format(record)
    assert secret not in payload
    assert json.loads(payload)["message"] == "request failed with key [REDACTED]"


def test_http_client_request_summaries_do_not_log_full_urls() -> None:
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING
    assert logging.getLogger("httpcore").getEffectiveLevel() >= logging.WARNING
