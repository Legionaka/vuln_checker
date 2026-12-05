"""JSON log formatting with request IDs and credential redaction."""

import json
import logging
import os
from datetime import UTC, datetime
from typing import Any

from app.core.request_context import request_id_context

_factory_configured = False
_SECRET_ENV_NAMES = ("NVD_API_KEY", "GITHUB_TOKEN")


class JsonFormatter(logging.Formatter):
    """Serialize application log records as safe JSON lines."""

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        for name in _SECRET_ENV_NAMES:
            secret = os.environ.get(name)
            if secret:
                message = message.replace(secret, "[REDACTED]")

        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": message,
            "request_id": getattr(record, "request_id", "-"),
        }
        for field in ("http_method", "path", "status_code", "duration_ms"):
            value = getattr(record, field, None)
            if value is not None:
                payload[field] = value
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def configure_logging() -> None:
    """Configure JSON output and attach the current request ID to each record."""

    global _factory_configured
    if not _factory_configured:
        previous_factory = logging.getLogRecordFactory()

        def record_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
            record = previous_factory(*args, **kwargs)
            record.request_id = request_id_context.get()
            return record

        logging.setLogRecordFactory(record_factory)
        _factory_configured = True

    root = logging.getLogger()
    root.setLevel(logging.INFO)
    # HTTPX's INFO request summaries include the full URL, including queries.
    # Keep those client details out of application logs.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    if not root.handlers:
        handler: logging.Handler = logging.StreamHandler()
        root.addHandler(handler)
    for handler in root.handlers:
        handler.setFormatter(JsonFormatter())
