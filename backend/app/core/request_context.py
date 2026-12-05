"""Request-local context shared by middleware and structured logging."""

from contextvars import ContextVar

request_id_context: ContextVar[str] = ContextVar("request_id", default="-")
