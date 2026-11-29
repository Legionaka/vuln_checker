"""Bounded Redis admission tests for enrichment tasks."""

from __future__ import annotations

from collections.abc import Callable

from app.tasks import enrichment_queue


class _RedisStub:
    def __init__(self, results: list[int]) -> None:
        self.results = iter(results)
        self.released: list[tuple[str, str]] = []

    def eval(self, *_args: object) -> int:
        return next(self.results)

    def zrem(self, key: str, cve_id: str) -> int:
        self.released.append((key, cve_id))
        return 1

    def delete(self, _key: str) -> int:
        return 1


def test_enqueue_is_idempotent_and_reports_capacity(
    monkeypatch: Callable[..., object],
) -> None:
    redis_stub = _RedisStub([1, 0, -1])
    sent: list[tuple[tuple[object, ...], dict[str, object]]] = []
    monkeypatch.setattr(enrichment_queue, "get_redis", lambda: redis_stub)
    monkeypatch.setattr(
        enrichment_queue.celery_app,
        "send_task",
        lambda *args, **kwargs: sent.append((args, kwargs)),
    )

    assert enrichment_queue.enqueue_cve_enrichment("cve-2026-12345") == "queued"
    assert enrichment_queue.enqueue_cve_enrichment("CVE-2026-12345") == "already_queued"
    assert enrichment_queue.enqueue_cve_enrichment("CVE-2026-12346") == "full"
    assert len(sent) == 1
    assert sent[0][1]["queue"] == "celery"
    assert sent[0][1]["priority"] == 9


def test_publish_failure_releases_the_reserved_slot(
    monkeypatch: Callable[..., object],
) -> None:
    redis_stub = _RedisStub([1])
    monkeypatch.setattr(enrichment_queue, "get_redis", lambda: redis_stub)

    def fail_publish(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("broker unavailable")

    monkeypatch.setattr(enrichment_queue.celery_app, "send_task", fail_publish)
    assert enrichment_queue.enqueue_cve_enrichment("CVE-2026-12345") == "unavailable"
    assert redis_stub.released == [(enrichment_queue.RESERVATION_KEY, "CVE-2026-12345")]
