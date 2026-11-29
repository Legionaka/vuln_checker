"""Tests for fetch-age source health classification."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from app.ingestion.source_state import calculate_source_state


def _health(
    *,
    last_success_at: datetime | None,
    poll_interval_seconds: int = 100,
    grace_intervals: int = 3,
    max_data_age_seconds: int | None = None,
    source_last_updated_at: datetime | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        last_success_at=last_success_at,
        poll_interval_seconds=poll_interval_seconds,
        grace_intervals=grace_intervals,
        max_data_age_seconds=max_data_age_seconds,
        source_last_updated_at=source_last_updated_at,
    )


def test_no_success_is_offline() -> None:
    now = datetime.now(UTC)
    assert calculate_source_state(_health(last_success_at=None), now) == "offline"


def test_fetch_age_boundaries_follow_poll_and_grace_periods() -> None:
    now = datetime.now(UTC)
    assert (
        calculate_source_state(
            _health(last_success_at=now - timedelta(seconds=150)), now
        )
        == "live"
    )
    assert (
        calculate_source_state(
            _health(last_success_at=now - timedelta(seconds=151)), now
        )
        == "delayed"
    )
    assert (
        calculate_source_state(
            _health(last_success_at=now - timedelta(seconds=300)), now
        )
        == "delayed"
    )
    assert (
        calculate_source_state(
            _health(last_success_at=now - timedelta(seconds=301)), now
        )
        == "offline"
    )


def test_catalogue_publication_age_does_not_affect_fetch_state() -> None:
    now = datetime.now(UTC)
    health = _health(
        last_success_at=now,
        source_last_updated_at=now - timedelta(days=30),
    )
    assert calculate_source_state(health, now) == "live"


def test_max_data_age_applies_to_live_feeds_only() -> None:
    now = datetime.now(UTC)
    recent_fetch = now - timedelta(seconds=20)
    assert (
        calculate_source_state(
            _health(
                last_success_at=recent_fetch,
                max_data_age_seconds=300,
                source_last_updated_at=now - timedelta(seconds=300),
            ),
            now,
        )
        == "live"
    )
    assert (
        calculate_source_state(
            _health(
                last_success_at=recent_fetch,
                max_data_age_seconds=300,
                source_last_updated_at=now - timedelta(seconds=301),
            ),
            now,
        )
        == "delayed"
    )
    assert (
        calculate_source_state(
            _health(last_success_at=recent_fetch, max_data_age_seconds=300), now
        )
        == "delayed"
    )
