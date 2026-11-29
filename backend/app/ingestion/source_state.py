"""Deterministic source-health state calculation from fetch freshness."""

from datetime import datetime

from app.models import SourceHealth


def calculate_source_state(health: SourceHealth, now: datetime) -> str:
    """Classify source health using fetch age and optional live-feed data age."""

    last_success = health.last_success_at
    if last_success is None:
        return "offline"

    fetch_age = max(0.0, (now - last_success).total_seconds())
    poll_interval = health.poll_interval_seconds
    grace_period = poll_interval * health.grace_intervals
    if fetch_age > grace_period:
        return "offline"
    if fetch_age > poll_interval * 1.5:
        return "delayed"

    max_data_age = health.max_data_age_seconds
    if max_data_age is not None:
        published_at = health.source_last_updated_at
        if published_at is None:
            return "delayed"
        data_age = max(0.0, (now - published_at).total_seconds())
        if data_age > max_data_age:
            return "delayed"

    return "live"
