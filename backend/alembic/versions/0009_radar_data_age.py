"""Set Radar freshness allowance from observed publication lag.

Revision ID: 0009_radar_data_age
Revises: 0008_nullable_source_record_cve
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0009_radar_data_age"
down_revision: str | None = "0008_nullable_source_record_cve"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] = None


def upgrade() -> None:
    """Allow three hours for Radar aggregate publication delay."""
    op.execute(
        "UPDATE source_health SET max_data_age_seconds = 10800 "
        "WHERE source = 'cloudflare_radar'"
    )
    op.execute(
        "UPDATE source_health SET state = CASE "
        "WHEN last_success_at IS NULL OR last_success_at < now() - "
        "(poll_interval_seconds * grace_intervals * interval '1 second') "
        "THEN 'offline' "
        "WHEN last_success_at >= now() - (poll_interval_seconds * 1.5 * interval '1 second') "
        "AND source_last_updated_at >= now() - interval '3 hours' THEN 'live' "
        "ELSE 'delayed' END WHERE source = 'cloudflare_radar'"
    )


def downgrade() -> None:
    """Restore the former two-bucket allowance."""
    op.execute(
        "UPDATE source_health SET max_data_age_seconds = 1800 "
        "WHERE source = 'cloudflare_radar'"
    )
    op.execute(
        "UPDATE source_health SET state = CASE "
        "WHEN last_success_at IS NULL OR last_success_at < now() - "
        "(poll_interval_seconds * grace_intervals * interval '1 second') "
        "THEN 'offline' "
        "WHEN last_success_at >= now() - (poll_interval_seconds * 1.5 * interval '1 second') "
        "AND source_last_updated_at >= now() - interval '30 minutes' THEN 'live' "
        "ELSE 'delayed' END WHERE source = 'cloudflare_radar'"
    )
