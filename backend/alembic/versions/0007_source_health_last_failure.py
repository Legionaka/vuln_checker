"""Keep the most recent source failure across successful fetches.

Revision ID: 0007_source_health_last_failure
Revises: 0006_live_observations
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0007_source_health_last_failure"
down_revision: str | None = "0006_live_observations"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] = None


def upgrade() -> None:
    """Add durable, sanitized last-failure metadata to source health."""
    op.add_column("source_health", sa.Column("last_failure_at", sa.DateTime(timezone=True)))
    op.add_column("source_health", sa.Column("last_failure_reason", sa.Text()))


def downgrade() -> None:
    """Remove last-failure metadata."""
    op.drop_column("source_health", "last_failure_reason")
    op.drop_column("source_health", "last_failure_at")
