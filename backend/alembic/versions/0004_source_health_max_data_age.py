"""Add optional source data-age threshold and confirm KEV terms.

Revision ID: 0004_source_health_max_data_age
Revises: 0003_verification_event_reason
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0004_source_health_max_data_age"
down_revision: str | None = "0003_verification_event_reason"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add optional live-feed data age and persist the verified KEV licence."""

    op.add_column(
        "source_health",
        sa.Column("max_data_age_seconds", sa.Integer(), nullable=True),
    )
    op.execute(
        "UPDATE source_health "
        "SET attribution_text = 'Source: CISA Known Exploited Vulnerabilities Catalog', "
        "licence = 'CC0 1.0 Universal' "
        "WHERE source = 'cisa_kev'"
    )


def downgrade() -> None:
    """Restore the prior KEV licence value and remove the optional threshold."""

    op.execute("UPDATE source_health SET licence = NULL WHERE source = 'cisa_kev'")
    op.drop_column("source_health", "max_data_age_seconds")
