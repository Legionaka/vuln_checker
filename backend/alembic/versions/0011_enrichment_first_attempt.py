"""Track the start of an enrichment retry window.

Revision ID: 0011_enrichment_first_attempt
Revises: 0010_abusech_signal_summaries
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0011_enrichment_first_attempt"
down_revision: str | None = "0010_abusech_signal_summaries"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] = None


def upgrade() -> None:
    """Persist the first attempt timestamp for seven-day not-found finality."""
    op.add_column(
        "enrichment_attempt",
        sa.Column(
            "first_attempt_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )


def downgrade() -> None:
    """Remove retry-window metadata."""
    op.drop_column("enrichment_attempt", "first_attempt_at")
