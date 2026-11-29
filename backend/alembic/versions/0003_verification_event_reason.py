"""Add a constrained reason to verification events.

Revision ID: 0003_verification_event_reason
Revises: 0002_advisories_and_scores
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0003_verification_event_reason"
down_revision: str | None = "0002_advisories_and_scores"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

REASON_VALUES = (
    "'initial', 'evidence_added', 'evidence_changed', 'evidence_withdrawn', "
    "'dispute_withdrawn', 'rule_change'"
)


def upgrade() -> None:
    """Add nullable reason field for new verification audit events."""

    op.add_column("verification_event", sa.Column("reason", sa.Text(), nullable=True))
    op.create_check_constraint(
        "reason_values",
        "verification_event",
        f"reason IS NULL OR reason IN ({REASON_VALUES})",
    )


def downgrade() -> None:
    """Remove the reason constraint and column."""

    op.execute(
        "ALTER TABLE verification_event "
        "DROP CONSTRAINT ck_verification_event_reason_values"
    )
    op.drop_column("verification_event", "reason")
