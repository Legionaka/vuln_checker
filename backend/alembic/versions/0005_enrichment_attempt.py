"""Add durable targeted enrichment attempt outcomes.

Revision ID: 0005_enrichment_attempt
Revises: 0004_source_health_max_data_age
Create Date: 2026-12-03
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0005_enrichment_attempt"
down_revision: str | None = "0004_source_health_max_data_age"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] = None


def upgrade() -> None:
    op.create_table(
        "enrichment_attempt",
        sa.Column("cve_id", sa.Text(), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column(
            "last_attempt_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("attempts", sa.Integer(), server_default="1", nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["cve_id"], ["cve.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source"], ["source_health.source"]),
        sa.PrimaryKeyConstraint("cve_id", "source"),
        sa.CheckConstraint(
            "outcome IN ('found', 'not_found', 'error', 'rate_limited')",
            name="ck_enrichment_attempt_outcome",
        ),
    )


def downgrade() -> None:
    op.drop_table("enrichment_attempt")
