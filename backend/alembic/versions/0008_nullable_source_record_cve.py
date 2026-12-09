"""Allow raw snapshots for aggregate sources without a CVE.

Revision ID: 0008_nullable_source_record_cve
Revises: 0007_source_health_last_failure
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0008_nullable_source_record_cve"
down_revision: str | None = "0007_source_health_last_failure"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] = None


def upgrade() -> None:
    """Make the CVE link optional for non-CVE source payloads."""
    op.alter_column("source_record", "cve_id", existing_type=sa.Text(), nullable=True)


def downgrade() -> None:
    """Drop unlinked snapshots before restoring the required CVE link."""
    op.execute("DELETE FROM source_record WHERE cve_id IS NULL")
    op.alter_column("source_record", "cve_id", existing_type=sa.Text(), nullable=False)
