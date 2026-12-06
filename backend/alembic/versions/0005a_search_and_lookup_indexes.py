"""Expand CVE full-text search and index advisory alias lookups.

Revision ID: 0005a_search_and_lookup_indexes
Revises: 0005_enrichment_attempt
Create Date: 2026-12-06
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0005a_search_and_lookup_indexes"
down_revision: str | None = "0005_enrichment_attempt"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] = None

OLD_SEARCH_EXPRESSION = (
    "to_tsvector('english', coalesce(id, '') || ' ' || "
    "coalesce(title, '') || ' ' || coalesce(description, ''))"
)
NEW_SEARCH_EXPRESSION = (
    "to_tsvector('english', coalesce(id, '') || ' ' || "
    "coalesce(title, '') || ' ' || coalesce(description, '') || ' ' || "
    "coalesce(affected::text, ''))"
)


def upgrade() -> None:
    """Index product text searches and advisory CVE alias matching."""

    op.drop_index("ix_cve_search_vector", table_name="cve")
    op.drop_column("cve", "search_vector")
    op.add_column(
        "cve",
        sa.Column(
            "search_vector",
            postgresql.TSVECTOR(),
            sa.Computed(NEW_SEARCH_EXPRESSION, persisted=True),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_cve_search_vector", "cve", ["search_vector"], postgresql_using="gin"
    )
    op.create_index("ix_advisory_aliases", "advisory", ["aliases"], postgresql_using="gin")


def downgrade() -> None:
    """Restore the prior search expression and remove the alias index."""

    op.drop_index("ix_advisory_aliases", table_name="advisory")
    op.drop_index("ix_cve_search_vector", table_name="cve")
    op.drop_column("cve", "search_vector")
    op.add_column(
        "cve",
        sa.Column(
            "search_vector",
            postgresql.TSVECTOR(),
            sa.Computed(OLD_SEARCH_EXPRESSION, persisted=True),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_cve_search_vector", "cve", ["search_vector"], postgresql_using="gin"
    )
