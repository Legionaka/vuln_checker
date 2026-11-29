"""Create the Stage 1 vulnerability intelligence schema.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

STATUS_VALUES = "'unverified', 'corroborated', 'vendor_confirmed', 'patched', 'disputed'"
FAMILY_VALUES = "'cve-record', 'kev', 'advisory', 'vendor', 'community'"


def upgrade() -> None:
    """Create extensions, tables, indexes, triggers, and initial sources."""

    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    op.execute(
        """
        CREATE FUNCTION set_updated_at() RETURNS trigger AS $$
        BEGIN
            NEW.updated_at = now();
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE FUNCTION forbid_modification() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'verification_event is append-only';
        END;
        $$ LANGUAGE plpgsql
        """
    )

    op.create_table(
        "cve",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("title", sa.Text()),
        sa.Column("description", sa.Text()),
        sa.Column("status", sa.Text(), server_default="unverified", nullable=False),
        sa.Column("confidence", sa.SmallInteger(), server_default="0", nullable=False),
        sa.Column("status_changed_at", sa.DateTime(timezone=True)),
        sa.Column("cvss_score", sa.Numeric(3, 1)),
        sa.Column("cvss_version", sa.Text()),
        sa.Column("cvss_vector", sa.Text()),
        sa.Column(
            "severity",
            sa.Text(),
            sa.Computed(
                "CASE WHEN cvss_score IS NULL THEN NULL "
                "WHEN cvss_score >= 9.0 THEN 'critical' "
                "WHEN cvss_score >= 7.0 THEN 'high' "
                "WHEN cvss_score >= 4.0 THEN 'medium' "
                "WHEN cvss_score > 0 THEN 'low' ELSE 'none' END",
                persisted=True,
            ),
        ),
        sa.Column("epss_score", sa.Numeric(6, 5)),
        sa.Column("epss_percentile", sa.Numeric(6, 5)),
        sa.Column("epss_date", sa.Date()),
        sa.Column("in_kev", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("kev_date_added", sa.Date()),
        sa.Column("kev_due_date", sa.Date()),
        sa.Column("nvd_vuln_status", sa.Text()),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.Column("modified_at", sa.DateTime(timezone=True)),
        sa.Column(
            "affected",
            postgresql.JSONB(),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "fixed_versions",
            postgresql.JSONB(),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "reference_links",
            postgresql.JSONB(),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("source_count", sa.SmallInteger(), server_default="0", nullable=False),
        sa.Column(
            "search_vector",
            postgresql.TSVECTOR(),
            sa.Computed(
                "to_tsvector('english', coalesce(id, '') || ' ' || "
                "coalesce(title, '') || ' ' || coalesce(description, ''))",
                persisted=True,
            ),
            nullable=False,
        ),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'", name="id_format"),
        sa.CheckConstraint(f"status IN ({STATUS_VALUES})", name="status_values"),
        sa.CheckConstraint("confidence BETWEEN 0 AND 100", name="confidence_range"),
        sa.CheckConstraint("cvss_score BETWEEN 0 AND 10", name="cvss_score_range"),
        sa.CheckConstraint("epss_score BETWEEN 0 AND 1", name="epss_score_range"),
        sa.CheckConstraint("epss_percentile BETWEEN 0 AND 1", name="epss_percentile_range"),
        sa.PrimaryKeyConstraint("id", name="pk_cve"),
    )
    op.create_index("ix_cve_status", "cve", ["status"])
    op.create_index("ix_cve_severity", "cve", ["severity"])
    op.create_index(
        "ix_cve_in_kev", "cve", ["id"], unique=False, postgresql_where=sa.text("in_kev")
    )
    op.create_index(
        "ix_cve_updated_at_id",
        "cve",
        [sa.text("updated_at DESC"), sa.text("id DESC")],
    )
    op.create_index(
        "ix_cve_cvss_score",
        "cve",
        [sa.text("cvss_score DESC NULLS LAST"), "id"],
    )
    op.create_index(
        "ix_cve_epss_score",
        "cve",
        [sa.text("epss_score DESC NULLS LAST"), "id"],
    )
    op.create_index("ix_cve_search_vector", "cve", ["search_vector"], postgresql_using="gin")
    op.create_index(
        "ix_cve_title_trgm",
        "cve",
        ["title"],
        postgresql_using="gin",
        postgresql_ops={"title": "gin_trgm_ops"},
    )
    op.create_index(
        "ix_cve_affected",
        "cve",
        ["affected"],
        postgresql_using="gin",
        postgresql_ops={"affected": "jsonb_path_ops"},
    )
    op.execute(
        "CREATE TRIGGER trg_cve_set_updated_at BEFORE UPDATE ON cve "
        "FOR EACH ROW EXECUTE FUNCTION set_updated_at()"
    )

    op.create_table(
        "source_health",
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("family", sa.Text(), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column("state", sa.Text(), server_default="offline", nullable=False),
        sa.Column("poll_interval_seconds", sa.Integer(), nullable=False),
        sa.Column("grace_intervals", sa.SmallInteger(), server_default="3", nullable=False),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True)),
        sa.Column("last_success_at", sa.DateTime(timezone=True)),
        sa.Column("source_last_updated_at", sa.DateTime(timezone=True)),
        sa.Column("last_http_status", sa.SmallInteger()),
        sa.Column("consecutive_failures", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error", sa.Text()),
        sa.Column("attribution_text", sa.Text()),
        sa.Column("licence", sa.Text()),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(f"family IN ({FAMILY_VALUES})", name="family_values"),
        sa.CheckConstraint("state IN ('live', 'delayed', 'offline')", name="state_values"),
        sa.CheckConstraint("poll_interval_seconds > 0", name="poll_interval_positive"),
        sa.CheckConstraint("consecutive_failures >= 0", name="consecutive_failures_nonnegative"),
        sa.PrimaryKeyConstraint("source", name="pk_source_health"),
    )
    op.create_index("ix_source_health_state", "source_health", ["state"])
    op.execute(
        "CREATE TRIGGER trg_source_health_set_updated_at BEFORE UPDATE ON source_health "
        "FOR EACH ROW EXECUTE FUNCTION set_updated_at()"
    )
    op.bulk_insert(
        sa.table(
            "source_health",
            sa.column("source", sa.Text()),
            sa.column("family", sa.Text()),
            sa.column("display_name", sa.Text()),
            sa.column("poll_interval_seconds", sa.Integer()),
            sa.column("attribution_text", sa.Text()),
        ),
        [
            {
                "source": "cisa_kev",
                "family": "kev",
                "display_name": "CISA KEV",
                "poll_interval_seconds": 21600,
                "attribution_text": "Source: CISA Known Exploited Vulnerabilities Catalog",
            },
            {
                "source": "nvd",
                "family": "cve-record",
                "display_name": "NVD",
                "poll_interval_seconds": 1800,
                "attribution_text": "Source: NIST National Vulnerability Database",
            },
        ],
    )

    op.create_table(
        "source_record",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("family", sa.Text(), nullable=False),
        sa.Column("external_id", sa.Text(), nullable=False),
        sa.Column("cve_id", sa.Text(), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("content_hash", sa.CHAR(length=64), nullable=False),
        sa.Column("source_modified_at", sa.DateTime(timezone=True)),
        sa.Column(
            "fetched_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("is_current", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("withdrawn_at", sa.DateTime(timezone=True)),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(f"family IN ({FAMILY_VALUES})", name="family_values"),
        sa.CheckConstraint("content_hash ~ '^[0-9a-f]{64}$'", name="content_hash_sha256_hex"),
        sa.ForeignKeyConstraint(
            ["source"],
            ["source_health.source"],
            name="fk_source_record_source_source_health",
            onupdate="CASCADE",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["cve_id"], ["cve.id"], name="fk_source_record_cve_cve", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_source_record"),
        sa.UniqueConstraint(
            "source", "external_id", "content_hash", name="uq_source_record_version"
        ),
    )
    op.create_index(
        "uq_source_record_current",
        "source_record",
        ["source", "external_id"],
        unique=True,
        postgresql_where=sa.text("is_current"),
    )
    op.create_index(
        "ix_source_record_cve_current",
        "source_record",
        ["cve_id"],
        postgresql_where=sa.text("is_current"),
    )
    op.create_index(
        "ix_source_record_source_fetched",
        "source_record",
        ["source", sa.text("fetched_at DESC")],
    )

    op.create_table(
        "verification_event",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("cve_id", sa.Text(), nullable=False),
        sa.Column("old_status", sa.Text()),
        sa.Column("new_status", sa.Text(), nullable=False),
        sa.Column("rule_id", sa.Text(), nullable=False),
        sa.Column("rule_version", sa.Text(), server_default="1", nullable=False),
        sa.Column(
            "evidence",
            postgresql.JSONB(),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("confidence", sa.SmallInteger(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            f"old_status IS NULL OR old_status IN ({STATUS_VALUES})", name="old_status_values"
        ),
        sa.CheckConstraint(f"new_status IN ({STATUS_VALUES})", name="new_status_values"),
        sa.CheckConstraint("confidence BETWEEN 0 AND 100", name="confidence_range"),
        sa.CheckConstraint("old_status IS DISTINCT FROM new_status", name="status_must_change"),
        sa.ForeignKeyConstraint(
            ["cve_id"], ["cve.id"], name="fk_verification_event_cve_cve", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_verification_event"),
    )
    op.create_index(
        "ix_verification_event_cve_created",
        "verification_event",
        ["cve_id", sa.text("created_at DESC"), sa.text("id DESC")],
    )
    op.create_index(
        "ix_verification_event_created",
        "verification_event",
        [sa.text("created_at DESC"), sa.text("id DESC")],
    )
    op.create_index("ix_verification_event_rule", "verification_event", ["rule_id"])
    op.execute(
        "CREATE TRIGGER trg_verification_event_immutable "
        "BEFORE UPDATE OR DELETE ON verification_event "
        "FOR EACH ROW EXECUTE FUNCTION forbid_modification()"
    )


def downgrade() -> None:
    """Remove the Stage 1 schema and its helper functions and extension."""

    op.drop_table("verification_event")
    op.drop_table("source_record")
    op.drop_table("source_health")
    op.drop_table("cve")
    op.execute("DROP FUNCTION forbid_modification()")
    op.execute("DROP FUNCTION set_updated_at()")
    op.execute("DROP EXTENSION pg_trgm")
