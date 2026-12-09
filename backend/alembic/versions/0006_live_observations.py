"""Add aggregated live observation and display signal tables.

Revision ID: 0006_live_observations
Revises: 0005a_search_and_lookup_indexes
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0006_live_observations"
down_revision: str | None = "0005a_search_and_lookup_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] = None


def upgrade() -> None:
    """Create storage for aggregated observations and safe display signals."""
    for table in ("source_health", "source_record"):
        op.execute(f"ALTER TABLE {table} DROP CONSTRAINT ck_{table}_family_values")
        op.create_check_constraint(
            "family_values", table,
            "family IN ('cve-record', 'kev', 'advisory', 'vendor', 'community', 'score', 'live')",
        )

    op.create_table(
        "attack_observation",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("attack_type", sa.Text(), nullable=False),
        sa.Column("target_country", sa.CHAR(2), nullable=False),
        sa.Column("bucket_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("bucket_seconds", sa.Integer(), nullable=False),
        sa.Column("value", sa.Float(), nullable=False),
        sa.Column("unit", sa.Text(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "fetched_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "attack_type IN ('network_layer', 'application_layer', 'other')",
            name="attack_type_values",
        ),
        sa.CheckConstraint("bucket_seconds > 0", name="bucket_seconds_positive"),
        sa.ForeignKeyConstraint(["source"], ["source_health.source"], ondelete="RESTRICT"),
        sa.UniqueConstraint(
            "source", "attack_type", "target_country", "bucket_start", "bucket_seconds",
            name="uq_attack_observation_source_type_country_bucket",
        ),
    )
    op.create_index(
        "ix_attack_observation_bucket_start", "attack_observation",
        [sa.text("bucket_start DESC")],
    )
    op.create_index(
        "ix_attack_observation_country_bucket", "attack_observation",
        ["target_country", sa.text("bucket_start DESC")],
    )

    op.create_table(
        "live_signal",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), primary_key=True),
        sa.Column("source", sa.Text(), nullable=False),
        sa.Column("external_id", sa.Text(), nullable=False),
        sa.Column("signal_type", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("target_country", sa.CHAR(2)),
        sa.Column("cve_id", sa.Text()),
        sa.Column("reference_url", sa.Text()),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "fetched_at", sa.DateTime(timezone=True), nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "signal_type IN ('traffic_change', 'malware_indicator', 'c2_indicator', "
            "'scanner_activity', 'other')",
            name="signal_type_values",
        ),
        sa.ForeignKeyConstraint(["source"], ["source_health.source"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["cve_id"], ["cve.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("source", "external_id", name="uq_live_signal_source_external_id"),
    )
    op.create_index(
        "ix_live_signal_observed_id", "live_signal",
        [sa.text("observed_at DESC"), sa.text("id DESC")],
    )
    op.create_index(
        "ix_live_signal_cve_id", "live_signal", ["cve_id"],
        postgresql_where=sa.text("cve_id IS NOT NULL"),
    )

    op.bulk_insert(
        sa.table(
            "source_health",
            sa.column("source", sa.Text()), sa.column("family", sa.Text()),
            sa.column("display_name", sa.Text()), sa.column("poll_interval_seconds", sa.Integer()),
            sa.column("max_data_age_seconds", sa.Integer()),
            sa.column("attribution_text", sa.Text()),
            sa.column("licence", sa.Text()),
        ),
        [
            {
                "source": "cloudflare_radar", "family": "live", "display_name": "Cloudflare Radar",
                "poll_interval_seconds": 900, "max_data_age_seconds": 1800,
                "attribution_text": "Source: Cloudflare Radar",
                "licence": "CC BY-NC 4.0; non-commercial use only",
            },
            {
                "source": "abusech", "family": "live", "display_name": "abuse.ch",
                "poll_interval_seconds": 300, "max_data_age_seconds": 900,
                "attribution_text": "Source: abuse.ch (URLhaus and ThreatFox)",
                "licence": (
                    "Community API fair use; commercial or for-profit use may require "
                    "a paid subscription"
                ),
            },
        ],
    )


def downgrade() -> None:
    """Remove Stage 4 storage and source registrations."""
    op.drop_index("ix_live_signal_cve_id", table_name="live_signal")
    op.drop_index("ix_live_signal_observed_id", table_name="live_signal")
    op.drop_table("live_signal")
    op.drop_index("ix_attack_observation_country_bucket", table_name="attack_observation")
    op.drop_index("ix_attack_observation_bucket_start", table_name="attack_observation")
    op.drop_table("attack_observation")
    op.execute("DELETE FROM source_record WHERE source IN ('cloudflare_radar', 'abusech')")
    op.execute("DELETE FROM source_health WHERE source IN ('cloudflare_radar', 'abusech')")
    for table in ("source_record", "source_health"):
        op.execute(f"ALTER TABLE {table} DROP CONSTRAINT ck_{table}_family_values")
        op.create_check_constraint(
            "family_values", table,
            "family IN ('cve-record', 'kev', 'advisory', 'vendor', 'community', 'score')",
        )
