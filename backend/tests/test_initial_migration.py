"""PostgreSQL integration checks for the initial migration."""

from __future__ import annotations

import uuid
from pathlib import Path

import psycopg
import pytest
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from alembic import command
from app.core.config import get_settings


def _alembic_config(database_url: str) -> Config:
    backend_dir = Path(__file__).resolve().parents[1]
    config = Config(str(backend_dir / "alembic.ini"))
    config.set_main_option("script_location", str(backend_dir / "alembic"))
    config.attributes["database_url"] = database_url
    return config


def _assert_rejected(
    connection: psycopg.Connection[object],
    sql: str,
    params: tuple[object, ...],
    error_type: type[Exception] = psycopg.IntegrityError,
) -> None:
    with pytest.raises(error_type):
        with connection.transaction():
            connection.execute(sql, params)


def test_initial_migration_constraints_and_downgrade() -> None:
    """Apply to an empty database, verify constraints, then remove its schema."""

    settings = get_settings()
    app_url = make_url(settings.database_url)
    admin_url = app_url.set(database="postgres")
    database_name = f"vulnwatch_migration_{uuid.uuid4().hex[:12]}"
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    migration_url = app_url.set(database=database_name).render_as_string(hide_password=False)

    try:
        with admin_engine.connect() as admin_connection:
            admin_connection.execute(text(f'CREATE DATABASE "{database_name}"'))

        migration_config = _alembic_config(migration_url)
        command.upgrade(migration_config, "head")
        psycopg_url = migration_url.replace("postgresql+psycopg://", "postgresql://", 1)
        command.downgrade(migration_config, "0009_radar_data_age")
        with psycopg.connect(psycopg_url) as conversion_connection:
            conversion_connection.execute(
                "INSERT INTO live_signal (source, external_id, signal_type, title, observed_at) "
                "VALUES ('abusech', 'urlhaus:6543210', 'malware_indicator', "
                "'A malware distribution indicator was reported', now())"
            )
        command.upgrade(migration_config, "head")
        with psycopg.connect(psycopg_url) as conversion_connection:
            converted = conversion_connection.execute(
                "SELECT external_id, title FROM live_signal WHERE source = 'abusech'"
            ).fetchall()
            archived_count = conversion_connection.execute(
                "SELECT count(*) FROM live_signal_abusech_archive"
            ).fetchone()[0]
            assert archived_count == 1
            assert len(converted) == 1
            assert converted[0][0].startswith("urlhaus:malware_indicator:")
            assert "1 new malware distribution URLs" in converted[0][1]
        command.downgrade(migration_config, "0009_radar_data_age")
        with psycopg.connect(psycopg_url) as conversion_connection:
            restored = conversion_connection.execute(
                "SELECT external_id FROM live_signal WHERE source = 'abusech'"
            ).fetchall()
            assert restored == [("urlhaus:6543210",)]
        command.upgrade(migration_config, "head")
        with psycopg.connect(psycopg_url) as connection:
            derived = connection.execute(
                "INSERT INTO cve (id, title, description, cvss_score) "
                "VALUES (%s, %s, %s, %s) RETURNING severity, "
                "search_vector @@ plainto_tsquery('english', 'Valid CVE')",
                ("CVE-2026-12345", "Valid CVE", "A test vulnerability", 9.8),
            ).fetchone()
            assert derived == ("critical", True)
            product_search = connection.execute(
                "UPDATE cve SET affected = %s::jsonb WHERE id = %s "
                "RETURNING search_vector @@ plainto_tsquery('english', 'SearchOnlyWidget')",
                ('[{"product":"SearchOnlyWidget"}]', "CVE-2026-12345"),
            ).fetchone()
            assert product_search == (True,)
            alias_index = connection.execute(
                "SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_advisory_aliases'"
            ).fetchone()
            assert alias_index is not None and "USING gin (aliases)" in alias_index[0]
            connection.execute(
                "INSERT INTO enrichment_attempt (cve_id, source, outcome) VALUES (%s, %s, %s)",
                ("CVE-2026-12345", "nvd", "found"),
            )
            _assert_rejected(
                connection,
                "INSERT INTO enrichment_attempt (cve_id, source, outcome) VALUES (%s, %s, %s)",
                ("CVE-2026-12345", "ghsa", "bad"),
            )
            seeded_sources = connection.execute(
                "SELECT source, family, poll_interval_seconds, max_data_age_seconds "
                "FROM source_health ORDER BY source"
            ).fetchall()
            assert seeded_sources == [
                ("abusech", "live", 300, 900),
                ("cisa_kev", "kev", 21600, None),
                ("cloudflare_radar", "live", 900, 10800),
                ("epss", "score", 86400, None),
                ("ghsa", "advisory", 1800, None),
                ("nvd", "cve-record", 1800, None),
                ("osv", "advisory", 3600, None),
            ]
            freshness_values = connection.execute(
                "SELECT source, max_data_age_seconds, attribution_text, licence "
                "FROM source_health ORDER BY source"
            ).fetchall()
            original_sources = [
                row for row in freshness_values if row[0] not in {"abusech", "cloudflare_radar"}
            ]
            assert all(row[1] is None for row in original_sources)
            kev_source_health = next(row for row in freshness_values if row[0] == "cisa_kev")
            assert kev_source_health == (
                "cisa_kev",
                None,
                "Source: CISA Known Exploited Vulnerabilities Catalog",
                "CC0 1.0 Universal",
            )
            live_sources = connection.execute(
                "SELECT source, family, poll_interval_seconds, max_data_age_seconds, "
                "attribution_text, licence FROM source_health WHERE family = 'live' ORDER BY source"
            ).fetchall()
            assert live_sources == [
                (
                    "abusech",
                    "live",
                    300,
                    900,
                    "Source: abuse.ch (URLhaus and ThreatFox)",
                    "Community API fair use; commercial or for-profit use may require "
                    "a paid subscription",
                ),
                (
                    "cloudflare_radar",
                    "live",
                    900,
                    10800,
                    "Source: Cloudflare Radar",
                    "CC BY-NC 4.0; non-commercial use only",
                ),
            ]
            live_columns = connection.execute(
                "SELECT table_name, column_name FROM information_schema.columns "
                "WHERE table_name IN ('attack_observation','live_signal') "
                "ORDER BY table_name, ordinal_position"
            ).fetchall()
            assert [column for _, column in live_columns] == [
                "id",
                "source",
                "attack_type",
                "target_country",
                "bucket_start",
                "bucket_seconds",
                "value",
                "unit",
                "observed_at",
                "fetched_at",
                "id",
                "source",
                "external_id",
                "signal_type",
                "title",
                "target_country",
                "cve_id",
                "reference_url",
                "observed_at",
                "fetched_at",
            ]
            connection.execute(
                "INSERT INTO attack_observation "
                "(source, attack_type, target_country, bucket_start, bucket_seconds, "
                "value, unit, observed_at) "
                "VALUES (%s, %s, %s, now(), %s, %s, %s, now())",
                ("cloudflare_radar", "network_layer", "ZA", 900, 7.5, "share_percent"),
            )
            _assert_rejected(
                connection,
                "INSERT INTO attack_observation "
                "(source, attack_type, target_country, bucket_start, bucket_seconds, "
                "value, unit, observed_at) "
                "VALUES (%s, %s, %s, now(), %s, %s, %s, now())",
                ("cloudflare_radar", "origin_country", "ZA", 900, 7.5, "share_percent"),
            )
            _assert_rejected(
                connection,
                "INSERT INTO attack_observation "
                "(source, attack_type, target_country, bucket_start, bucket_seconds, "
                "value, unit, observed_at) "
                "VALUES (%s, %s, %s, now(), %s, %s, %s, now())",
                ("cloudflare_radar", "network_layer", "ZA", 0, 7.5, "share_percent"),
            )
            advisory_columns = connection.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = 'advisory' ORDER BY ordinal_position"
            ).fetchall()
            assert [row[0] for row in advisory_columns] == [
                "id",
                "source",
                "external_id",
                "cve_id",
                "aliases",
                "summary",
                "url",
                "affected",
                "fixed_versions",
                "source_record_id",
                "published_at",
                "modified_at",
                "withdrawn_at",
                "created_at",
                "updated_at",
            ]
            # EPSS is accepted as a source family while retaining score-family separation.
            connection.execute(
                "INSERT INTO source_record "
                "(source, family, external_id, cve_id, payload, content_hash) "
                "VALUES (%s, %s, %s, %s, %s::jsonb, %s)",
                ("epss", "score", "CVE-2026-12345", "CVE-2026-12345", "{}", "d" * 64),
            )
            connection.execute(
                "INSERT INTO source_record "
                "(source, family, external_id, cve_id, payload, content_hash) "
                "VALUES (%s, %s, %s, NULL, %s::jsonb, %s)",
                (
                    "cloudflare_radar",
                    "live",
                    "radar:network_layer:2026-12-09T00:00:00+00:00",
                    '{"success":true}',
                    "e" * 64,
                ),
            )

            cve_cases = [
                ("INSERT INTO cve (id) VALUES (%s)", ("not-a-cve",)),
                ("INSERT INTO cve (id, status) VALUES (%s, %s)", ("CVE-2026-12346", "unknown")),
                ("INSERT INTO cve (id, confidence) VALUES (%s, %s)", ("CVE-2026-12347", 101)),
                ("INSERT INTO cve (id, cvss_score) VALUES (%s, %s)", ("CVE-2026-12348", 10.1)),
                ("INSERT INTO cve (id, epss_score) VALUES (%s, %s)", ("CVE-2026-12349", 1.1)),
                (
                    "INSERT INTO cve (id, epss_percentile) VALUES (%s, %s)",
                    ("CVE-2026-12350", 1.1),
                ),
            ]
            for sql, params in cve_cases:
                _assert_rejected(connection, sql, params)

            source_health_cases = [
                (
                    "INSERT INTO source_health "
                    "(source, family, display_name, poll_interval_seconds) "
                    "VALUES (%s, %s, %s, %s)",
                    ("invalid-family", "unknown", "Invalid", 60),
                ),
                (
                    "INSERT INTO source_health "
                    "(source, family, display_name, state, poll_interval_seconds) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    ("invalid-state", "vendor", "Invalid", "unknown", 60),
                ),
                (
                    "INSERT INTO source_health "
                    "(source, family, display_name, poll_interval_seconds) "
                    "VALUES (%s, %s, %s, %s)",
                    ("invalid-interval", "vendor", "Invalid", 0),
                ),
                (
                    "INSERT INTO source_health "
                    "(source, family, display_name, poll_interval_seconds, consecutive_failures) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    ("invalid-failures", "vendor", "Invalid", 60, -1),
                ),
            ]
            for sql, params in source_health_cases:
                _assert_rejected(connection, sql, params)

            record_sql = (
                "INSERT INTO source_record "
                "(source, family, external_id, cve_id, payload, content_hash) "
                "VALUES (%s, %s, %s, %s, %s::jsonb, %s)"
            )
            record_params = (
                "nvd",
                "cve-record",
                "CVE-2026-12345",
                "CVE-2026-12345",
                '{"id":"CVE-2026-12345"}',
                "a" * 64,
            )
            connection.execute(record_sql, record_params)
            record_cases = [
                (record_sql, ("unknown", "cve-record", "x", "CVE-2026-12345", "{}", "b" * 64)),
                (record_sql, ("nvd", "unknown", "x", "CVE-2026-12345", "{}", "b" * 64)),
                (record_sql, ("nvd", "cve-record", "x", "CVE-2026-12345", "{}", "short")),
                (record_sql, ("nvd", "cve-record", "x", "CVE-2026-12346", "{}", "b" * 64)),
                (
                    record_sql,
                    (
                        "nvd",
                        "cve-record",
                        "CVE-2026-12345",
                        "CVE-2026-12345",
                        "{}",
                        "a" * 64,
                    ),
                ),
            ]
            for sql, params in record_cases:
                _assert_rejected(connection, sql, params)
            _assert_rejected(
                connection,
                "INSERT INTO source_record "
                "(source, family, external_id, cve_id, payload, content_hash) "
                "VALUES (%s, %s, %s, %s, %s::jsonb, %s)",
                ("nvd", "cve-record", "CVE-2026-12345", "CVE-2026-12345", "{}", "c" * 64),
            )

            event_sql = (
                "INSERT INTO verification_event "
                "(cve_id, old_status, new_status, rule_id, confidence) "
                "VALUES (%s, %s, %s, %s, %s) RETURNING id"
            )
            event_cases = [
                (event_sql, ("CVE-2026-12345", "unknown", "patched", "r4_fixed_version", 90)),
                (event_sql, ("CVE-2026-12345", "unverified", "unknown", "r1", 90)),
                (event_sql, ("CVE-2026-12345", "unverified", "patched", "r4", 101)),
                (event_sql, ("CVE-2026-12345", "unverified", "unverified", "r1", 20)),
                (event_sql, ("CVE-2026-12346", "unverified", "patched", "r4", 90)),
            ]
            for sql, params in event_cases:
                _assert_rejected(connection, sql, params)

            reason_sql = (
                "INSERT INTO verification_event "
                "(cve_id, old_status, new_status, rule_id, reason, confidence) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id"
            )
            reason_event = connection.execute(
                reason_sql,
                (
                    "CVE-2026-12345",
                    None,
                    "unverified",
                    "r1_community_only",
                    "initial",
                    0,
                ),
            ).fetchone()
            assert reason_event is not None
            _assert_rejected(
                connection,
                reason_sql,
                (
                    "CVE-2026-12345",
                    None,
                    "unverified",
                    "r1_community_only",
                    "source_disappeared",
                    0,
                ),
            )

            event_id = connection.execute(
                event_sql,
                ("CVE-2026-12345", None, "unverified", "r1_community_only", 0),
            ).fetchone()
            assert event_id is not None
            _assert_rejected(
                connection,
                "UPDATE verification_event SET rule_id = %s WHERE id = %s",
                ("changed", event_id[0]),
                psycopg.errors.RaiseException,
            )
            _assert_rejected(
                connection,
                "DELETE FROM verification_event WHERE id = %s",
                (event_id[0],),
                psycopg.errors.RaiseException,
            )

        with create_engine(migration_url).begin() as migrated_connection:
            attempt_columns = (
                migrated_connection.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_name = 'enrichment_attempt'"
                    )
                )
                .scalars()
                .all()
            )
            assert set(attempt_columns) == {
                "cve_id",
                "source",
                "last_attempt_at",
                "first_attempt_at",
                "attempts",
                "outcome",
                "last_error",
            }
            failure_columns = (
                migrated_connection.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_name = 'source_health' "
                        "AND column_name IN ('last_failure_at', 'last_failure_reason')"
                    )
                )
                .scalars()
                .all()
            )
            assert set(failure_columns) == {"last_failure_at", "last_failure_reason"}
            cve_link_nullable = migrated_connection.execute(
                text(
                    "SELECT is_nullable FROM information_schema.columns "
                    "WHERE table_name = 'source_record' AND column_name = 'cve_id'"
                )
            ).scalar_one()
            assert cve_link_nullable == "YES"

        command.downgrade(migration_config, "0007_source_health_last_failure")
        with create_engine(migration_url).connect() as migrated_connection:
            null_link_count = migrated_connection.execute(
                text("SELECT count(*) FROM source_record WHERE cve_id IS NULL")
            ).scalar_one()
            cve_link_nullable = migrated_connection.execute(
                text(
                    "SELECT is_nullable FROM information_schema.columns "
                    "WHERE table_name = 'source_record' AND column_name = 'cve_id'"
                )
            ).scalar_one()
            assert null_link_count == 0
            assert cve_link_nullable == "NO"
        command.upgrade(migration_config, "head")

        command.downgrade(migration_config, "0006_live_observations")
        with create_engine(migration_url).connect() as migrated_connection:
            radar_age = migrated_connection.execute(
                text(
                    "SELECT max_data_age_seconds FROM source_health "
                    "WHERE source = 'cloudflare_radar'"
                )
            ).scalar_one()
            failure_column_count = migrated_connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.columns "
                    "WHERE table_name = 'source_health' "
                    "AND column_name IN ('last_failure_at', 'last_failure_reason')"
                )
            ).scalar_one()
            assert radar_age == 1800
            assert failure_column_count == 0
        command.upgrade(migration_config, "head")

        command.downgrade(migration_config, "0005_enrichment_attempt")
        with create_engine(migration_url).connect() as migrated_connection:
            first_attempt_column_count = migrated_connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.columns "
                    "WHERE table_name = 'enrichment_attempt' "
                    "AND column_name = 'first_attempt_at'"
                )
            ).scalar_one()
            live_table_count = migrated_connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.tables "
                    "WHERE table_name IN ('attack_observation', 'live_signal')"
                )
            ).scalar_one()
            live_source_count = migrated_connection.execute(
                text(
                    "SELECT count(*) FROM source_health "
                    "WHERE source IN ('cloudflare_radar', 'abusech')"
                )
            ).scalar_one()
            alias_index_count = migrated_connection.execute(
                text("SELECT count(*) FROM pg_indexes WHERE indexname = 'ix_advisory_aliases'")
            ).scalar_one()
            product_search_count = migrated_connection.execute(
                text(
                    "SELECT count(*) FROM cve WHERE id = 'CVE-2026-12345' "
                    "AND search_vector @@ plainto_tsquery('english', 'SearchOnlyWidget')"
                )
            ).scalar_one()
            assert alias_index_count == 0
            assert first_attempt_column_count == 0
            assert live_table_count == 0
            assert live_source_count == 0
            assert product_search_count == 0
        command.downgrade(migration_config, "0004_source_health_max_data_age")
        with create_engine(migration_url).connect() as migrated_connection:
            attempt_table_count = migrated_connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.tables "
                    "WHERE table_name = 'enrichment_attempt'"
                )
            ).scalar_one()
            assert attempt_table_count == 0
        command.downgrade(migration_config, "0003_verification_event_reason")
        with create_engine(migration_url).connect() as migrated_connection:
            max_age_column_count = migrated_connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.columns "
                    "WHERE table_name = 'source_health' "
                    "AND column_name = 'max_data_age_seconds'"
                )
            ).scalar_one()
            kev_licence = migrated_connection.execute(
                text("SELECT licence FROM source_health WHERE source = 'cisa_kev'")
            ).scalar_one()
            assert max_age_column_count == 0
            assert kev_licence is None
        command.downgrade(migration_config, "0002_advisories_and_scores")
        with create_engine(migration_url).connect() as migrated_connection:
            reason_column_count = migrated_connection.execute(
                text(
                    "SELECT count(*) FROM information_schema.columns "
                    "WHERE table_name = 'verification_event' AND column_name = 'reason'"
                )
            ).scalar_one()
            assert reason_column_count == 0
        command.upgrade(migration_config, "head")
        command.downgrade(migration_config, "base")
        with create_engine(migration_url).connect() as migrated_connection:
            tables = (
                migrated_connection.execute(
                    text(
                        "SELECT tablename FROM pg_tables "
                        "WHERE schemaname = 'public' AND tablename <> 'alembic_version'"
                    )
                )
                .scalars()
                .all()
            )
            assert tables == []
            extension_count = migrated_connection.execute(
                text("SELECT count(*) FROM pg_extension WHERE extname = 'pg_trgm'")
            ).scalar_one()
            helper_count = migrated_connection.execute(
                text(
                    "SELECT count(*) FROM pg_proc "
                    "WHERE proname IN ('set_updated_at', 'forbid_modification')"
                )
            ).scalar_one()
            assert extension_count == 0
            assert helper_count == 0
    finally:
        admin_engine.dispose()
        cleanup_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT")
        try:
            with cleanup_engine.connect() as admin_connection:
                admin_connection.execute(
                    text(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        "WHERE datname = :database_name"
                    ),
                    {"database_name": database_name},
                )
                admin_connection.execute(text(f'DROP DATABASE IF EXISTS "{database_name}"'))
        finally:
            cleanup_engine.dispose()
