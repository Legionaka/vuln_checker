"""Replace per-indicator abuse.ch signals with reversible aggregates.

Revision ID: 0010_abusech_signal_summaries
Revises: 0009_radar_data_age
"""

import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa

from alembic import op

revision: str = "0010_abusech_signal_summaries"
down_revision: str | None = "0009_radar_data_age"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] = None

_RAW_VALUE = re.compile(
    r"https?://|(?:\b\d{1,3}\.){3}\d{1,3}\b|\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b|\b[0-9a-fA-F]{32,}\b"
)


def _family(payload: object) -> str | None:
    if not isinstance(payload, dict):
        return None
    value = payload.get("malware_printable") or payload.get("malware")
    if not isinstance(value, str):
        return None
    for name in value.split(","):
        name = " ".join(name.split()).strip(" .,:;-")
        if name and len(name) <= 60 and not _RAW_VALUE.search(name):
            return name
    return None


def upgrade() -> None:
    bind = op.get_bind()
    op.execute(
        "CREATE TABLE live_signal_abusech_archive AS "
        "SELECT * FROM live_signal WHERE source = 'abusech'"
    )
    rows = (
        bind.execute(
            sa.text("""
        SELECT a.id, a.external_id, a.signal_type, a.cve_id, a.observed_at, a.fetched_at,
               r.payload
        FROM live_signal_abusech_archive a
        LEFT JOIN source_record r ON r.source = 'abusech'
          AND concat(
            split_part(a.external_id, ':', 1), ':',
            split_part(a.external_id, ':', 2)
          ) = r.external_id
          AND r.is_current
        ORDER BY a.id
    """)
        )
        .mappings()
        .all()
    )
    op.execute("DELETE FROM live_signal WHERE source = 'abusech'")

    grouped: dict[tuple[str, str, datetime], list[object]] = defaultdict(list)
    cve_days: dict[tuple[str, datetime], object] = {}
    for row in rows:
        fetched = row["fetched_at"].astimezone(UTC)
        bucket = fetched.replace(minute=(fetched.minute // 15) * 15, second=0, microsecond=0)
        payload = row["payload"] or {}
        is_c2 = (
            row["external_id"].startswith("threatfox:")
            and "botnet_cc" in str(payload.get("threat_type", "")).lower()
        )
        signal_type = "c2_indicator" if is_c2 else "malware_indicator"
        provider = str(row["external_id"]).split(":", 1)[0]
        grouped[(provider, signal_type, bucket)].append(row)
        if row["cve_id"]:
            day = fetched.replace(hour=0, minute=0, second=0, microsecond=0)
            cve_days[(row["cve_id"], day)] = row

    for (provider, signal_type, bucket), bucket_rows in grouped.items():
        source_name = "URLhaus" if provider == "urlhaus" else "ThreatFox"
        families = Counter(
            name for row in bucket_rows if (name := _family(row["payload"])) is not None
        )
        family_text = (
            "; Most reported families: "
            + ", ".join(f"{name} ({count})" for name, count in families.most_common(3))
            if families
            else ""
        )
        category = (
            "command-and-control indicators"
            if signal_type == "c2_indicator"
            else "malware distribution URLs"
            if provider == "urlhaus"
            else "malware indicators"
        )
        title = (
            f"{len(bucket_rows)} new {category} reported by {source_name} "
            f"in the last 15 minutes{family_text}."
        )
        external_id = f"{provider}:{signal_type}:{bucket.isoformat()}"
        reference = (
            "https://urlhaus.abuse.ch/" if provider == "urlhaus" else "https://threatfox.abuse.ch/"
        )
        bind.execute(
            sa.text("""
            INSERT INTO live_signal (source, external_id, signal_type, title, target_country,
                                     cve_id, reference_url, observed_at, fetched_at)
            VALUES ('abusech', :external_id, :signal_type, :title, NULL, NULL,
                    :reference, :observed, now())
        """),
            {
                "external_id": external_id,
                "signal_type": signal_type,
                "title": title,
                "reference": reference,
                "observed": bucket,
            },
        )

    for (cve_id, day), _row in cve_days.items():
        bind.execute(
            sa.text("""
            INSERT INTO live_signal (source, external_id, signal_type, title, target_country,
                                     cve_id, reference_url, observed_at, fetched_at)
            VALUES ('abusech', :external_id, 'other', :title, NULL, :cve_id,
                    'https://abuse.ch/', :observed, now())
        """),
            {
                "external_id": f"abusech:cve:{cve_id}:{day.date().isoformat()}",
                "title": f"{cve_id} was tagged in an abuse.ch report.",
                "cve_id": cve_id,
                "observed": day,
            },
        )


def downgrade() -> None:
    op.execute("DELETE FROM live_signal WHERE source = 'abusech'")
    op.execute(
        "INSERT INTO live_signal OVERRIDING SYSTEM VALUE "
        "SELECT * FROM live_signal_abusech_archive ORDER BY id"
    )
    op.execute("DROP TABLE live_signal_abusech_archive")
    op.execute(
        "SELECT setval(pg_get_serial_sequence('live_signal', 'id'), "
        "GREATEST(COALESCE((SELECT max(id) FROM live_signal), 1), 1), "
        "EXISTS (SELECT 1 FROM live_signal))"
    )
