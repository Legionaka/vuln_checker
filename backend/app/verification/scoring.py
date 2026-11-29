"""Configurable confidence score, kept separate from status decisions."""

from collections.abc import Sequence
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal

from app.core.config import Settings, get_settings
from app.models import Cve, SourceRecord

AUTHORITY_FACTORS = {
    "vendor": Decimal("1.0"),
    "advisory": Decimal("0.8"),
    "cve-record": Decimal("0.6"),
    "kev": Decimal("0.6"),
    "community": Decimal("0.2"),
}


def calculate_confidence(
    cve: Cve,
    records: Sequence[SourceRecord],
    *,
    settings: Settings | None = None,
    now: datetime | None = None,
) -> int:
    """Compute a 0–100 confidence score from documented, configurable weights."""

    settings = settings or get_settings()
    now = (now or datetime.now(UTC)).astimezone(UTC)
    active = [
        record
        for record in records
        if record.is_current and record.withdrawn_at is None and record.family != "score"
    ]
    families = {record.family for record in active}

    authority_weight = Decimal(settings.confidence_weight_source_authority)
    authority_factor = max(
        (AUTHORITY_FACTORS.get(family, Decimal(0)) for family in families), default=Decimal(0)
    )
    authority_score = authority_weight * authority_factor

    non_community_families = families - {"community", "score"}
    corroboration_weight = Decimal(settings.confidence_weight_corroboration)
    family_count = len(non_community_families)
    corroboration_score = (
        corroboration_weight
        if family_count >= 3
        else corroboration_weight / 2
        if family_count == 2
        else Decimal(0)
    )

    kev_score = Decimal(settings.confidence_weight_kev) if cve.in_kev else Decimal(0)
    epss_weight = Decimal(settings.confidence_weight_epss)
    epss_score = Decimal(0)
    if cve.epss_score is not None:
        epss_score = Decimal(cve.epss_score) * epss_weight

    freshness_weight = Decimal(settings.confidence_weight_freshness)
    freshness_score = Decimal(0)
    if cve.updated_at is not None:
        updated_at = cve.updated_at
        if updated_at.tzinfo is None:
            updated_at = updated_at.replace(tzinfo=UTC)
        age_days = max(
            Decimal(0),
            Decimal(str((now - updated_at.astimezone(UTC)).total_seconds())) / Decimal(86400),
        )
        if age_days <= 7:
            freshness_score = freshness_weight
        elif age_days < 90:
            freshness_score = freshness_weight * (Decimal(90) - age_days) / Decimal(83)

    total = authority_score + corroboration_score + kev_score + epss_score + freshness_score
    return max(0, min(100, int(total.quantize(Decimal("1"), rounding=ROUND_HALF_UP))))
