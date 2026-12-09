"""Environment-backed application settings."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "VulnWatch"
    database_url: str = "postgresql+psycopg://vulnwatch:vulnwatch@localhost:5432/vulnwatch"
    redis_url: str = "redis://localhost:6379/0"
    frontend_origin: str = "http://localhost:3000"
    live_demo: bool = False
    live_stream_limit: int = Field(default=3, ge=1, le=20)
    nvd_api_key: str | None = None
    github_token: str | None = None
    cloudflare_api_token: str | None = None
    abusech_auth_key: str | None = None
    abusech_poll_interval_seconds: int = Field(default=300, ge=300)
    radar_poll_interval_seconds: int = Field(default=900, ge=60)
    radar_initial_lookback_hours: int = Field(default=24, ge=1, le=168)
    radar_max_buckets_per_run: int = Field(default=96, ge=1, le=672)
    radar_significant_change_percent: float = Field(default=5.0, ge=0.1, le=100)
    osv_modified_id_url: str = "https://storage.googleapis.com/osv-vulnerabilities/modified_id.csv"
    osv_record_base_url: str = "https://storage.googleapis.com/osv-vulnerabilities"
    epss_csv_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    ghsa_poll_interval_seconds: int = Field(default=1800, ge=60)
    osv_poll_interval_seconds: int = Field(default=3600, ge=60)
    epss_poll_interval_seconds: int = Field(default=86400, ge=60)
    enrichment_queue_max_depth: int = Field(default=500, ge=1)
    kev_feed_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    user_agent: str = "VulnWatch/0.1 (public vulnerability intelligence platform)"
    confidence_weight_source_authority: int = Field(default=40, ge=0)
    confidence_weight_corroboration: int = Field(default=20, ge=0)
    confidence_weight_kev: int = Field(default=20, ge=0)
    confidence_weight_epss: int = Field(default=10, ge=0)
    confidence_weight_freshness: int = Field(default=10, ge=0)


@lru_cache
def get_settings() -> Settings:
    """Return the cached process settings."""

    return Settings()


def get_runtime_settings() -> Settings:
    """Read key-bearing settings for each task execution, without exposing secrets."""

    return Settings()
