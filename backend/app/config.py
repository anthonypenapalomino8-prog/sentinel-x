from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SENTINEL_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./sentinelx.db"
    jwt_secret: str = "CHANGE-ME-IN-PRODUCTION-use-32+-random-bytes"
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 60
    scanner_timeout_seconds: int = 120
    environment: str = "development"
    scan_root: str = "/tmp/sentinelx-workspaces"  # scans are only allowed beneath this directory
    scan_memory_mb: int = 1024
    max_attachment_bytes: int = 2 * 1024 * 1024
    max_attachments_per_finding: int = 10
    surface_min_interval_seconds: int = 60  # per-scope rate limit for external assessments
    scan_workers: int = 2
    job_backend: str = "thread"  # thread (in-process pool) | celery (Redis broker + separate worker process)
    redis_url: str = "redis://localhost:6379/0"
    celery_queue: str = "sentinelx"
    max_queued_jobs_per_org: int = 20
    cors_origins: str = "http://localhost:3000"  # comma-separated
    ai_provider: str = "demo"  # demo | anthropic (anthropic is implemented but NOT verified)
    ai_api_key: str | None = None
    ai_model: str = "claude-sonnet-4-6"
    tools_path: str = ""  # extra directory (e.g. an isolated venv/bin) prepended to PATH for scanner processes
    nvd_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str | None = None
    epss_url: str = "https://api.first.org/data/v1/epss"
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    intel_timeout_seconds: int = 20
    nvd_delay_seconds: float = 6.5  # public NVD limit is 5 requests / 30s without an API key


settings = Settings()
