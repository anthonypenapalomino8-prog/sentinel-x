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


settings = Settings()
