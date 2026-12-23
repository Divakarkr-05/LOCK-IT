from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded safely from environment variables."""

    app_name: str = "LOCK-IT API"
    app_env: str = "development"
    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    enforce_https: bool = False
    trust_proxy_headers: bool = False

    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"
    google_safe_browsing_api_key: str = ""

    api_timeout_seconds: float = 8.0
    enable_live_website_inspection: bool = True
    website_inspection_timeout_seconds: float = 8.0
    max_url_length: int = 2048
    max_image_bytes: int = 5 * 1024 * 1024

    # Per-IP sliding-window rate limits (requests per window)
    rate_limit_window_seconds: int = 60
    url_rate_limit_per_ip: int = 20
    ad_rate_limit_per_ip: int = 10
    chat_rate_limit_per_ip: int = 25

    # Concurrency & global usage quotas
    max_concurrent_requests: int = 20
    max_concurrent_ai_requests: int = 6
    global_daily_scan_quota: int = 5000
    global_daily_ai_quota: int = 2500

    # DNS validation toggle (can be disabled only if explicitly required)
    enable_dns_ssrf_check: bool = True

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def cors_origin_list(self) -> list[str]:
        """Return cleaned list of allowed CORS origins without unsafe wildcards."""
        origins = [
            origin.strip()
            for origin in self.cors_origins.split(",")
            if origin.strip() and origin.strip() != "*"
        ]
        return origins

    @property
    def should_enforce_https(self) -> bool:
        return self.enforce_https or self.app_env.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
