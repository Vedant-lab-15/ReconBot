"""
Global settings loaded from environment / .env file.
All API keys and tunables live here — never hardcode secrets.
"""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # --- API Keys ---
    shodan_api_key: str = Field(default="", alias="SHODAN_API_KEY")
    virustotal_api_key: str = Field(default="", alias="VIRUSTOTAL_API_KEY")
    securitytrails_api_key: str = Field(default="", alias="SECURITYTRAILS_API_KEY")
    hunter_io_api_key: str = Field(default="", alias="HUNTER_IO_API_KEY")
    hibp_api_key: str = Field(default="", alias="HIBP_API_KEY")
    github_token: str = Field(default="", alias="GITHUB_TOKEN")
    groq_api_key: str = Field(default="", alias="GROQ_API_KEY")

    # --- Network ---
    http_proxy: str = Field(default="", alias="HTTP_PROXY")
    https_proxy: str = Field(default="", alias="HTTPS_PROXY")
    rate_limit_rps: float = Field(default=2.0, alias="RATE_LIMIT_RPS")
    request_timeout: int = Field(default=15, alias="REQUEST_TIMEOUT")

    # --- Output ---
    scan_output_dir: Path = Field(default=Path("scans"), alias="SCAN_OUTPUT_DIR")

    # --- DNS ---
    dns_resolvers: list[str] = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]

    # --- Subdomain wordlist (built-in fallback) ---
    subdomain_wordlist: list[str] = [
        "www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
        "vpn", "remote", "portal", "app", "blog", "shop", "cdn", "static",
        "assets", "media", "login", "auth", "dashboard", "beta", "internal",
        "corp", "intranet", "git", "gitlab", "jenkins", "jira", "confluence",
        "wiki", "docs", "support", "help", "status", "monitor", "smtp",
        "pop", "imap", "webmail", "mx", "ns1", "ns2", "autodiscover",
        "exchange", "owa", "cpanel", "whm", "plesk", "phpmyadmin",
    ]

    @property
    def proxy_dict(self) -> dict[str, str] | None:
        if self.http_proxy:
            return {"http": self.http_proxy, "https": self.https_proxy or self.http_proxy}
        return None


settings = Settings()
