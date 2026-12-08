from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from uuid import UUID

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parents[2]
SYSTEM_TENANT = UUID("00000000-0000-0000-0000-000000000000")
# Supported advisory sources, in dedupe priority order (news first, then structured catalogues).
INGEST_SOURCES = ("thn", "kev", "ghsa")


class Settings(BaseSettings):
    """12-factor settings. Secrets are only ever provided via environment / Key Vault references."""

    model_config = SettingsConfigDict(env_prefix="RGSEC_", extra="ignore",
                                      env_file=(BACKEND_ROOT.parent / ".env", BACKEND_ROOT / ".env"))

    pg_host: str = "127.0.0.1"
    pg_port: int = 5432
    pg_db: str = "rgsec"
    pg_owner_user: str = "rgsec_owner"
    pg_owner_password: SecretStr | None = None
    pg_sslmode: str = "prefer"

    ingest_fixture_mode: bool = False
    # Advisory sources (allowlist: thn, kev, ghsa). Env: RGSEC_INGEST_SOURCES='["thn","kev","ghsa"]'.
    # Fetch URLs are fixed in code (no configurable egress) except the THN feed URL.
    ingest_sources: list[str] = ["thn", "kev", "ghsa"]
    feed_url: str = "https://feeds.feedburner.com/TheHackersNews"
    kev_lookback_days: int = Field(default=30, ge=1, le=365)
    ghsa_lookback_days: int = Field(default=7, ge=1, le=90)
    # Optional NVD API key (free; raises the NVD limit from 5 to 50 requests / 30 s). Key Vault in Azure.
    nvd_api_key: SecretStr | None = None
    cve_cache_hours: int = Field(default=24, ge=0, le=168)
    http_timeout_s: float = 20.0
    user_agent: str = "rgsec/0.1 (+security-posture-agent; contact: security@example.invalid)"

    rules_dir: Path = BACKEND_ROOT / "rules"
    fixtures_dir: Path = BACKEND_ROOT / "fixtures"
    scoring_config: Path = BACKEND_ROOT / "config" / "scoring.yaml"

    max_archive_bytes: int = Field(default=500 * 1024 * 1024, ge=1)
    max_extracted_bytes: int = Field(default=2 * 1024 * 1024 * 1024, ge=1)
    max_archive_members: int = Field(default=200_000, ge=1)
    max_file_scan_bytes: int = Field(default=2 * 1024 * 1024, ge=1)

    semgrep_mode: str = Field(default="auto", pattern="^(auto|native|docker|off)$")
    semgrep_docker_image: str = "semgrep/semgrep:1.187.0"
    semgrep_timeout_s: int = 600

    # API. Secure defaults: production environment and no authentication backend => every /api call is 401.
    # ``auth_mode=dev`` is the documented Phase 2 stub (one fixed local user) and is refused outside ``environment=dev``.
    # Phase 3 adds ``auth_mode=entra`` (BFF session / bearer).
    environment: str = Field(default="prod", pattern="^(dev|test|prod)$")
    auth_mode: str = Field(default="none", pattern="^(none|dev)$")
    dev_tenant: str = "rgplus-dev"
    dev_subscription: str = "/subscriptions/00000000-0000-0000-0000-000000000001"
    dev_rgs: list[str] = ["rg-local"]
    dev_roles: list[str] = ["Viewer", "Scanner"]
    dev_user_name: str = "Local Developer"
    dev_user_upn: str = "developer@localhost"
    # Local-path scans are disabled unless an allowlisted root is configured (threat model T5).
    scan_local_root: Path | None = None
    ingest_manual_min_interval_s: int = Field(default=900, ge=0)

    # Job dispatch: "local" = in-process worker thread; "queue" = Azure Storage queues consumed by the Functions
    # workers (functions/function_app.py). Production uses the account URL + Managed Identity; local development
    # can use an Azurite connection string (RGSEC_STORAGE_CONNECTION=UseDevelopmentStorage=true).
    dispatch_mode: str = Field(default="local", pattern="^(local|queue)$")
    storage_account_url: str | None = Field(default=None, pattern=r"^https://[a-z0-9]{3,24}\.queue\.core\.windows\.net/?$")
    storage_connection: SecretStr | None = None

    # LLM: SDC LLM Gateway (OpenAI-compatible). No key => LLM disabled, rule/template fallback (ADR-004).
    llm_base_url: str = Field(default="https://llm.sdc.siemens.cloud", pattern=r"^https://[A-Za-z0-9.-]+(:\d+)?$")
    llm_api_key: SecretStr | None = None
    llm_classify_model: str = "gpt-5-mini"
    llm_chat_model: str = "gpt-5.4"
    llm_timeout_s: float = Field(default=60.0, gt=0)
    llm_config: Path = BACKEND_ROOT / "config" / "llm.yaml"
    prompts_dir: Path = BACKEND_ROOT / "prompts"

    # Azure Boards target for confirmed drafts. Not configured => stub reference (no external call).
    # Phase 3 switches to the signed-in user's delegated token; the PAT is an interim, Key Vault-held secret.
    ado_org: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,49}$")
    ado_project: str | None = Field(default=None, max_length=64)
    ado_pat: SecretStr | None = None
    ado_work_item_type: str = Field(default="Task", pattern="^(Task|Bug|Issue|User Story)$")
    # Code fetch for remote scans (2.3). Optional: public GitHub repos work without a token. The ADO PAT above is
    # also used to read Azure Repos (Code: Read scope). Phase 3 replaces both with the user's delegated token.
    github_token: SecretStr | None = None

    @field_validator("ingest_sources")
    @classmethod
    def _valid_sources(cls, value: list[str]) -> list[str]:
        cleaned = list(dict.fromkeys(s.strip().lower() for s in value))
        unknown = [s for s in cleaned if s not in INGEST_SOURCES]
        if unknown or not cleaned:
            raise ValueError(f"ingest_sources must be a non-empty subset of {list(INGEST_SOURCES)}")
        return cleaned

    def database_url(self) -> str:
        from sqlalchemy.engine import URL

        password = self.pg_owner_password.get_secret_value() if self.pg_owner_password else None
        return URL.create(
            "postgresql+psycopg",
            username=self.pg_owner_user,
            password=password,
            host=self.pg_host,
            port=self.pg_port,
            database=self.pg_db,
            query={"sslmode": self.pg_sslmode},
        ).render_as_string(hide_password=False)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
