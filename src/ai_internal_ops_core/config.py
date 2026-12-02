"""Trusted settings for separate cloud and emulator runtimes."""

from decimal import Decimal
from ipaddress import ip_address
from pathlib import Path
from typing import Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, PrivateAttr, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .contracts.models import Code, Money, digest

Mode = Literal["emulator", "cloud"]
Access = Literal["full_access", "restricted_webhook_401"]


class Settings(BaseSettings):
    """Load strict settings, with environment strings decoded by pydantic-settings."""

    model_config = SettingsConfigDict(
        strict=True,
        extra="forbid",
        env_file=".env",
        env_ignore_empty=True,
        hide_input_in_errors=True,
    )

    emulator_db: Path = Path("var/emulator.sqlite3")
    cloud_db: Path = Path("var/cloud.sqlite3")
    app_host: Literal["127.0.0.1"] = "127.0.0.1"
    app_port: int = Field(default=8071, ge=1, le=65535)
    ops_mode: Mode = "emulator"
    emulator_access: Access = "full_access"
    ops_scope: Code = "local"
    b24vb_local_host: Literal["127.0.0.1"] = "127.0.0.1"
    b24vb_tenant_id: Code | None = None
    b24vb_portal_id: Code | None = None
    b24_webhook_url: SecretStr | None = None
    b24_event_token: SecretStr | None = None
    b24_dns_ip: str | None = None
    fast_llm_model: Code = "fast"
    smart_llm_model: Code = "smart"
    max_cycle_cost_rub: Money = Decimal("0")
    ab_secret: SecretStr | None = None
    approval_token: SecretStr | None = None
    hr_profiles_dir: Path = Path("profiles/hr_routes")
    _configured_scope: str = PrivateAttr()

    @model_validator(mode="after")
    def validate_runtime(self) -> Self:
        """Reject shared files and incomplete cloud settings."""
        if self.emulator_db.resolve() == self.cloud_db.resolve() or (
            self.emulator_db.exists()
            and self.cloud_db.exists()
            and self.emulator_db.samefile(self.cloud_db)
        ):
            raise ValueError("database files must be separate")
        if self.b24_dns_ip:
            ip_address(self.b24_dns_ip)
        self._configured_scope = self.ops_scope
        if self.ops_mode == "cloud":
            if (
                not self.b24_webhook_url
                or not self.b24_event_token
                or not (self.b24_event_token.get_secret_value())
            ):
                raise ValueError("cloud requires REST and event credentials")
            url = urlsplit(self.b24_webhook_url.get_secret_value())
            if (
                url.scheme != "https"
                or not url.hostname
                or url.username
                or url.query
                or url.fragment
            ):
                raise ValueError("cloud requires an HTTPS webhook URL")
            identity = [
                self.ops_scope,
                self.b24vb_tenant_id,
                self.b24vb_portal_id,
                url.hostname,
                url.port or 443,
            ]
            self.ops_scope = "CLOUD_" + digest(identity)
        return self

    def emulator_scope(self) -> str:
        """Return the configured scope before cloud identity namespacing."""
        return self._configured_scope

    @property
    def database(self) -> Path:
        """Return the database selected by trusted configuration."""
        return self.emulator_db if self.ops_mode == "emulator" else self.cloud_db
