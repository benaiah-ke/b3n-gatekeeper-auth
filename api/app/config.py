from __future__ import annotations

import ipaddress
import json
from functools import lru_cache
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, EmailStr, Field, field_validator
from pydantic_settings import BaseSettings


class OAuthProviderConfig(BaseModel):
    id: str
    name: str
    client_id: str = ""
    client_secret: str = ""
    authorization_url: str
    token_url: str
    userinfo_url: str
    redirect_uri: str = ""
    scopes: list[str] = Field(default_factory=lambda: ["openid", "email", "profile"])
    subject_claim: str = "sub"
    email_claim: str = "email"
    name_claim: str = "name"
    email_verified_claim: str = "email_verified"
    # Linking a federated login to an existing account by email alone lets the provider vouch for that account.
    allow_email_linking: bool = False
    require_verified_email: bool = True

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self.client_secret)


class Settings(BaseSettings):
    app_env: str = "development"
    app_version: str = "0.1.0"
    gatekeeper_image_tag: str = ""
    git_sha: str = ""
    debug: bool = False
    gatekeeper_url: str = "http://localhost:8000"
    ui_url: str = "http://localhost:5173"
    cors_origins: str = "http://localhost:5173,http://localhost:3000"

    database_url: str = "sqlite+aiosqlite:///./gatekeeper.db"
    test_database_url: str = "sqlite+aiosqlite:///./test_gatekeeper.db"
    database_pool_size: int = 2
    database_max_overflow: int = 1
    database_pool_timeout_seconds: int = 10
    database_pool_recycle_seconds: int = 300

    secret_key: str = "change-me-in-production"
    jwt_private_key_pem: str = ""
    jwt_public_key_pem: str = ""
    jwt_key_dir: str = ""
    jwt_key_id: str = "local-dev"
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_days: int = 30
    device_code_ttl_seconds: int = 600
    email_code_ttl_seconds: int = 900
    # Email-code sign-in stays off unless set; when on it applies the same MFA and client/org policy as passwords.
    email_code_login_enabled: bool = False
    webauthn_rp_id: str = ""
    webauthn_rp_name: str = "GateKeeper"
    webauthn_origins: str = ""
    webauthn_challenge_ttl_seconds: int = Field(default=300, ge=60, le=600)

    # closed: only admin provisioning or SCIM creates accounts. invite: a valid invitation may also create one.
    # Neither mode allows open self-service signup after the first owner of an empty install.
    signup_mode: Literal["closed", "invite"] = "closed"

    # GateKeeper's own API accepts only tokens for this audience or the issuer.
    gatekeeper_api_audience: str = "gatekeeper-api"
    # Platform admins are active owners of the bootstrap org plus these comma-separated user IDs.
    platform_admin_user_ids: str = ""
    # Only platform admins may create or change OAuth clients that target these audiences.
    reserved_audiences: str = "gatekeeper-api,sentinel-api,knowhere-api,devsync,woodpecker"

    bootstrap_admin_email: EmailStr = "admin@example.com"
    bootstrap_org_name: str = "Example Org"
    bootstrap_org_slug: str = "example"

    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from: str = "GateKeeper <auth@example.com>"
    smtp_use_tls: bool = True
    email_dev_mode: bool = True
    # From address for user emails (codes, invitations). Empty falls back to smtp_from.
    email_from: str = ""

    # Security alert emails through Sendy. Alerts are off until both the key and the recipient are set.
    sendy_api_key: str = ""
    sendy_api_url: str = "https://usesendy.com"
    alert_email_from: str = "B3n Alerts <alerts@notifications.b3n.in>"
    alert_email_to: str = ""
    # This many failed sign-ins on one account inside the window sends one alert.
    auth_failure_alert_threshold: int = Field(default=10, ge=1)
    auth_failure_alert_window_seconds: int = Field(default=900, ge=60)
    # Across all accounts: alert emails per window, and failed sign-in audit rows per minute.
    auth_failure_alert_cap: int = Field(default=5, ge=1)
    auth_failure_audit_budget_per_minute: int = Field(default=120, ge=1)

    google_client_id: str = ""
    google_client_secret: str = ""
    google_redirect_uri: str = "http://localhost:8000/api/v1/auth/oauth/google/callback"
    oauth_providers_json: str = ""

    enable_dynamic_client_registration: bool = False
    mcp_default_scopes: str = "mcp:tools,mcp:resources"

    # Comma-separated proxy CIDRs whose X-Forwarded-For header is trusted. Empty trusts nothing.
    trusted_proxy_cidrs: str = ""

    cookie_name: str = "gk_session"
    refresh_cookie_name: str = "gk_refresh"
    device_cookie_name: str = "gk_device"
    cookie_secure: bool = False
    cookie_domain: str = ""

    @field_validator("trusted_proxy_cidrs")
    @classmethod
    def _validate_trusted_proxy_cidrs(cls, value: str) -> str:
        for item in value.split(","):
            if item.strip():
                ipaddress.ip_network(item.strip(), strict=False)
        return value

    @property
    def trusted_proxy_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        items = [item.strip() for item in self.trusted_proxy_cidrs.split(",") if item.strip()]
        return [ipaddress.ip_network(item, strict=False) for item in items]

    @property
    def email_from_address(self) -> str:
        return self.email_from or self.smtp_from

    @property
    def email_delivery(self) -> str:
        """Which user email delivery is configured: "sendy" wins over "smtp"; "" means none."""
        if self.sendy_api_key and self.email_from:
            return "sendy"
        return "smtp" if self.smtp_host else ""

    @property
    def issuer(self) -> str:
        return self.gatekeeper_url.rstrip("/")

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def gatekeeper_audience_set(self) -> set[str]:
        return {self.issuer, self.gatekeeper_api_audience}

    @property
    def platform_admin_user_id_set(self) -> set[str]:
        return {item.strip() for item in self.platform_admin_user_ids.split(",") if item.strip()}

    @property
    def reserved_audience_set(self) -> set[str]:
        return {item.strip() for item in self.reserved_audiences.split(",") if item.strip()}

    @property
    def mcp_default_scope_list(self) -> list[str]:
        return [scope.strip() for scope in self.mcp_default_scopes.split(",") if scope.strip()]

    @property
    def webauthn_origin_list(self) -> list[str]:
        configured = [origin.strip().rstrip("/") for origin in self.webauthn_origins.split(",") if origin.strip()]
        if configured:
            return configured
        parsed = urlparse(self.ui_url)
        if not parsed.scheme or not parsed.netloc:
            return []
        return [f"{parsed.scheme}://{parsed.netloc}"]

    @property
    def webauthn_rp_id_value(self) -> str:
        if self.webauthn_rp_id.strip():
            return self.webauthn_rp_id.strip().lower()
        origins = self.webauthn_origin_list
        return (urlparse(origins[0]).hostname or "").lower() if origins else ""

    def oauth_provider_configs(self) -> dict[str, OAuthProviderConfig]:
        providers: dict[str, OAuthProviderConfig] = {}
        if self.oauth_providers_json.strip():
            parsed = json.loads(self.oauth_providers_json)
            items: list[Any]
            if isinstance(parsed, dict):
                items = [
                    {"id": provider_id, **value} if isinstance(value, dict) else value
                    for provider_id, value in parsed.items()
                ]
            elif isinstance(parsed, list):
                items = parsed
            else:
                raise ValueError("OAUTH_PROVIDERS_JSON must be a JSON object or array")
            for item in items:
                provider = OAuthProviderConfig.model_validate(item)
                providers[provider.id] = provider

        if self.google_client_id or self.google_client_secret:
            providers.setdefault(
                "google",
                OAuthProviderConfig(
                    id="google",
                    name="Google",
                    client_id=self.google_client_id,
                    client_secret=self.google_client_secret,
                    authorization_url="https://accounts.google.com/o/oauth2/v2/auth",
                    token_url="https://oauth2.googleapis.com/token",
                    userinfo_url="https://openidconnect.googleapis.com/v1/userinfo",
                    redirect_uri=self.google_redirect_uri,
                ),
            )
        return providers

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
