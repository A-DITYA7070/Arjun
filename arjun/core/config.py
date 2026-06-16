"""Configuration management — loads config.yaml + env overrides."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class ProxyConfig(BaseModel):
    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 8080
    ssl_verify: bool = False

    @property
    def url(self) -> str | None:
        if not self.enabled:
            return None
        return f"http://{self.host}:{self.port}"


class LLMProviderConfig(BaseModel):
    base_url: str = ""
    api_key: str = ""
    model: str = ""
    temperature: float = 0.3


class LLMTaskFlags(BaseModel):
    recon_advisor: bool = True
    request_planner: bool = True
    confidence_scorer: bool = True
    manual_advisor: bool = True
    report_narrator: bool = True


class LLMConfig(BaseModel):
    active_provider: str = "ollama"
    providers: dict[str, LLMProviderConfig] = Field(default_factory=dict)
    tasks: LLMTaskFlags = Field(default_factory=LLMTaskFlags)
    fallback_to_rules: bool = True
    timeout: int = 30


class ScannerConfig(BaseModel):
    threads: int = 10
    rate_limit: int = 50
    wordlist: str = "wordlists/common-endpoints.txt"


class HeaderChecksConfig(BaseModel):
    enabled: bool = True
    modules: list[str] = Field(default_factory=lambda: [
        "csp", "hsts", "x_frame", "cors", "content_type",
        "referrer_policy", "permissions_policy", "cache_control",
        "cookie_flags", "server_info",
    ])


class AuthChecksConfig(BaseModel):
    enabled: bool = True
    modules: list[str] = Field(default_factory=lambda: [
        "anti_automation", "password_change_no_current", "weak_password_policy",
        "brute_force_lockout", "email_credentials", "no_logout",
        "login_username_enum", "reset_username_enum", "insecure_password_reset",
        "missing_auth", "mfa_bypass", "half_open_auth", "lack_of_mfa",
    ])


class AuthCredentials(BaseModel):
    """Authentication credentials for testing."""
    username: str = ""
    password: str = ""
    session_cookie: str = ""          # e.g. "session=abc123"
    access_token: str = ""            # Bearer token
    token_type: str = "Bearer"        # Bearer, Basic, etc.
    cookie_name: str = ""             # e.g. "JSESSIONID"
    cookie_value: str = ""
    login_url: str = ""               # e.g. /login, /api/auth/login
    logout_url: str = ""              # e.g. /logout
    register_url: str = ""            # e.g. /register
    password_change_url: str = ""     # e.g. /api/change-password
    password_reset_url: str = ""      # e.g. /forgot-password
    mfa_url: str = ""                 # e.g. /api/verify-otp
    protected_urls: list[str] = Field(default_factory=list)  # URLs that require auth
    username_field: str = "username"   # Form field name
    password_field: str = "password"   # Form field name


class ChecksConfig(BaseModel):
    headers: HeaderChecksConfig = Field(default_factory=HeaderChecksConfig)
    auth: AuthChecksConfig = Field(default_factory=AuthChecksConfig)
    credentials: AuthCredentials = Field(default_factory=AuthCredentials)


class NucleiToolConfig(BaseModel):
    mandatory: bool = True
    validate_all_findings: bool = True
    templates_path: str = "./nuclei-templates"
    community_templates: bool = True
    severity_filter: list[str] = Field(
        default_factory=lambda: ["info", "low", "medium", "high", "critical"]
    )
    tags: list[str] = Field(
        default_factory=lambda: ["misconfig", "cve", "exposure", "default-login"]
    )
    rate_limit: int = 100


class FfufToolConfig(BaseModel):
    default_wordlist: str = "wordlists/common-endpoints.txt"
    match_codes: list[int] = Field(default_factory=lambda: [200, 201, 301, 302, 403])
    rate: int = 50


class WpscanToolConfig(BaseModel):
    api_token: str = ""  # WPVulnDB API token for vulnerability data
    enumerate: str = "vp,vt,u,dbe"  # vp=vuln plugins, vt=vuln themes, u=users, dbe=db exports
    detection_mode: str = "mixed"  # passive, aggressive, mixed
    plugins_detection: str = "mixed"  # passive, aggressive, mixed
    threads: int = 5
    stealthy: bool = False


class ToolsConfig(BaseModel):
    paths: dict[str, str] = Field(default_factory=dict)
    proxy_all: bool = True
    timeout: int = 300
    max_concurrent: int = 3
    nuclei: NucleiToolConfig = Field(default_factory=NucleiToolConfig)
    ffuf: FfufToolConfig = Field(default_factory=FfufToolConfig)
    wpscan: WpscanToolConfig = Field(default_factory=WpscanToolConfig)
    llm_can_override: bool = True


class ReportingConfig(BaseModel):
    format: str = "html"
    output_dir: str = "./reports"
    include_evidence: bool = True
    include_screenshots: bool = True


class TargetConfig(BaseModel):
    url: str = ""
    scope: list[str] = Field(default_factory=list)


class ArjunConfig(BaseModel):
    target: TargetConfig = Field(default_factory=TargetConfig)
    proxy: ProxyConfig = Field(default_factory=ProxyConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    checks: ChecksConfig = Field(default_factory=ChecksConfig)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)


def _resolve_env_vars(data: Any) -> Any:
    """Recursively resolve ${ENV_VAR} references in config values."""
    if isinstance(data, str) and data.startswith("${") and data.endswith("}"):
        env_key = data[2:-1]
        return os.environ.get(env_key, data)
    if isinstance(data, dict):
        return {k: _resolve_env_vars(v) for k, v in data.items()}
    if isinstance(data, list):
        return [_resolve_env_vars(item) for item in data]
    return data


def load_config(config_path: str | Path = "config.yaml") -> ArjunConfig:
    """Load configuration from YAML file with env-var resolution."""
    path = Path(config_path)
    if not path.exists():
        return ArjunConfig()

    with open(path, "r") as f:
        raw = yaml.safe_load(f) or {}

    resolved = _resolve_env_vars(raw)
    return ArjunConfig(**resolved)
