"""Pydantic v2 schema for the assessment YAML config.

Field names, nesting and defaults mirror the reference example config
exactly, so this module is the single reference for "is this config
well-formed".

Validation is split across two layers:
  - Pure-data rules that need no I/O live here as Pydantic validators and run
    automatically whenever an `AppConfig` is constructed (e.g. via
    `config.loader.load_config`). These are the validation rules that
    don't touch the filesystem, network or PATH:
    regex compiles, thresholds are ordered, retain_unredacted is forbidden,
    at least one scope indicator exists, etc.
  - Environment-dependent rules that require I/O (scanner binaries on PATH,
    token env var actually set, regex timeout smoke test, storage
    writability) live in `config.validation.validate_config` instead, and are
    collected into a `ValidationResult` rather than raised, so
    `validate-config` can report every problem in one pass.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    NonNegativeInt,
    PositiveInt,
    field_validator,
    model_validator,
)

from makeitbright.core.types import Severity
from makeitbright.security.network import is_blocked_host
from makeitbright.security.redaction import RedactionStrategy


class StrictModel(BaseModel):
    """Base model: unknown fields are rejected (catches config typos) and
    aliases can be populated by either their Python name or their alias.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


# --------------------------------------------------------------------------
# project
# --------------------------------------------------------------------------


class ProjectConfig(StrictModel):
    name: str
    description: str = ""
    operator: str = ""
    tags: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------
# github
# --------------------------------------------------------------------------


class GitHubAuthConfig(StrictModel):
    token_env: str = "GITHUB_TOKEN"
    endpoint: str = "https://api.github.com"
    user_agent: str = "makeitbright/0.1"

    @field_validator("token_env")
    @classmethod
    def _token_env_looks_like_env_var(cls, v: str) -> str:
        if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", v):
            raise ValueError(
                f"github.auth.token_env must look like an environment variable name "
                f"(e.g. GITHUB_TOKEN), got {v!r}"
            )
        return v

    @field_validator("endpoint")
    @classmethod
    def _endpoint_must_be_http(cls, v: str) -> str:
        if not v.startswith(("http://", "https://")):
            raise ValueError(f"github.auth.endpoint must start with http:// or https://, got {v!r}")
        return v


class PartitionConfig(StrictModel):
    strategy: Literal["auto", "organization", "repository", "date", "term"] = "auto"


class SearchQueryConfig(StrictModel):
    id: str
    type: Literal["commits", "code"] = "commits"
    query: str
    enabled: bool = True
    partition: PartitionConfig = Field(default_factory=PartitionConfig)


_DEFAULT_PARTITION_STRATEGIES: list[Literal["organization", "repository", "date", "term"]] = [
    "organization",
    "repository",
    "date",
    "term",
]


class SearchPartitioningConfig(StrictModel):
    enabled: bool = True
    strategies: list[Literal["organization", "repository", "date", "term"]] = Field(
        default_factory=lambda: list(_DEFAULT_PARTITION_STRATEGIES)
    )
    date_window_days: PositiveInt = 30


_DEFAULT_SEARCH_TYPES: list[Literal["commits", "code"]] = ["commits"]


class GitHubSearchConfig(StrictModel):
    enabled: bool = True
    default_types: list[Literal["commits", "code"]] = Field(
        default_factory=lambda: list(_DEFAULT_SEARCH_TYPES)
    )
    queries: list[SearchQueryConfig] = Field(default_factory=list)
    import_files: list[Path] = Field(default_factory=list)
    per_page: int = Field(100, ge=1, le=100)
    max_results_per_query: PositiveInt = 1000
    fail_on_incomplete: bool = False
    partitioning: SearchPartitioningConfig = Field(default_factory=SearchPartitioningConfig)

    @field_validator("queries")
    @classmethod
    def _unique_query_ids(cls, v: list[SearchQueryConfig]) -> list[SearchQueryConfig]:
        ids = [q.id for q in v]
        if len(ids) != len(set(ids)):
            raise ValueError("github.search.queries[].id must be unique")
        return v


class GitHubRateLimitsConfig(StrictModel):
    search_requests_per_minute: PositiveInt = 25
    code_search_requests_per_minute: PositiveInt = 8
    core_requests_per_hour: PositiveInt = 4500
    max_retries: NonNegativeInt = 5
    base_backoff_seconds: PositiveInt = 2
    max_backoff_seconds: PositiveInt = 300
    jitter: bool = True


class GitHubTimeoutsConfig(StrictModel):
    request_seconds: PositiveInt = 30
    metadata_seconds: PositiveInt = 30


class GitHubConfig(StrictModel):
    auth: GitHubAuthConfig = Field(default_factory=GitHubAuthConfig)
    search: GitHubSearchConfig = Field(default_factory=GitHubSearchConfig)
    rate_limits: GitHubRateLimitsConfig = Field(default_factory=GitHubRateLimitsConfig)
    timeouts: GitHubTimeoutsConfig = Field(default_factory=GitHubTimeoutsConfig)


# --------------------------------------------------------------------------
# scope
# --------------------------------------------------------------------------


class ScopeConfig(StrictModel):
    mode: Literal["cautious", "discovery"] = "cautious"
    organizations: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list)
    company_names: list[str] = Field(default_factory=list)
    project_names: list[str] = Field(default_factory=list)
    package_names: list[str] = Field(default_factory=list)
    repository_allowlist: list[str] = Field(default_factory=list)
    repository_denylist: list[str] = Field(default_factory=list)
    owner_denylist: list[str] = Field(default_factory=list)
    include_forks: bool = False
    include_archived: bool = True
    report_out_of_scope: bool = True
    max_repositories: PositiveInt = 5000
    max_repository_size_mb: PositiveInt = 2048
    max_total_mirror_size_gb: PositiveInt = 500
    max_scan_duration_per_repo_seconds: PositiveInt = 3600
    max_total_scan_duration_seconds: PositiveInt = 86400

    @model_validator(mode="after")
    def _at_least_one_indicator_unless_discovery(self) -> ScopeConfig:
        if self.mode == "discovery":
            return self
        indicators = (
            self.organizations,
            self.domains,
            self.emails,
            self.usernames,
            self.company_names,
            self.project_names,
            self.package_names,
            self.repository_allowlist,
        )
        if not any(indicators):
            raise ValueError(
                "scope: at least one scope indicator (organizations, domains, emails, "
                "usernames, company_names, project_names, package_names) or a "
                "repository_allowlist entry is required unless scope.mode=discovery"
            )
        return self


# --------------------------------------------------------------------------
# acquisition
# --------------------------------------------------------------------------


class AcquisitionConfig(StrictModel):
    enabled: bool = True
    mirror: bool = True
    update_existing: bool = True
    clone_timeout_seconds: PositiveInt = 1800
    fetch_timeout_seconds: PositiveInt = 1800
    retries: NonNegativeInt = 3
    git_binary: str = "git"
    fetch_lfs: bool = False
    recurse_submodules: bool = False
    integrity_check: Literal["connectivity", "full"] = "connectivity"
    prune: bool = True
    # "mirror" (default): the v0.1 authorized-assessment path -- full
    # `git clone --mirror` + full-history scan per repository.
    # "content": the discovery/threat-intel path -- no cloning at all;
    # `scan` fetches and scans only the specific
    # commits a search query already matched, via the GitHub API. Intended
    # for broad, unscoped sweeps where cloning every candidate repository's
    # full history would be prohibitively expensive.
    strategy: Literal["mirror", "content"] = "mirror"
    # API-cost safety valve for `strategy="content"`: a repository matched by
    # hundreds of commit hits still only has this many of its commits fetched
    # and scanned per `scan` run, not all of them.
    content_max_commits_per_repository: PositiveInt = 5


# --------------------------------------------------------------------------
# scanning
# --------------------------------------------------------------------------


class GitleaksConfig(StrictModel):
    enabled: bool = True
    binary: str = "gitleaks"
    config_path: Path | None = None
    scan_all_refs: bool = True
    # Kept for schema compatibility with the example config, but
    # intentionally *not* passed to the Gitleaks CLI (`scanners.gitleaks.
    # GitleaksAdapter.scan` never emits `--redact`): validated against a
    # real Gitleaks 8.30.1 binary that passing `--redact` at any value also
    # redacts the `--report-path` JSON report's `Secret`/`Match` fields, not
    # just stdout/logs as documented -- see that module's docstring.
    redact_percent: int = Field(100, ge=0, le=100)
    timeout_seconds: PositiveInt = 3600
    extra_args: list[str] = Field(default_factory=list)


class TruffleHogConfig(StrictModel):
    enabled: bool = True
    binary: str = "trufflehog"
    scan_bare: bool = True
    verification: bool = False
    timeout_seconds: PositiveInt = 3600
    include_detectors: list[str] = Field(default_factory=list)
    exclude_detectors: list[str] = Field(default_factory=list)
    extra_args: list[str] = Field(default_factory=list)


class RedactionRuleConfig(StrictModel):
    strategy: RedactionStrategy = RedactionStrategy.PREFIX_SUFFIX
    prefix: NonNegativeInt = 8
    suffix: NonNegativeInt = 4


class CustomRuleConfig(StrictModel):
    id: str
    name: str
    description: str = ""
    regex: str
    secret_type: str
    provider: str = "custom"
    severity: Severity = Severity.MEDIUM
    confidence: float = Field(0.5, ge=0.0, le=1.0)
    enabled: bool = True
    validator_name: str | None = Field(default=None, alias="validator")
    redaction: RedactionRuleConfig = Field(default_factory=RedactionRuleConfig)

    @field_validator("regex")
    @classmethod
    def _regex_must_compile(cls, v: str) -> str:
        # Structural check only (stdlib `re`, no I/O). The timeout smoke test
        # against the real `regex` engine is an environment check performed by
        # `config.validation.validate_config`.
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError(f"invalid regex: {exc}") from exc
        return v


class CustomScannerConfig(StrictModel):
    enabled: bool = True
    regex_timeout_ms: PositiveInt = 100
    rules: list[CustomRuleConfig] = Field(default_factory=list)

    @field_validator("rules")
    @classmethod
    def _unique_rule_ids(cls, v: list[CustomRuleConfig]) -> list[CustomRuleConfig]:
        ids = [r.id for r in v]
        if len(ids) != len(set(ids)):
            raise ValueError("scanning.custom.rules[].id must be unique")
        return v


_DEFAULT_SCANNER_ORDER: list[Literal["gitleaks", "trufflehog", "custom"]] = [
    "gitleaks",
    "trufflehog",
    "custom",
]


class ScanningConfig(StrictModel):
    enabled: bool = True
    scanner_order: list[Literal["gitleaks", "trufflehog", "custom"]] = Field(
        default_factory=lambda: list(_DEFAULT_SCANNER_ORDER)
    )
    max_file_size_mb: PositiveInt = 10
    max_scanner_output_mb: PositiveInt = 512
    gitleaks: GitleaksConfig = Field(default_factory=GitleaksConfig)
    trufflehog: TruffleHogConfig = Field(default_factory=TruffleHogConfig)
    custom: CustomScannerConfig = Field(default_factory=CustomScannerConfig)

    @field_validator("scanner_order")
    @classmethod
    def _no_duplicate_scanners(
        cls, v: list[Literal["gitleaks", "trufflehog", "custom"]]
    ) -> list[Literal["gitleaks", "trufflehog", "custom"]]:
        if len(v) != len(set(v)):
            raise ValueError("scanning.scanner_order must not contain duplicates")
        return v


# --------------------------------------------------------------------------
# validation (secret validators, not config validation)
# --------------------------------------------------------------------------


class ValidationProviderConfig(StrictModel):
    enabled: bool = False


class ValidationProvidersConfig(StrictModel):
    """One entry per `SecretValidator` provider -- a real, checked schema
    instead of an open `dict[str, Any]`. Each provider defaults off;
    validation stays opt-in per provider.
    """

    aws: ValidationProviderConfig = Field(default_factory=ValidationProviderConfig)
    github: ValidationProviderConfig = Field(default_factory=ValidationProviderConfig)
    stripe: ValidationProviderConfig = Field(default_factory=ValidationProviderConfig)

    def any_enabled(self) -> bool:
        return self.aws.enabled or self.github.enabled or self.stripe.enabled


class ValidationConfig(StrictModel):
    enabled: bool = False
    default_timeout_seconds: PositiveInt = 10
    max_retries: NonNegativeInt = 1
    providers: ValidationProvidersConfig = Field(default_factory=ValidationProvidersConfig)

    @model_validator(mode="after")
    def _providers_required_if_enabled(self) -> ValidationConfig:
        if self.enabled and not self.providers.any_enabled():
            raise ValueError(
                "validation.enabled=true requires at least one enabled entry in "
                "validation.providers (aws/github/stripe)"
            )
        return self


# --------------------------------------------------------------------------
# correlation
# --------------------------------------------------------------------------


class CorrelationThresholds(StrictModel):
    out_of_scope_max: int = Field(24, ge=0, le=100)
    potentially_related_min: int = Field(25, ge=0, le=100)
    confirmed_related_min: int = Field(50, ge=0, le=100)
    in_scope_min: int = Field(75, ge=0, le=100)

    @model_validator(mode="after")
    def _thresholds_must_be_ordered(self) -> CorrelationThresholds:
        if not (
            self.out_of_scope_max
            < self.potentially_related_min
            <= self.confirmed_related_min
            <= self.in_scope_min
        ):
            raise ValueError(
                "correlation.thresholds must satisfy out_of_scope_max < "
                "potentially_related_min <= confirmed_related_min <= in_scope_min "
                f"(got {self.out_of_scope_max}, {self.potentially_related_min}, "
                f"{self.confirmed_related_min}, {self.in_scope_min})"
            )
        return self


class CorrelationConfig(StrictModel):
    enabled: bool = True
    thresholds: CorrelationThresholds = Field(default_factory=CorrelationThresholds)
    weights: dict[str, int] = Field(
        default_factory=lambda: {
            "repository_allowlist": 50,
            "organization_match": 35,
            "repository_name_project_match": 20,
            "exact_email_match": 30,
            "domain_match": 20,
            "username_match": 20,
            "secret_format_valid": 10,
            "active_validation": 25,
        }
    )


# --------------------------------------------------------------------------
# deduplication
# --------------------------------------------------------------------------


class DeduplicationConfig(StrictModel):
    secret_fingerprint: Literal["hmac_sha256"] = "hmac_sha256"
    # v0.1 only implements this one strategy (`findings.dedup.compute_canonical_fingerprint`
    # hard-codes it) -- constrained to a literal, matching `secret_fingerprint`
    # above, so an unsupported value fails fast at config load rather than
    # being silently ignored.
    canonical_strategy: Literal["secret_rule_repository"] = "secret_rule_repository"
    cross_scanner_merge: bool = True
    cross_fork_merge: str = "conservative"


# --------------------------------------------------------------------------
# storage
# --------------------------------------------------------------------------


class SqliteConfig(StrictModel):
    wal: bool = True
    busy_timeout_ms: PositiveInt = 5000


class StorageConfig(StrictModel):
    root: Path = Path("./data")
    database_url: str = "sqlite:///./data/makeitbright.sqlite3"
    raw_retention: bool = True
    sqlite: SqliteConfig = Field(default_factory=SqliteConfig)

    @field_validator("root")
    @classmethod
    def _root_must_not_traverse(cls, v: Path) -> Path:
        if ".." in v.parts:
            raise ValueError(f"storage.root must not contain '..' path segments: {v}")
        return v


# --------------------------------------------------------------------------
# reporting
# --------------------------------------------------------------------------


class PdfConfig(StrictModel):
    enabled: bool = False
    engine: str = "weasyprint"


_DEFAULT_REPORT_FORMATS: list[Literal["json", "csv", "html", "markdown"]] = [
    "json",
    "csv",
    "html",
    "markdown",
]


class ReportingConfig(StrictModel):
    output_dir: Path = Path("./reports")
    formats: list[Literal["json", "csv", "html", "markdown"]] = Field(
        default_factory=lambda: list(_DEFAULT_REPORT_FORMATS)
    )
    pdf: PdfConfig = Field(default_factory=PdfConfig)
    include_queries: bool = True
    redact_queries: bool = False
    include_out_of_scope_summary: bool = True
    include_evidence_appendix: bool = True


# --------------------------------------------------------------------------
# logging
# --------------------------------------------------------------------------


class LoggingConfig(StrictModel):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    format: Literal["console", "json"] = "console"
    file: Path = Path("./data/logs/makeitbright.log")
    redact: bool = True
    quiet: bool = False
    verbose: bool = False


# --------------------------------------------------------------------------
# concurrency
# --------------------------------------------------------------------------


class ConcurrencyConfig(StrictModel):
    github_requests: PositiveInt = 4
    repository_acquisition: PositiveInt = 2
    scanners: PositiveInt = 2
    scanner_parse_workers: PositiveInt = 2
    max_open_files: PositiveInt = 256


# --------------------------------------------------------------------------
# retention
# --------------------------------------------------------------------------


class RetentionConfig(StrictModel):
    raw_git_mirrors_days: NonNegativeInt = 30
    search_results_days: NonNegativeInt = 365
    normalized_findings_days: NonNegativeInt = 365
    evidence_days: NonNegativeInt = 365
    reports_days: NonNegativeInt = 365
    logs_days: NonNegativeInt = 90
    tmp_days: NonNegativeInt = 7


# --------------------------------------------------------------------------
# security
# --------------------------------------------------------------------------


class SecurityConfig(StrictModel):
    restrict_file_permissions: bool = True
    retain_unredacted_scanner_output: bool = False
    allow_secret_plaintext_export: bool = False
    max_redacted_context_chars: PositiveInt = 240
    crash_safe_exceptions: bool = True

    @field_validator("retain_unredacted_scanner_output")
    @classmethod
    def _forbid_retain_unredacted(cls, v: bool) -> bool:
        if v:
            raise ValueError(
                "security.retain_unredacted_scanner_output=true is forbidden in v1 "
                "-- no plaintext secrets, ever, in storage or logs"
            )
        return v


# --------------------------------------------------------------------------
# alerting
# --------------------------------------------------------------------------


class AlertingConfig(StrictModel):
    enabled: bool = False
    webhook_url: str | None = None
    min_severity: Severity = Severity.MEDIUM
    timeout_seconds: PositiveInt = 10
    max_retries: NonNegativeInt = 2

    @field_validator("webhook_url")
    @classmethod
    def _webhook_url_must_be_https_and_not_blocked(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not v.startswith("https://"):
            raise ValueError(f"alerting.webhook_url must start with https://, got {v!r}")
        hostname = urlsplit(v).hostname
        if hostname is not None and is_blocked_host(hostname):
            raise ValueError(
                f"alerting.webhook_url host {hostname!r} is a loopback/private/link-local/"
                "reserved address -- refusing to configure a webhook target that isn't a "
                "sane public endpoint (security.network.is_blocked_host; best-effort, "
                "not full SSRF-proofing)"
            )
        return v

    @model_validator(mode="after")
    def _enabled_requires_webhook_url(self) -> AlertingConfig:
        if self.enabled and not self.webhook_url:
            raise ValueError("alerting.enabled=true requires alerting.webhook_url")
        return self


# --------------------------------------------------------------------------
# top level
# --------------------------------------------------------------------------


class AppConfig(StrictModel):
    version: Literal[1] = 1
    project: ProjectConfig
    github: GitHubConfig = Field(default_factory=GitHubConfig)
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    acquisition: AcquisitionConfig = Field(default_factory=AcquisitionConfig)
    scanning: ScanningConfig = Field(default_factory=ScanningConfig)
    validation: ValidationConfig = Field(default_factory=ValidationConfig)
    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    deduplication: DeduplicationConfig = Field(default_factory=DeduplicationConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)
    reporting: ReportingConfig = Field(default_factory=ReportingConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    concurrency: ConcurrencyConfig = Field(default_factory=ConcurrencyConfig)
    retention: RetentionConfig = Field(default_factory=RetentionConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    alerting: AlertingConfig = Field(default_factory=AlertingConfig)

    @model_validator(mode="after")
    def _search_requires_query_or_import(self) -> AppConfig:
        if (
            self.github.search.enabled
            and not self.github.search.queries
            and not self.github.search.import_files
        ):
            raise ValueError(
                "github.search.enabled=true requires at least one entry in "
                "github.search.queries or github.search.import_files"
            )
        return self

    @model_validator(mode="after")
    def _validation_barred_in_discovery_mode(self) -> AppConfig:
        # Secret validation makes a live call using material derived from a
        # found secret -- even read-only, that's a materially different act
        # than passively scanning public code. In `scope.mode: discovery`
        # the found key belongs to a third party who never authorized anything;
        # validation stays confined to the authorized-assessment mode, where
        # the org owns the key being checked. Enforced here, not just documented, so it
        # can't be missed.
        if self.validation.enabled and self.scope.mode == "discovery":
            raise ValueError(
                "validation.enabled=true is not allowed when scope.mode=discovery -- "
                "secret validation must never be run against a third party's found "
                "credential in unscoped/discovery mode"
            )
        return self
