"""Data models for cache-pilot."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class CacheDirectives:
    raw: str = ""
    public: bool = False
    private: bool = False
    no_cache: bool = False
    no_store: bool = False
    must_revalidate: bool = False
    proxy_revalidate: bool = False
    immutable: bool = False
    no_transform: bool = False
    max_age: int | None = None
    s_maxage: int | None = None
    stale_while_revalidate: int | None = None
    stale_if_error: int | None = None
    invalid_tokens: list[str] = field(default_factory=list)


@dataclass
class ParsedHeaders:
    raw: dict[str, str]
    cache_control: CacheDirectives
    cdn_cache_control: CacheDirectives | None = None
    surrogate_control: CacheDirectives | None = None
    vary: list[str] = field(default_factory=list)
    etag: str = ""
    last_modified: str = ""
    expires: str = ""
    age: int | None = None
    content_type: str = ""
    content_encoding: str = ""
    set_cookie_present: bool = False
    access_control_allow_origin: str = ""


@dataclass
class SimulationResult:
    profile: str
    browser_cacheable: bool
    browser_ttl_seconds: int
    cdn_cacheable: bool
    cdn_ttl_seconds: int
    supports_swr: bool
    supports_revalidation: bool
    remaining_fresh_seconds: int
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    rule_id: str
    severity: str  # critical | warning | info
    category: str  # caching | cdn | compression | security | syntax
    target: str
    title: str
    message: str
    recommendation: str
    impact: int = 5
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ResourceReport:
    target: str
    profile: str
    status_code: int
    score: int
    grade: str
    simulation: SimulationResult
    findings: list[Finding] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "profile": self.profile,
            "statusCode": self.status_code,
            "score": self.score,
            "grade": self.grade,
            "simulation": self.simulation.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "headers": self.headers,
        }


@dataclass
class AuditReport:
    tool: str
    version: str
    generated_at: str
    overall_score: int
    grade: str
    resources: list[ResourceReport]
    total_findings: int
    critical_count: int
    warning_count: int
    info_count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "generatedAt": self.generated_at,
            "overallScore": self.overall_score,
            "grade": self.grade,
            "totalFindings": self.total_findings,
            "criticalCount": self.critical_count,
            "warningCount": self.warning_count,
            "infoCount": self.info_count,
            "resources": [r.to_dict() for r in self.resources],
        }
