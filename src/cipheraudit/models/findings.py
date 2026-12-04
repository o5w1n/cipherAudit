"""Judgments: findings, standards references, S/E/I/X scoring, and the final report."""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field

from cipheraudit.models.results import PqGroupResult, ScanResult


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Factors(BaseModel):
    S: int
    E: int
    I: int  # noqa: E741 - Impact factor in S/E/I/X severity model
    X: int


class StandardRef(BaseModel):
    std: str
    title: str
    version: str
    date: str
    section: str
    status: str
    role: str


class StackRemediation(BaseModel):
    nginx: str
    apache: str


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    priority_rank: int = 1
    factors: Factors
    base_points: int
    effort: int
    obsolete_ssl: bool = False
    justification: str
    plain: str
    technical: str
    refs: list[StandardRef]
    remediation: StackRemediation
    side_effects: str
    verify: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    source: Literal["live", "config"] = "live"
    deduct: int
    cap: int | None = None


class ScoreBreakdown(BaseModel):
    complete: bool = True
    base: int = 100
    total_deductions: int
    cap: int | None
    cap_reason: str | None
    score: int | None
    grade: str


class PqReadiness(BaseModel):
    ready: bool | None
    summary: str
    groups: list[PqGroupResult]
    citations: list[StandardRef]
    limitations: str


class Authorization(BaseModel):
    method: Literal["interactive_prompt", "flag"]
    operator: str
    confirmed_at: str
    allow_private: bool = False


class Report(BaseModel):
    schema_version: str = "1.0"
    tool_version: str
    engine_version: str
    rule_pack_version: str
    disclaimer: str
    redacted: bool = False
    authorization: Authorization
    scan: ScanResult
    findings: list[Finding]
    score: int | None
    grade: str
    scoring: ScoreBreakdown
    pq_readiness: PqReadiness
    pq_ready: bool | None
    pq_explanation: str
    suggested_diff: str | None = None
    content_sha256: str = ""
