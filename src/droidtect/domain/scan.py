"""Typed results for the local static configuration checks."""

from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum

from droidtect.domain.apk import ApkInspection, ApkManifest, ApkSigning


class CheckStatus(StrEnum):
    PASSED = "Passed"
    FINDING_REPORTED = "Finding reported"
    NOT_APPLICABLE = "Not applicable"
    UNSUPPORTED = "Unsupported"
    FAILED = "Failed"
    CANCELLED = "Cancelled"


class ScanStatus(StrEnum):
    RUNNING = "Running"
    COMPLETED = "Completed"
    PARTIAL = "Partial"
    FAILED = "Failed"
    CANCELLED = "Cancelled"


class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class Confidence(StrEnum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class ReviewStatus(StrEnum):
    UNREVIEWED = "Unreviewed"


class EvidenceSource(StrEnum):
    MANIFEST = "Android manifest"
    APK_SIGNING = "APK signing records"


@dataclass(frozen=True, slots=True)
class Evidence:
    source_kind: EvidenceSource
    location: str
    observation: str
    redacted_excerpt: str


@dataclass(frozen=True, slots=True)
class RuleReference:
    label: str
    url: str
    reviewed_on: date
    mapping: str


@dataclass(frozen=True, slots=True)
class RuleMetadata:
    rule_id: str
    version: str
    title: str
    category: str
    required_input: str
    applicability: str
    rationale: str
    severity: Severity | None
    severity_rationale: str
    confidence_rationale: str
    evidence_requirements: str
    remediation: str
    limitations: str
    references: tuple[RuleReference, ...]
    test_cases: tuple[str, ...]
    phase: int = 2
    priority: str = "P0"


@dataclass(frozen=True, slots=True)
class ScanContext:
    apk_sha256: str
    manifest: ApkManifest
    signing: ApkSigning | None
    tool_versions: tuple[tuple[str, str], ...] = ()

    @classmethod
    def from_inspection(cls, apk: ApkInspection) -> "ScanContext":
        return cls(apk.sha256, apk.manifest, apk.signing, apk.tool_versions)


@dataclass(frozen=True, slots=True)
class ScanProfile:
    profile_id: str
    title: str
    rule_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ScanRequest:
    profile_id: str = "standard"
    timeout_seconds: float = 10.0
    max_observations_per_rule: int = 100


@dataclass(frozen=True, slots=True)
class Finding:
    finding_id: str
    fingerprint: str
    scan_id: str
    rule_id: str
    rule_version: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    description: str
    potential_impact: str
    remediation: str
    evidence: tuple[Evidence, ...]
    references: tuple[RuleReference, ...]
    source: str = "static"
    review_status: ReviewStatus = ReviewStatus.UNREVIEWED


@dataclass(frozen=True, slots=True)
class CheckResult:
    rule: RuleMetadata
    status: CheckStatus
    reason: str
    findings: tuple[Finding, ...] = ()
    observations: tuple[Evidence, ...] = ()

    @property
    def rule_id(self) -> str:
        return self.rule.rule_id

    @property
    def rule_version(self) -> str:
        return self.rule.version


@dataclass(frozen=True, slots=True)
class ScanResult:
    scan_id: str
    apk_sha256: str
    package_name: str | None
    request: ScanRequest
    profile: ScanProfile
    rule_set_version: str
    tool_versions: tuple[tuple[str, str], ...]
    status: ScanStatus
    started_at: datetime
    ended_at: datetime
    checks: tuple[CheckResult, ...]
    limitations: tuple[str, ...]
    mode: str = "static"

    @property
    def findings(self) -> tuple[Finding, ...]:
        return tuple(finding for check in self.checks for finding in check.findings)


class JobEventKind(StrEnum):
    JOB_STARTED = "job_started"
    STAGE_CHANGED = "stage_changed"
    CHECK_COMPLETED = "check_completed"
    PARTIAL_RESULT = "partial_result"
    WARNING = "warning"
    JOB_COMPLETED = "job_completed"
    JOB_FAILED = "job_failed"
    JOB_CANCELLED = "job_cancelled"


@dataclass(frozen=True, slots=True)
class JobEvent:
    scan_id: str
    kind: JobEventKind
    timestamp: datetime
    completed_checks: int
    total_checks: int
    message: str
    rule_id: str | None = None
    check: CheckResult | None = None
    status: ScanStatus | None = None
    result: ScanResult | None = None
