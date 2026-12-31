"""Version 1 result payloads. Read saved rule metadata without consulting the registry."""

import json
from dataclasses import asdict
from datetime import UTC, date, datetime

from droidtect.domain.redaction import redact_data
from droidtect.domain.scan import (
    Confidence,
    Evidence,
    EvidenceSource,
    Finding,
    ReviewStatus,
    RuleMetadata,
    RuleReference,
    Severity,
)


def utc_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def pack(data: dict) -> str:
    return json.dumps(
        redact_data(data),
        ensure_ascii=True,
        separators=(",", ":"),
        default=date.isoformat,
    )


def _references(items: list[dict]) -> tuple[RuleReference, ...]:
    return tuple(
        RuleReference(
            **(item | {"reviewed_on": date.fromisoformat(item["reviewed_on"])})
        )
        for item in items
    )


def read_rule(payload: str) -> RuleMetadata:
    rule = json.loads(payload)
    rule["references"] = _references(rule["references"])
    rule["severity"] = Severity(rule["severity"]) if rule["severity"] else None
    rule["test_cases"] = tuple(rule["test_cases"])
    return RuleMetadata(**rule)


def read_evidence(payload: str) -> Evidence:
    data = json.loads(payload)
    data["source_kind"] = EvidenceSource(data["source_kind"])
    return Evidence(**data)


def finding_payload(finding: Finding) -> str:
    detail = asdict(finding)
    for key in ("finding_id", "scan_id", "evidence", "review_status"):
        del detail[key]
    return pack(detail)


def read_finding(row, scan_id: str, evidence: list[Evidence]) -> Finding:
    detail = json.loads(row["detail"])
    detail["references"] = _references(detail["references"])
    detail["severity"] = Severity(detail["severity"])
    detail["confidence"] = Confidence(detail["confidence"])
    return Finding(
        **detail,
        finding_id=row["finding_id"],
        scan_id=scan_id,
        review_status=ReviewStatus(row["review_state"]),
        evidence=tuple(evidence),
    )
