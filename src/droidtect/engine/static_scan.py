"""Run versioned, deterministic checks against a normalized inspection."""

import json
import re
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from hashlib import sha256
from math import isfinite
from threading import Event
from time import monotonic
from uuid import uuid4

from droidtect.domain.scan import (
    CheckResult,
    CheckStatus,
    EvidenceSource,
    Finding,
    JobEvent,
    JobEventKind,
    ScanContext,
    ScanRequest,
    ScanResult,
    ScanStatus,
)
from droidtect.engine.rules.contract import (
    Rule,
    RuleOutcome,
    ScanCancelled,
    ScanControl,
    ScanDeadlineExceeded,
)
from droidtect.engine.rules.registry import (
    BUILTIN_REGISTRY,
    RULE_SET_VERSION,
    RuleRegistry,
)

_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*\Z")
_COVERED = {
    CheckStatus.PASSED,
    CheckStatus.FINDING_REPORTED,
    CheckStatus.NOT_APPLICABLE,
}
_LIMITATIONS = (
    "Results cover the selected static configuration checks on the imported APK.",
    "Runtime behavior, signature validity and app security require independent review.",
)
_EXPANDED_LIMITS = (
    "Source-like output is best effort. Findings do not establish execution, reachability, or exploitation.",
    "Dependency filenames are inventory markers. Advisory coverage requires verified identity, version and a dated dataset.",
)


def _check_result(
    rule: Rule, outcome: RuleOutcome, scan_id: str, identity: str, evidence_limit: int
) -> CheckResult:
    metadata = rule.metadata
    if bool(outcome.matches) != (outcome.status == CheckStatus.FINDING_REPORTED):
        raise ValueError("Rule outcome and findings disagree.")
    if len(outcome.matches) + len(outcome.observations) > evidence_limit:
        raise ValueError("Rule exceeded the result limit.")

    findings: dict[str, Finding] = {}
    for match in outcome.matches:
        severity = metadata.severity
        if severity is None:
            raise ValueError("An inventory rule returned severity-bearing evidence.")
        encoded = json.dumps(
            (
                metadata.rule_id,
                identity,
                match.evidence.location,
                match.observation_type,
            )
        )
        fingerprint = sha256(encoded.encode("utf-8")).hexdigest()
        if fingerprint in findings:
            continue
        findings[fingerprint] = Finding(
            finding_id=f"{scan_id}:{fingerprint}",
            fingerprint=fingerprint,
            scan_id=scan_id,
            rule_id=metadata.rule_id,
            rule_version=metadata.version,
            title=metadata.title,
            category=metadata.category,
            severity=severity,
            confidence=match.confidence,
            description=match.evidence.observation,
            potential_impact=metadata.rationale,
            remediation=metadata.remediation,
            evidence=(match.evidence,),
            references=metadata.references,
            source="source-like"
            if match.evidence.source_kind == EvidenceSource.SOURCE_LIKE
            else "static",
        )
    return CheckResult(
        metadata,
        outcome.status,
        outcome.reason,
        tuple(findings.values()),
        outcome.observations,
    )


def run_static_scan(
    context: ScanContext,
    request: ScanRequest = ScanRequest(),
    *,
    cancellation: Event | None = None,
    on_event: Callable[[JobEvent], None] | None = None,
    registry: RuleRegistry = BUILTIN_REGISTRY,
) -> ScanResult:
    """Run the selected profile and keep coverage for every scheduled rule."""
    if not isfinite(request.timeout_seconds) or not 0 < request.timeout_seconds <= 60:
        raise ValueError(
            "The scan deadline must be greater than zero and at most 60 seconds."
        )
    if not 1 <= request.max_observations_per_rule <= 100:
        raise ValueError("Allow between 1 and 100 observations per rule.")
    profile, rules = registry.resolve(request.profile_id)
    scan_id = str(uuid4())
    started = datetime.now(UTC)
    control = ScanControl(
        cancellation if cancellation is not None else Event(),
        monotonic() + request.timeout_seconds,
        request.max_observations_per_rule,
    )
    declared_package = context.manifest.package_name
    package = declared_package if _PACKAGE.fullmatch(declared_package) else None
    identity = package or context.apk_sha256
    limitations = _LIMITATIONS + (
        _EXPANDED_LIMITS if request.profile_id == "expanded" else ()
    )
    checks: list[CheckResult] = []
    running = ScanResult(
        scan_id=scan_id,
        apk_sha256=context.apk_sha256,
        package_name=package,
        request=request,
        profile=profile,
        rule_set_version=RULE_SET_VERSION,
        tool_versions=context.tool_versions,
        status=ScanStatus.RUNNING,
        started_at=started,
        ended_at=started,
        limitations=limitations,
        checks=tuple(
            CheckResult(
                rule.metadata,
                CheckStatus.CANCELLED,
                "The check did not finish before the scan stopped.",
            )
            for rule in rules
        ),
    )

    def emit(
        kind: JobEventKind,
        message: str,
        *,
        rule: Rule | None = None,
        check: CheckResult | None = None,
        status: ScanStatus | None = None,
        processed: int | None = None,
        result: ScanResult | None = None,
    ) -> None:
        if on_event is not None:
            on_event(
                JobEvent(
                    scan_id,
                    kind,
                    datetime.now(UTC),
                    len(checks) if processed is None else processed,
                    len(rules),
                    message,
                    rule.metadata.rule_id if rule else None,
                    check,
                    status,
                    result,
                )
            )

    emit(
        JobEventKind.JOB_STARTED,
        "Static checks started.",
        status=ScanStatus.RUNNING,
        result=running,
    )
    stopped: ScanStatus | None = None
    stop_reason = ""
    for rule in rules:
        active = False
        try:
            control.checkpoint()
            active = True
            emit(JobEventKind.STAGE_CHANGED, rule.metadata.title, rule=rule)
            outcome = rule.evaluate(context, control)
            control.checkpoint()
            check = _check_result(
                rule, outcome, scan_id, identity, control.max_observations
            )
        except ScanCancelled:
            stopped = ScanStatus.CANCELLED
            stop_reason = "The scan was cancelled."
            break
        except ScanDeadlineExceeded:
            stopped = ScanStatus.FAILED
            stop_reason = "The scan deadline was reached."
            if active:
                check = CheckResult(
                    rule.metadata,
                    CheckStatus.FAILED,
                    "The check did not finish before the scan deadline.",
                )
                checks.append(check)
                emit(JobEventKind.CHECK_COMPLETED, check.reason, rule=rule, check=check)
            emit(JobEventKind.WARNING, stop_reason, rule=rule)
            break
        except Exception:
            check = CheckResult(
                rule.metadata,
                CheckStatus.FAILED,
                "The check encountered an internal error. Other checks can continue.",
            )
        checks.append(check)
        emit(JobEventKind.CHECK_COMPLETED, check.reason, rule=rule, check=check)
        if check.status in (CheckStatus.UNSUPPORTED, CheckStatus.FAILED):
            emit(JobEventKind.WARNING, check.reason, rule=rule)

    processed = len(checks)
    status = _scan_status(checks, stopped)
    if stopped is not None:
        checks.extend(
            CheckResult(rule.metadata, CheckStatus.CANCELLED, stop_reason)
            for rule in rules[processed:]
        )
    terminal_events = {
        ScanStatus.COMPLETED: (
            JobEventKind.JOB_COMPLETED,
            "The selected checks completed.",
        ),
        ScanStatus.PARTIAL: (
            JobEventKind.PARTIAL_RESULT,
            "The scan produced partial coverage.",
        ),
        ScanStatus.FAILED: (
            JobEventKind.JOB_FAILED,
            "The scan could not complete its checks.",
        ),
        ScanStatus.CANCELLED: (JobEventKind.JOB_CANCELLED, "The scan was cancelled."),
    }
    kind, message = terminal_events[status]
    result = replace(
        running,
        status=status,
        ended_at=datetime.now(UTC),
        checks=tuple(checks),
        limitations=limitations + ((stop_reason,) if stop_reason else ()),
    )
    emit(kind, message, status=status, processed=processed)
    return result


def _scan_status(checks: list[CheckResult], stopped: ScanStatus | None) -> ScanStatus:
    if stopped == ScanStatus.CANCELLED:
        return ScanStatus.CANCELLED
    if stopped is not None or any(
        check.status == CheckStatus.FAILED for check in checks
    ):
        return (
            ScanStatus.PARTIAL
            if any(check.status in _COVERED or check.observations for check in checks)
            else ScanStatus.FAILED
        )
    if any(
        check.status in (CheckStatus.UNSUPPORTED, CheckStatus.CANCELLED)
        for check in checks
    ):
        return ScanStatus.PARTIAL
    return ScanStatus.COMPLETED
