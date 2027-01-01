from dataclasses import asdict, replace
from datetime import UTC
from threading import Event

import pytest
from apk_fixture import add_certificate_block, manifest_bytes, write_apk
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

from droidtect.app.apk_protocol import decode_reply, encode_reply
from droidtect.app.apk_service import inspect_apk
from droidtect.domain.apk import (
    ApkErrorCode,
    ApkInspectionError,
    ApkLimits,
    BooleanDeclaration,
)
from droidtect.domain.scan import (
    CheckStatus,
    Confidence,
    JobEventKind,
    ScanContext,
    ScanRequest,
    ScanStatus,
    Severity,
)
from droidtect.engine.rules.registry import BUILTIN_REGISTRY, RuleRegistry
from droidtect.engine.static_scan import run_static_scan


def _checks(result):
    return {check.rule_id: check for check in result.checks}


def _context(path):
    return ScanContext.from_inspection(inspect_apk(path))


def _fixture(tmp_path, **manifest_options):
    return _context(
        write_apk(tmp_path / "configuration.apk", manifest_bytes(**manifest_options))
    )


def test_standard_profile_runs_against_the_signed_synthetic_fixture(
    review_apk, public_fixture_certificate
):
    events = []
    inspection = inspect_apk(review_apk)
    decoded = decode_reply(encode_reply(inspection))
    assert decoded == inspection
    assert decoded.manifest.components[0].exported is BooleanDeclaration.TRUE
    context = ScanContext.from_inspection(decoded)
    result = run_static_scan(context, on_event=events.append)
    checks = _checks(result)

    assert result.status == ScanStatus.COMPLETED
    assert result.apk_sha256 == inspection.sha256
    assert result.package_name == "com.example.droidtectfixture"
    assert result.rule_set_version == "1.1.0"
    assert dict(result.tool_versions) == {
        "androguard": "4.1.4",
        "cryptography": "51.0.1",
    }
    assert [
        (finding.rule_id, finding.severity, finding.confidence)
        for finding in result.findings
    ] == [
        ("DT-MAN-001", Severity.MEDIUM, Confidence.HIGH),
        ("DT-MAN-002", Severity.LOW, Confidence.HIGH),
        ("DT-NET-001", Severity.MEDIUM, Confidence.HIGH),
    ]
    assert all(
        check.rule_version == "1.0.0" and check.rule.references
        for check in result.checks
    )
    assert (
        checks["DT-CMP-001"].observations[0].location
        == "AndroidManifest.xml / application / activity[1]"
    )
    assert (
        'android:name="android.permission.CAMERA" android:maxSdkVersion="34"'
        == checks["DT-PERM-001"].observations[0].redacted_excerpt
    )
    assert len(checks["DT-PERM-001"].observations) == 2
    assert (
        checks["DT-SGN-001"].observations[0].redacted_excerpt
        == public_fixture_certificate.fingerprint(hashes.SHA256()).hex()
    )
    assert all(
        checks[rule_id].status == CheckStatus.PASSED
        for rule_id in ("DT-CMP-001", "DT-PERM-001", "DT-SGN-001")
    )
    assert "PRIVATE_SCOPE" not in repr(asdict(result))
    assert "MainActivity" not in repr(asdict(result))
    assert str(review_apk) not in repr(asdict(result))
    assert events[0].kind == JobEventKind.JOB_STARTED
    assert events[-1].kind == JobEventKind.JOB_COMPLETED
    assert events[-1].status == ScanStatus.COMPLETED
    assert all(
        event.scan_id == result.scan_id and event.timestamp.tzinfo == UTC
        for event in events
    )
    completed = [
        event for event in events if event.kind == JobEventKind.CHECK_COMPLETED
    ]
    assert [event.completed_checks for event in completed] == [1, 2, 3, 4, 5, 6]
    assert tuple(event.check for event in completed) == result.checks


def test_explicit_negative_declarations_and_profile_scope(tmp_path):
    context = _fixture(
        tmp_path,
        application=(
            ("debuggable", False),
            ("allowBackup", False),
            ("usesCleartextTraffic", False),
        ),
        components={"activity": (("exported", False),)},
        permissions=(("android.permission.INTERNET", False, None),),
    )
    manifest = run_static_scan(context, ScanRequest("manifest"))
    assert "DT-SGN-001" not in _checks(manifest)
    assert manifest.status == ScanStatus.COMPLETED
    assert all(
        check.status == CheckStatus.PASSED and not check.observations
        for check in manifest.checks
    )
    assert not manifest.findings
    standard = run_static_scan(context)
    assert standard.status == ScanStatus.PARTIAL
    assert _checks(standard)["DT-SGN-001"].status == CheckStatus.UNSUPPORTED
    assert not standard.findings


@pytest.mark.parametrize(
    ("sdk", "network_status"),
    [
        (27, CheckStatus.FINDING_REPORTED),
        (28, CheckStatus.PASSED),
        (37, CheckStatus.PASSED),
        (38, CheckStatus.UNSUPPORTED),
        (None, CheckStatus.UNSUPPORTED),
    ],
)
def test_defaults_use_the_documented_target_sdk_boundary(tmp_path, sdk, network_status):
    result = run_static_scan(
        _fixture(tmp_path, target_sdk=sdk), ScanRequest("manifest")
    )
    checks = _checks(result)
    assert checks["DT-NET-001"].status == network_status
    assert checks["DT-MAN-001"].status == CheckStatus.PASSED
    assert checks["DT-MAN-002"].findings[0].confidence == Confidence.MEDIUM
    assert "omitted" in checks["DT-MAN-002"].findings[0].evidence[0].redacted_excerpt
    if network_status == CheckStatus.FINDING_REPORTED:
        assert checks["DT-NET-001"].findings[0].confidence == Confidence.MEDIUM


def test_unresolved_flags_and_inventory_coverage_are_explicit(tmp_path):
    marker = "SYNTHETIC_PRIVATE_MARKER"
    context = _fixture(
        tmp_path,
        application=(
            ("debuggable", "@" + marker),
            ("allowBackup", "@" + marker),
            ("usesCleartextTraffic", "@" + marker),
        ),
        components={
            "activity": (("exported", "@" + marker),),
            "service": (("exported", True),),
        },
        permissions=(
            ("@" + marker, False, None),
            ("android.permission.CAMERA", True, "@" + marker),
            ("com.example." + marker, False, None),
        ),
    )
    result = run_static_scan(context, ScanRequest("manifest"))
    assert result.status == ScanStatus.PARTIAL
    assert not result.findings
    assert all(check.status == CheckStatus.UNSUPPORTED for check in result.checks)
    assert len(_checks(result)["DT-CMP-001"].observations) == 1
    assert (
        "maxSdkVersion unresolved"
        in _checks(result)["DT-PERM-001"].observations[0].redacted_excerpt
    )
    assert marker not in repr(asdict(result))


@pytest.mark.parametrize("flag", [True, False])
def test_network_security_config_takes_precedence_without_exposing_resource_value(
    tmp_path, flag
):
    result = run_static_scan(
        _fixture(
            tmp_path,
            application=(
                ("usesCleartextTraffic", flag),
                ("networkSecurityConfig", "@PRIVATE_TEST_VALUE"),
            ),
        ),
        ScanRequest("manifest"),
    )
    check = _checks(result)["DT-NET-001"]
    assert check.status == CheckStatus.UNSUPPORTED
    assert not check.findings
    assert "Network Security Config" in check.reason
    assert "PRIVATE_TEST_VALUE" not in repr(asdict(result))


def test_no_application_has_not_applicable_policy_results(tmp_path):
    result = run_static_scan(
        _fixture(tmp_path, application=None), ScanRequest("manifest")
    )
    checks = _checks(result)
    assert result.status == ScanStatus.COMPLETED
    for rule_id in ("DT-MAN-001", "DT-MAN-002", "DT-NET-001"):
        assert checks[rule_id].status == CheckStatus.NOT_APPLICABLE


def test_older_inspections_explicitly_lack_new_manifest_policy(synthetic_apk):
    context = _context(synthetic_apk)
    legacy_components = tuple(
        replace(
            component, exported=BooleanDeclaration.UNKNOWN, permission_declared=None
        )
        for component in context.manifest.components
    )
    legacy_context = replace(
        context,
        manifest=replace(context.manifest, policy=None, components=legacy_components),
        signing=None,
    )
    result = run_static_scan(legacy_context)
    assert result.status == ScanStatus.PARTIAL
    assert all(check.status == CheckStatus.UNSUPPORTED for check in result.checks)


def test_signed_partial_fixture_keeps_readable_certificates_and_marks_gap(
    tmp_path, public_fixture_certificate
):
    apk = write_apk(
        tmp_path / "partial-signing.apk",
        manifest_bytes(),
        entries=[
            ("META-INF/FIXTURE.SF", b"Synthetic record"),
            ("META-INF/FIXTURE.EC", b"Invalid certificate container"),
        ],
    )
    add_certificate_block(apk, public_fixture_certificate.public_bytes(Encoding.DER))
    result = run_static_scan(_context(apk))
    check = _checks(result)["DT-SGN-001"]
    assert check.status == CheckStatus.UNSUPPORTED
    assert result.status == ScanStatus.PARTIAL
    assert len(check.observations) == 2
    assert "v2" in check.observations[0].location
    assert "unavailable" in check.observations[1].observation


def test_observation_limits_keep_prefix_and_do_not_claim_full_coverage(review_apk):
    result = run_static_scan(
        _context(review_apk), ScanRequest(max_observations_per_rule=1)
    )
    check = _checks(result)["DT-PERM-001"]
    assert result.status == ScanStatus.PARTIAL
    assert check.status == CheckStatus.UNSUPPORTED
    assert len(check.observations) == 1
    assert "limit" in check.reason


def test_excess_permission_declarations_are_bounded_before_scan(tmp_path):
    path = write_apk(
        tmp_path / "permissions.apk",
        manifest_bytes(
            sparse=True,
            permissions=(
                ("android.permission.CAMERA", False, None),
                ("android.permission.RECORD_AUDIO", False, None),
            ),
        ),
    )
    with pytest.raises(ApkInspectionError, match="permission inventory") as error:
        inspect_apk(path, replace(ApkLimits(), entries=1))
    assert error.value.code == ApkErrorCode.RESOURCE_LIMIT


def test_fingerprints_are_stable_across_scans_and_equivalent_policy_evidence(
    tmp_path, review_apk
):
    first = run_static_scan(_context(review_apk))
    repeat = run_static_scan(_context(review_apk))
    second = run_static_scan(
        _fixture(
            tmp_path, application=(("debuggable", True), ("usesCleartextTraffic", True))
        )
    )
    assert first.scan_id != repeat.scan_id
    assert first.apk_sha256 != second.apk_sha256
    assert [finding.finding_id for finding in first.findings] != [
        finding.finding_id for finding in repeat.findings
    ]
    assert [finding.fingerprint for finding in first.findings] == [
        finding.fingerprint for finding in repeat.findings
    ]
    assert [finding.fingerprint for finding in first.findings] == [
        finding.fingerprint for finding in second.findings
    ]
    assert len({finding.fingerprint for finding in first.findings}) == 3


def test_deduplication_keeps_distinct_evidence_locations(review_apk):
    profile, rules = BUILTIN_REGISTRY.resolve("standard")
    rule = rules[0]

    def repeated_evidence(context, control):
        outcome = rule.evaluate(context, control)
        match = outcome.matches[0]
        distinct = replace(
            match,
            evidence=replace(match.evidence, location="Synthetic second location"),
        )
        return replace(outcome, matches=(match, match, distinct))

    single_profile = replace(profile, rule_ids=(rule.metadata.rule_id,))
    registry = RuleRegistry(
        (replace(rule, evaluate=repeated_evidence),), (single_profile,)
    )
    result = run_static_scan(_context(review_apk), registry=registry)
    assert len(result.findings) == 2
    assert result.findings[0].fingerprint != result.findings[1].fingerprint


@pytest.mark.parametrize("rule_id", BUILTIN_REGISTRY.profiles[0].rule_ids)
def test_each_rule_failure_is_isolated_from_other_checks(review_apk, rule_id):
    profile, rules = BUILTIN_REGISTRY.resolve("standard")

    def fail(context, control):
        raise ValueError("SYNTHETIC_PRIVATE_ERROR")

    injected = tuple(
        replace(rule, evaluate=fail) if rule.metadata.rule_id == rule_id else rule
        for rule in rules
    )
    events = []
    result = run_static_scan(
        _context(review_apk),
        registry=RuleRegistry(injected, (profile,)),
        on_event=events.append,
    )
    assert result.status == ScanStatus.PARTIAL
    assert _checks(result)[rule_id].status == CheckStatus.FAILED
    assert sum(check.status == CheckStatus.FAILED for check in result.checks) == 1
    assert len(
        [event for event in events if event.kind == JobEventKind.CHECK_COMPLETED]
    ) == len(rules)
    assert events[-1].kind == JobEventKind.PARTIAL_RESULT
    assert "SYNTHETIC_PRIVATE_ERROR" not in repr((result, events))


@pytest.mark.parametrize("at_start", [True, False])
def test_cancellation_preserves_prior_checks_and_marks_pending_coverage(
    review_apk, at_start
):
    cancellation = Event()
    events = []

    def on_event(event):
        events.append(event)
        if at_start or (
            event.kind == JobEventKind.STAGE_CHANGED and event.rule_id == "DT-MAN-002"
        ):
            cancellation.set()

    result = run_static_scan(
        _context(review_apk), cancellation=cancellation, on_event=on_event
    )
    assert result.status == ScanStatus.CANCELLED
    preserved = 0 if at_start else 1
    assert len(result.findings) == preserved
    assert all(
        check.status == CheckStatus.CANCELLED for check in result.checks[preserved:]
    )
    assert events[-1].kind == JobEventKind.JOB_CANCELLED
    assert events[-1].completed_checks == preserved


@pytest.mark.parametrize(
    ("expire_on", "expected"),
    [("DT-MAN-001", ScanStatus.FAILED), ("DT-MAN-002", ScanStatus.PARTIAL)],
)
def test_deadline_stops_the_active_check_and_marks_the_rest(
    review_apk, monkeypatch, expire_on, expected
):
    clock = 0.0
    monkeypatch.setattr("droidtect.engine.static_scan.monotonic", lambda: clock)
    monkeypatch.setattr("droidtect.engine.rules.contract.monotonic", lambda: clock)

    def expire(event):
        nonlocal clock
        if event.kind == JobEventKind.STAGE_CHANGED and event.rule_id == expire_on:
            clock = 11.0

    result = run_static_scan(_context(review_apk), on_event=expire)
    assert result.status == expected
    assert _checks(result)[expire_on].status == CheckStatus.FAILED
    assert result.checks[-1].status == CheckStatus.CANCELLED
    assert "deadline" in result.limitations[-1]


@pytest.mark.parametrize(
    "request_options",
    [
        {"profile_id": "missing"},
        {"timeout_seconds": 0},
        {"max_observations_per_rule": 101},
    ],
)
def test_rejects_unknown_profiles_and_unbounded_requests(
    synthetic_apk, request_options
):
    with pytest.raises(ValueError):
        run_static_scan(_context(synthetic_apk), ScanRequest(**request_options))
