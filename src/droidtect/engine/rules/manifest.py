from datetime import date

from droidtect.domain.apk import ApplicationPolicy
from droidtect.domain.apk import BooleanDeclaration as Declaration
from droidtect.domain.scan import (
    CheckStatus,
    Confidence,
    Evidence,
    EvidenceSource,
    RuleMetadata,
    RuleReference,
    ScanContext,
    Severity,
)
from droidtect.engine.rules.contract import Rule, RuleMatch, RuleOutcome, ScanControl

_APPLICATION = "https://developer.android.com/guide/topics/manifest/application-element"
_REVIEW_DATE = date(2026, 12, 30)


def _application(context: ScanContext) -> ApplicationPolicy | RuleOutcome:
    policy = context.manifest.policy
    if policy is None:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "Manifest policy metadata is unavailable for this inspection.",
        )
    if policy.application is None:
        return RuleOutcome(
            CheckStatus.NOT_APPLICABLE, "The manifest has no application element."
        )
    return policy.application


def _evidence(attribute: str, observation: str, excerpt: str) -> Evidence:
    return Evidence(
        EvidenceSource.MANIFEST,
        f"AndroidManifest.xml / application / @{attribute}",
        observation,
        excerpt,
    )


def _debuggable(context: ScanContext, control: ScanControl) -> RuleOutcome:
    application = _application(context)
    if isinstance(application, RuleOutcome):
        return application
    declaration = application.debuggable
    if declaration == Declaration.UNKNOWN:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "The debuggable declaration is not a supported literal boolean.",
        )
    if declaration == Declaration.ABSENT:
        return RuleOutcome(
            CheckStatus.PASSED,
            "The debuggable attribute is omitted and defaults to false.",
        )
    if declaration == Declaration.FALSE:
        return RuleOutcome(
            CheckStatus.PASSED, "The manifest explicitly sets debuggable to false."
        )
    reason = "The manifest explicitly enables application debugging."
    return RuleOutcome(
        CheckStatus.FINDING_REPORTED,
        reason,
        matches=(
            RuleMatch(
                "debug-enabled",
                Confidence.HIGH,
                _evidence("debuggable", reason, 'android:debuggable="true"'),
            ),
        ),
    )


def _backup(context: ScanContext, control: ScanControl) -> RuleOutcome:
    application = _application(context)
    if isinstance(application, RuleOutcome):
        return application
    declaration = application.allow_backup
    if declaration == Declaration.UNKNOWN:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "The allowBackup declaration is not a supported literal boolean.",
        )
    if declaration == Declaration.FALSE:
        return RuleOutcome(
            CheckStatus.PASSED,
            "The manifest explicitly opts out of backup. Device transfer behavior can vary.",
        )
    if declaration == Declaration.ABSENT:
        reason = "The allowBackup attribute is omitted, so the documented manifest default permits backup."
        excerpt = "android:allowBackup omitted (default true)"
        confidence = Confidence.MEDIUM
    else:
        reason = "The manifest explicitly permits participation in backup."
        excerpt = 'android:allowBackup="true"'
        confidence = Confidence.HIGH
    return RuleOutcome(
        CheckStatus.FINDING_REPORTED,
        reason,
        matches=(
            RuleMatch(
                "backup-enabled", confidence, _evidence("allowBackup", reason, excerpt)
            ),
        ),
    )


def _cleartext(context: ScanContext, control: ScanControl) -> RuleOutcome:
    application = _application(context)
    if isinstance(application, RuleOutcome):
        return application
    if application.network_config_declared:
        reason = "A Network Security Config is declared. Its resource policies are outside this check."
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            reason,
            observations=(
                _evidence(
                    "networkSecurityConfig",
                    reason,
                    "android:networkSecurityConfig declared (resource value omitted)",
                ),
            ),
        )
    target = context.manifest.target_sdk
    if target is None or target < 1:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "A declared numeric target SDK is needed to apply this policy check.",
        )
    if target >= 38:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "For target SDK 38 and later, this check cannot use the deprecated manifest flag.",
        )
    declaration = application.cleartext
    if declaration == Declaration.UNKNOWN:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "The usesCleartextTraffic declaration is not a supported literal boolean.",
        )
    if declaration == Declaration.FALSE:
        return RuleOutcome(
            CheckStatus.PASSED,
            "The manifest opts out of cleartext for stacks that honor Android's policy.",
        )
    if declaration == Declaration.ABSENT and target >= 28:
        return RuleOutcome(
            CheckStatus.PASSED,
            "The manifest flag is omitted and the target SDK defaults to disallowing cleartext.",
        )
    if declaration == Declaration.ABSENT:
        reason = "The manifest flag is omitted and the target SDK defaults to permitting cleartext."
        excerpt = f"android:usesCleartextTraffic omitted (target SDK {target})"
        confidence = Confidence.MEDIUM
    else:
        reason = "The manifest explicitly permits cleartext traffic for stacks that honor the Android policy."
        excerpt = f'android:usesCleartextTraffic="true" (target SDK {target})'
        confidence = Confidence.HIGH
    return RuleOutcome(
        CheckStatus.FINDING_REPORTED,
        reason,
        matches=(
            RuleMatch(
                "cleartext-permitted",
                confidence,
                _evidence("usesCleartextTraffic", reason, excerpt),
            ),
        ),
    )


DEBUGGABLE = Rule(
    RuleMetadata(
        rule_id="DT-MAN-001",
        version="1.0.0",
        title="Debuggable application",
        category="Manifest",
        required_input="Application debuggable declaration",
        applicability="A parsed application element with an omitted or literal debuggable flag.",
        rationale="Debugging can expose application state in builds distributed to end users.",
        severity=Severity.MEDIUM,
        severity_rationale="Impact depends on release exposure and device access.",
        confidence_rationale="High confidence reflects a literal manifest declaration.",
        evidence_requirements="Application attribute location and canonical true value.",
        remediation="Disable debuggable for release builds and verify the merged release manifest.",
        limitations="Debug and internal test builds can enable debugging intentionally. Build distribution and runtime access are outside this check.",
        test_cases=(
            "Literal true and false",
            "Omitted flag",
            "Unresolved flag",
            "Missing application",
            "Isolated evaluator failure",
        ),
        references=(
            RuleReference(
                "Android debuggable flag",
                "https://developer.android.com/privacy-and-security/risks/android-debuggable",
                _REVIEW_DATE,
                "Flag scope and default false",
            ),
        ),
    ),
    _debuggable,
)

BACKUP = Rule(
    RuleMetadata(
        rule_id="DT-MAN-002",
        version="1.0.0",
        title="Backup policy",
        category="Manifest",
        required_input="Application allowBackup declaration",
        applicability="A parsed application element with an omitted or literal allowBackup flag.",
        rationale="Backup participation can include data that needs explicit exclusion.",
        severity=Severity.LOW,
        severity_rationale="Actual data exposure depends on backup rules, platform and app data.",
        confidence_rationale="A literal true value has high confidence. Applying the documented default has medium confidence.",
        evidence_requirements="Application attribute location and literal or default policy provenance.",
        remediation="Review backup and data extraction rules and exclude sensitive data where appropriate.",
        limitations="Backup can be intentional and narrowly configured. Data selection and manufacturer-dependent device transfers are outside this check.",
        test_cases=(
            "Literal true and false",
            "Omitted flag",
            "Unresolved flag",
            "Missing application",
            "Isolated evaluator failure",
        ),
        references=(
            RuleReference(
                "Android allowBackup",
                _APPLICATION + "#allowbackup",
                _REVIEW_DATE,
                "Backup default and manufacturer-specific transfer behavior",
            ),
        ),
    ),
    _backup,
)

CLEARTEXT = Rule(
    RuleMetadata(
        rule_id="DT-NET-001",
        version="1.0.0",
        title="Manifest cleartext policy",
        category="Network configuration",
        required_input="Application cleartext flags and numeric target SDK",
        applicability="Android 9 or later manifest policy with target SDK 1–37 and no declared Network Security Config.",
        rationale="Permitting cleartext can expose transmitted data when an app connects without transport encryption.",
        severity=Severity.MEDIUM,
        severity_rationale="Impact requires real cleartext traffic with relevant exposure.",
        confidence_rationale="A literal opt-in has high confidence. Applying the documented target SDK default has medium confidence.",
        evidence_requirements="Manifest attribute or omission and the declared target SDK.",
        remediation="Use HTTPS where possible and limit cleartext exceptions to destinations that require them.",
        limitations="Permitted traffic is a configuration indicator. Local-only exceptions can be intentional. Network Security Config XML, runtime traffic and stacks that ignore the Android policy are outside scope.",
        test_cases=(
            "Explicit opt-in and opt-out",
            "Target SDK boundaries",
            "Network configuration precedence",
            "Unresolved and missing values",
            "Isolated evaluator failure",
        ),
        references=(
            RuleReference(
                "Android usesCleartextTraffic",
                _APPLICATION + "#usesCleartextTraffic",
                _REVIEW_DATE,
                "Target-dependent default, configuration precedence and API 38 deprecation",
            ),
            RuleReference(
                "Network Security Configuration",
                "https://developer.android.com/privacy-and-security/security-config",
                _REVIEW_DATE,
                "Cleartext scope and domain-level exceptions",
            ),
        ),
    ),
    _cleartext,
)
