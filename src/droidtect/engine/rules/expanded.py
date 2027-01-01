"""Scoped configuration indicators and inventories for the Expanded profile."""

import re
from collections.abc import Callable
from datetime import date

from droidtect.domain.apk import BooleanDeclaration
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


def metadata(
    rule_id,
    title,
    category,
    required,
    scope,
    severity,
    remediation,
    limits,
    reference=None,
):
    return RuleMetadata(
        rule_id,
        "1.0.0",
        title,
        category,
        required,
        scope,
        "Review the observation in the context of the authorized app.",
        severity,
        "Severity reflects the scoped indicator.",
        "Confidence describes the observed declaration or source-like pattern.",
        "Canonical indicator and scoped location. Raw values are omitted.",
        remediation,
        limits,
        (RuleReference(reference[0], reference[1], date(2026, 12, 31), scope),)
        if reference
        else (),
        ("Matching input", "Nonmatching input", "Unavailable or incomplete input"),
        phase=5,
        priority="P1",
    )


def _components(context: ScanContext, control: ScanControl) -> RuleOutcome:
    policy = context.manifest.policy
    if policy is None:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED, "Application policy is unavailable."
        )
    application = policy.application
    if application is None:
        return RuleOutcome(
            CheckStatus.NOT_APPLICABLE, "No application element was found."
        )
    if application.permission_declared is None:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED, "Application permission scope is unavailable."
        )
    if application.permission_declared:
        return RuleOutcome(
            CheckStatus.NOT_APPLICABLE,
            "An application-level permission is declared. Its effective restrictions require separate review.",
        )
    matches = []
    unknown = False
    for position, component in enumerate(context.manifest.components, start=1):
        control.checkpoint()
        if component.kind != "receiver":
            continue
        unknown |= component.exported == BooleanDeclaration.UNKNOWN or (
            component.exported == BooleanDeclaration.TRUE
            and component.permission_declared is None
        )
        if (
            component.exported != BooleanDeclaration.TRUE
            or component.permission_declared is not False
        ):
            continue
        if len(matches) == control.max_observations:
            unknown = True
            break
        matches.append(
            RuleMatch(
                "receiver-export",
                Confidence.HIGH,
                Evidence(
                    EvidenceSource.MANIFEST,
                    f"AndroidManifest.xml / application / component[{position}]",
                    "A receiver is explicitly exported and lacks a component or application permission declaration.",
                    'receiver android:exported="true"; scoped permission declarations absent',
                ),
            )
        )
    return _finding_outcome(matches, unknown)


_PRIVACY = frozenset(
    (
        "android.permission.ACCESS_BACKGROUND_LOCATION",
        "com.google.android.gms.permission.AD_ID",
    )
)
_DEPENDENCY = re.compile(r"META-INF/(androidx\.[a-z0-9._-]{1,96})\.version\Z")


def _privacy(context: ScanContext, control: ScanControl) -> RuleOutcome:
    if context.manifest.policy is None:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED, "Permission declarations are unavailable."
        )
    observations = []
    incomplete = False
    for position, permission in enumerate(context.manifest.policy.permissions, 1):
        control.checkpoint()
        incomplete |= permission.name is None
        if permission.name in _PRIVACY:
            if len(observations) == control.max_observations:
                incomplete = True
                break
            observations.append(
                Evidence(
                    EvidenceSource.MANIFEST,
                    f"AndroidManifest.xml / permission declaration[{position}]",
                    "A scoped privacy-related permission is declared.",
                    permission.name,
                )
            )
    return _inventory(observations, incomplete)


def _dependencies(context: ScanContext, control: ScanControl) -> RuleOutcome:
    if context.entries is None:
        return RuleOutcome(CheckStatus.UNSUPPORTED, "Archive inventory is unavailable.")
    observations = []
    for entry in context.entries:
        control.checkpoint()
        match = _DEPENDENCY.fullmatch(entry.path)
        if match:
            if len(observations) == control.max_observations:
                return _inventory(observations, True)
            observations.append(
                Evidence(
                    EvidenceSource.ARCHIVE,
                    "META-INF / AndroidX version marker",
                    "A packaged marker names a candidate AndroidX library. Identity and version are unverified.",
                    match.group(1),
                )
            )
    return _inventory(observations, False)


def _advisories(context: ScanContext, control: ScanControl) -> RuleOutcome:
    control.checkpoint()
    return RuleOutcome(
        CheckStatus.UNSUPPORTED,
        "No verified offline advisory dataset or reliable dependency versions are available.",
    )


def _inventory(observations: list[Evidence], incomplete: bool) -> RuleOutcome:
    return RuleOutcome(
        CheckStatus.UNSUPPORTED if incomplete else CheckStatus.PASSED,
        "The bounded inventory is incomplete."
        if incomplete
        else f"Recorded {len(observations)} scoped inventory observations.",
        observations=tuple(observations),
    )


def _finding_outcome(matches: list[RuleMatch], incomplete: bool) -> RuleOutcome:
    if matches:
        reason = "Recorded scoped indicators. Review applicability and limitations."
        if incomplete:
            reason += " Some records were unresolved or exceeded the observation limit."
        return RuleOutcome(
            CheckStatus.FINDING_REPORTED,
            reason,
            matches=tuple(matches),
            coverage_complete=not incomplete,
        )
    if incomplete:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "Some records could not be evaluated within the supported scope.",
        )
    return RuleOutcome(
        CheckStatus.PASSED,
        "No matching indicator was observed within the supported scope.",
    )


_SOURCE_LIMITS = "Examines bounded source-like lines. Obfuscation, missing or incorrectly decompiled code, and runtime behavior limit interpretation."


def _code_pattern(pattern: str, message: str, excerpt: str) -> Callable:
    expression = re.compile(pattern)

    def evaluate(context: ScanContext, control: ScanControl) -> RuleOutcome:
        source = context.source
        if source.status != CheckStatus.PASSED:
            return RuleOutcome(source.status, source.reason)
        matches = []
        incomplete = False
        for unit_index, unit in enumerate(source.units, 1):
            in_comment = False
            for line_index, line in enumerate(unit.text.splitlines(), 1):
                control.checkpoint()
                line = line.lstrip()
                if in_comment or line.startswith("/*"):
                    in_comment = "*/" not in line
                    continue
                if len(line) > 2048:
                    incomplete = True
                    continue
                if not line or line.startswith("//") or not expression.match(line):
                    continue
                if len(matches) == control.max_observations:
                    return _finding_outcome(matches, True)
                matches.append(
                    RuleMatch(
                        "source-indicator",
                        Confidence.LOW,
                        Evidence(
                            EvidenceSource.SOURCE_LIKE,
                            f"Source unit {unit_index} / line {line_index}",
                            message,
                            excerpt,
                        ),
                    )
                )
        return _finding_outcome(matches, incomplete)

    return evaluate


def _source_rule(
    rule_id, title, category, pattern, message, excerpt, remedy, reference=None
):
    return Rule(
        metadata(
            rule_id,
            title,
            category,
            "Optional JADX output",
            "Literal pattern in a bounded source-like line.",
            Severity.MEDIUM,
            remedy,
            _SOURCE_LIMITS,
            reference,
        ),
        _code_pattern(pattern, message, excerpt),
    )


EXPANDED_RULES = (
    Rule(
        metadata(
            "DT-CMP-002",
            "Explicitly exported receiver without a declared permission",
            "Components",
            "Compiled manifest",
            "Explicitly exported receivers and component/application permission attributes.",
            Severity.MEDIUM,
            "Review whether external callers are required and how they are authorized.",
            "Omitted exported flags, permission inheritance, caller checks and broadcast behavior are outside scope.",
            (
                "Android exported attribute",
                "https://developer.android.com/privacy-and-security/risks/android-exported",
            ),
        ),
        _components,
    ),
    Rule(
        metadata(
            "DT-PRI-001",
            "Privacy-related permission inventory",
            "Privacy",
            "Compiled manifest",
            "Explicit background location and advertising ID permission declarations.",
            None,
            "Review necessity and align user-facing disclosures with actual behavior.",
            "Declarations do not establish collection, usage or consent.",
        ),
        _privacy,
    ),
    Rule(
        metadata(
            "DT-DEP-001",
            "AndroidX dependency markers",
            "Dependencies",
            "APK ZIP inventory",
            "Recognizable AndroidX metadata filenames under META-INF.",
            None,
            "Verify candidate library identity and version in the authoritative build manifest.",
            "Markers can be missing or misleading. Versions and library presence in code are unverified.",
        ),
        _dependencies,
    ),
    Rule(
        metadata(
            "DT-DEP-002",
            "Offline advisory coverage",
            "Dependencies",
            "Verified identities and dated advisory data",
            "Requires reliably identified dependency versions and a verified offline dataset.",
            None,
            "Review dependencies against an authoritative inventory and advisory source.",
            "This release contains no advisory dataset.",
        ),
        _advisories,
    ),
    _source_rule(
        "DT-STO-001",
        "Legacy shared storage mode indicator",
        "Storage",
        r'(?:return\s+|(?:[\w.<>[\]]+ )?\w[\w.]*\s*=\s*)[\w.]*getSharedPreferences\("[^"\n]*",\s*(?:android\.content\.)?Context\.MODE_WORLD_(?:READABLE|WRITEABLE)\s*\)',
        "A legacy world-accessible preference mode appears in source-like output.",
        "getSharedPreferences([name omitted], Context.MODE_WORLD_*).",
        "Review whether a private preference mode can be used.",
        (
            "Android Context constants",
            "https://developer.android.com/reference/android/content/Context#MODE_WORLD_READABLE",
        ),
    ),
    _source_rule(
        "DT-SEC-001",
        "Named secret-like string literal",
        "Secret-like indicators",
        r'(?:public |private |protected |static |final )*(?:java\.lang\.)?String\s+(?i:api_?key|access_?token|client_?secret|password)\s*=\s*"[^"\\]{8,256}"\s*;',
        "A string literal is assigned to a commonly used credential identifier.",
        "Credential-like string literal: [REDACTED]",
        "Determine whether the value is a placeholder. Move real credentials out of distributed app code and rotate exposed values.",
    ),
    _source_rule(
        "DT-CRY-001",
        "Legacy digest choice indicator",
        "Cryptography",
        r'(?:return\s+|(?:[\w.<>]+ )?\w[\w.]*\s*=\s*)(?:java\.security\.)?MessageDigest\.getInstance\("(?:MD5|SHA-1|SHA1)"\)',
        "A literal legacy digest selection appears in source-like output. Its purpose is unknown.",
        "MessageDigest.getInstance([legacy digest identifier])",
        "Determine whether the digest is used for security and review Android cryptography guidance.",
        (
            "Android cryptography guidance",
            "https://developer.android.com/privacy-and-security/cryptography",
        ),
    ),
    _source_rule(
        "DT-WEB-001",
        "WebView file access indicator",
        "WebView",
        r"[\w.]+\.getSettings\(\)\.setAllowFileAccess\(true\)\s*;",
        "A WebView-style settings chain appears to enable file access.",
        "getSettings().setAllowFileAccess(true)",
        "Review whether local file access is required for this view and verify what content it loads.",
        (
            "Android WebView unsafe file inclusion",
            "https://developer.android.com/privacy-and-security/risks/webview-unsafe-file-inclusion",
        ),
    ),
)
