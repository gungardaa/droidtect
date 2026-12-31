import re
from collections import Counter
from datetime import date

from droidtect.domain.apk import COMPONENT_KINDS, BooleanDeclaration
from droidtect.domain.scan import (
    CheckStatus,
    Evidence,
    EvidenceSource,
    RuleMetadata,
    RuleReference,
    ScanContext,
)
from droidtect.engine.rules.contract import Rule, RuleOutcome, ScanControl

_REVIEW_DATE = date(2026, 12, 30)
SENSITIVE_PERMISSIONS = frozenset(
    {
        "android.permission.ACCESS_COARSE_LOCATION",
        "android.permission.ACCESS_FINE_LOCATION",
        "android.permission.CAMERA",
        "android.permission.READ_CONTACTS",
        "android.permission.READ_SMS",
        "android.permission.RECORD_AUDIO",
    }
)
_SIGNING_SCHEMES = ("v1", "v2", "v3", "v3.1")
_CERTIFICATE_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _capped(observations: list[Evidence]) -> RuleOutcome:
    return RuleOutcome(
        CheckStatus.UNSUPPORTED,
        "The observation limit was reached. Additional records are outside this result.",
        observations=tuple(observations),
    )


def _components(context: ScanContext, control: ScanControl) -> RuleOutcome:
    observations = []
    positions: Counter[str] = Counter()
    incomplete = False
    for component in context.manifest.components:
        control.checkpoint()
        if component.kind not in COMPONENT_KINDS:
            incomplete = True
            continue
        positions[component.kind] += 1
        if component.exported == BooleanDeclaration.UNKNOWN:
            incomplete = True
            continue
        if component.exported != BooleanDeclaration.TRUE:
            continue
        if len(observations) >= control.max_observations:
            return _capped(observations)
        incomplete |= component.name is None or component.permission_declared is None
        if component.permission_declared is None:
            permission = "Component permission attributes are unavailable."
        elif component.permission_declared:
            permission = (
                "A component permission attribute is declared. Its value is omitted."
            )
        else:
            permission = "No permission attribute is declared on this component."
        observations.append(
            Evidence(
                EvidenceSource.MANIFEST,
                f"AndroidManifest.xml / application / {component.kind}[{positions[component.kind]}]",
                f"Explicitly exported {component.kind}. {permission}",
                'android:exported="true"',
            )
        )
    if incomplete:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "Some component declarations are unresolved.",
            observations=tuple(observations),
        )
    return RuleOutcome(
        CheckStatus.PASSED,
        f"Recorded {len(observations)} explicitly exported component declarations."
        if observations
        else "No explicitly exported components were found in the scoped declarations.",
        observations=tuple(observations),
    )


def _permissions(context: ScanContext, control: ScanControl) -> RuleOutcome:
    policy = context.manifest.policy
    if policy is None:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "Manifest permission declarations are unavailable for this inspection.",
        )
    observations = []
    positions: Counter[bool] = Counter()
    incomplete = False
    for permission in policy.permissions:
        control.checkpoint()
        positions[permission.sdk_23] += 1
        if permission.name is None:
            incomplete = True
        if permission.name not in SENSITIVE_PERMISSIONS:
            continue
        if len(observations) >= control.max_observations:
            return _capped(observations)
        tag = "uses-permission-sdk-23" if permission.sdk_23 else "uses-permission"
        excerpt = f'android:name="{permission.name}"'
        if permission.max_sdk is not None:
            excerpt += f' android:maxSdkVersion="{permission.max_sdk}"'
        elif permission.max_sdk_declared:
            excerpt += " android:maxSdkVersion unresolved"
            incomplete = True
        observation = "Permission requested by the manifest."
        if permission.sdk_23:
            observation += " The declaration applies from API 23."
        observations.append(
            Evidence(
                EvidenceSource.MANIFEST,
                f"AndroidManifest.xml / {tag}[{positions[permission.sdk_23]}]",
                observation,
                excerpt,
            )
        )
    if incomplete:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "Some permission names or API bounds are unresolved.",
            observations=tuple(observations),
        )
    return RuleOutcome(
        CheckStatus.PASSED,
        f"Recorded {len(observations)} allowlisted permission declarations."
        if observations
        else "No declarations match the permission allowlist.",
        observations=tuple(observations),
    )


def _signing(context: ScanContext, control: ScanControl) -> RuleOutcome:
    signing = context.signing
    if signing is None:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "Signing metadata is unavailable for this inspection.",
        )
    schemes = set(signing.schemes).intersection(_SIGNING_SCHEMES)
    observations = []
    cert_schemes = set()
    incomplete = bool(signing.limitations) or len(schemes) != len(set(signing.schemes))
    for certificate in dict.fromkeys(signing.certificates):
        control.checkpoint()
        if certificate.scheme not in schemes or not _CERTIFICATE_DIGEST.fullmatch(
            certificate.sha256
        ):
            incomplete = True
            continue
        if len(observations) >= control.max_observations:
            return _capped(observations)
        cert_schemes.add(certificate.scheme)
        observations.append(
            Evidence(
                EvidenceSource.APK_SIGNING,
                f"APK / {certificate.scheme} signing records",
                "SHA-256 fingerprint of an embedded certificate.",
                certificate.sha256,
            )
        )
    if not schemes:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "No supported signing records were available for inspection.",
        )
    for scheme in _SIGNING_SCHEMES:
        if scheme in schemes - cert_schemes:
            if len(observations) >= control.max_observations:
                return _capped(observations)
            observations.append(
                Evidence(
                    EvidenceSource.APK_SIGNING,
                    f"APK / {scheme} signing records",
                    "Signing record detected. Embedded certificate metadata is unavailable.",
                    "Signing record present",
                )
            )
    if incomplete or schemes != cert_schemes:
        return RuleOutcome(
            CheckStatus.UNSUPPORTED,
            "Some signing metadata is unavailable. Available records are shown.",
            observations=tuple(observations),
        )
    return RuleOutcome(
        CheckStatus.PASSED,
        f"Recorded {len(observations)} embedded certificate fingerprints. Signature validity is unverified.",
        observations=tuple(observations),
    )


COMPONENTS = Rule(
    RuleMetadata(
        rule_id="DT-CMP-001",
        version="1.0.0",
        title="Exported component inventory",
        category="Components",
        required_input="Component types and explicit exported declarations",
        applicability="Activity, alias, service, receiver and provider declarations with explicit export flags.",
        rationale="Public entry points provide a starting point for reviewing access control.",
        severity=None,
        severity_rationale="An explicit export can be part of intended application behavior.",
        confidence_rationale="The inventory records explicit manifest declarations.",
        evidence_requirements="Element type and index, explicit export flag and presence of component permission attributes.",
        remediation="Review which components need external callers and verify their access restrictions.",
        limitations="Component names and permission values are omitted. Implicit defaults, effective component availability, permission inheritance and runtime checks are outside scope.",
        test_cases=(
            "Explicitly exported component",
            "False and omitted export flags",
            "Unresolved export flag",
            "Redacted permission scope",
            "Isolated evaluator failure",
        ),
        references=(
            RuleReference(
                "Android exported attribute",
                "https://developer.android.com/privacy-and-security/risks/android-exported",
                _REVIEW_DATE,
                "Explicit export meaning and variable defaults",
            ),
        ),
    ),
    _components,
)

PERMISSIONS = Rule(
    RuleMetadata(
        rule_id="DT-PERM-001",
        version="1.0.0",
        title="Selected permission inventory",
        category="Permissions",
        required_input="Manifest permission declarations and available API bounds",
        applicability="uses-permission and uses-permission-sdk-23 declarations for the versioned allowlist.",
        rationale="Selected requests are review points for scope and user expectations.",
        severity=None,
        severity_rationale="A requested permission is insufficient evidence of misuse.",
        confidence_rationale="Records describe explicit manifest requests and declared API bounds.",
        evidence_requirements="Element type and index, exact allowlisted Android name and supported maximum SDK.",
        remediation="Review each request against the app's features and remove unnecessary permissions.",
        limitations="The inventory covers six specified permissions. It cannot establish grants, use, collection or the app's purpose.",
        test_cases=(
            "Allowlisted requests and API bounds",
            "Unrelated requests",
            "Unresolved names and bounds",
            "Observation limit",
            "Isolated evaluator failure",
        ),
        references=(
            RuleReference(
                "Android uses-permission",
                "https://developer.android.com/guide/topics/manifest/uses-permission-element",
                _REVIEW_DATE,
                "Declared requests and maximum API attribute",
            ),
            RuleReference(
                "Android uses-permission-sdk-23",
                "https://developer.android.com/guide/topics/manifest/uses-permission-sdk-23-element",
                _REVIEW_DATE,
                "API 23 applicability",
            ),
            RuleReference(
                "Android permission reference",
                "https://developer.android.com/reference/android/Manifest.permission",
                _REVIEW_DATE,
                "Fixed platform permission names",
            ),
        ),
    ),
    _permissions,
)

SIGNING = Rule(
    RuleMetadata(
        rule_id="DT-SGN-001",
        version="1.0.0",
        title="Signing metadata inventory",
        category="Signing",
        required_input="Bounded Phase 1 signing schemes and certificate fingerprints",
        applicability="Readable v1, v2, v3 or v3.1 signing records from the imported APK.",
        rationale="Embedded certificate fingerprints support a later review of release identity.",
        severity=None,
        severity_rationale="Certificate presence alone establishes no security impact.",
        confidence_rationale="Fingerprints describe embedded certificate bytes. Available records can be incomplete.",
        evidence_requirements="Supported scheme and canonical public certificate fingerprint when available.",
        remediation="Compare certificate fingerprints to an expected release certificate through a trusted release process.",
        limitations="Signature validity, certificate trust, rotation history and v4 sidecars are outside scope.",
        test_cases=(
            "Embedded public certificate",
            "Missing signing records",
            "Partial signing records",
            "Isolated evaluator failure",
        ),
        references=(
            RuleReference(
                "Android app signing",
                "https://source.android.com/docs/security/features/apksigning",
                _REVIEW_DATE,
                "APK signing scheme overview",
            ),
        ),
    ),
    _signing,
)
