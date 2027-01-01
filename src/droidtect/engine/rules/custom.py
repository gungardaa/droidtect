"""Version 1 data-only rule definitions for explicit Android manifest booleans."""

import json
import os
import re
import stat
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

from droidtect.domain.apk import BooleanDeclaration
from droidtect.domain.redaction import redact_text
from droidtect.domain.scan import (
    CheckStatus,
    Confidence,
    Evidence,
    EvidenceSource,
    Severity,
)
from droidtect.engine.rules.contract import Rule, RuleMatch, RuleOutcome
from droidtect.engine.rules.expanded import metadata

_LIMIT = 16_384
_ATTRIBUTES = {
    "debuggable": "debuggable",
    "allowBackup": "allow_backup",
    "usesCleartextTraffic": "cleartext",
}
_RULE_KEYS = {"id", "title", "attribute", "equals", "severity"}
_CUSTOM_ID = re.compile(r"DT-CUSTOM-[A-Z0-9][A-Z0-9-]{0,31}\Z")


class DefinitionError(ValueError):
    pass


def _object(items):
    result = dict(items)
    if len(result) != len(items):
        raise DefinitionError("Custom definitions must have unique JSON keys.")
    return result


def load_definitions(path: Path) -> tuple[Rule, ...]:
    try:
        if (
            not path.is_absolute()
            or path.drive.startswith("\\\\")
            or path.suffix.lower() != ".json"
            or not path.is_file()
        ):
            raise DefinitionError("Select a regular JSON definitions file.")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise DefinitionError("Select a regular JSON definitions file.")
            raw = stream.read(_LIMIT + 1)
        if len(raw) > _LIMIT:
            raise DefinitionError("Custom definitions must fit within 16 KiB.")
        definitions = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise DefinitionError("Could not read a UTF-8 JSON definitions file.") from None
    if (
        not isinstance(definitions, dict)
        or definitions.keys() != {"schema_version", "rules"}
        or type(definitions["schema_version"]) is not int
        or definitions["schema_version"] != 1
        or not isinstance(definitions["rules"], list)
        or not 1 <= len(definitions["rules"]) <= 12
    ):
        raise DefinitionError("Expected schema_version 1 and between 1 and 12 rules.")
    rules = tuple(_rule(item) for item in definitions["rules"])
    if len({rule.metadata.rule_id for rule in rules}) != len(rules):
        raise DefinitionError("Custom rule IDs must be unique.")
    return rules


def _rule(item) -> Rule:
    if not isinstance(item, dict) or item.keys() != _RULE_KEYS:
        raise DefinitionError(
            "Each rule needs id, title, attribute, equals and severity."
        )
    rule_id, title, attribute, expected, severity = (
        item[key] for key in ("id", "title", "attribute", "equals", "severity")
    )
    if (
        not isinstance(rule_id, str)
        or not _CUSTOM_ID.fullmatch(rule_id)
        or not isinstance(title, str)
        or not title.isprintable()
        or not 1 <= len(title.strip()) <= 90
        or not isinstance(attribute, str)
        or attribute not in _ATTRIBUTES
        or type(expected) is not bool
        or severity not in ("Low", "Medium")
    ):
        raise DefinitionError(
            "A custom rule has an invalid ID, title, attribute, boolean or severity."
        )
    canonical = json.dumps(item, sort_keys=True, separators=(",", ":"))
    digest = sha256(canonical.encode("ascii")).hexdigest()[:16]
    version = f"1.0.0+{digest}"
    expected_value = BooleanDeclaration.TRUE if expected else BooleanDeclaration.FALSE
    rule_meta = metadata(
        rule_id,
        redact_text(title.strip()),
        "Custom",
        "Compiled manifest",
        f"Locally defined condition for explicit android:{attribute}={expected_value}.",
        Severity(severity),
        "Confirm whether the local policy applies and review the declaration.",
        "Only literal application declarations are evaluated. The custom policy does not validate a vulnerability.",
    )

    def evaluate(context, control):
        control.checkpoint()
        policy = context.manifest.policy
        if policy is None:
            return RuleOutcome(
                CheckStatus.UNSUPPORTED, "Application policy is unavailable."
            )
        if policy.application is None:
            return RuleOutcome(
                CheckStatus.NOT_APPLICABLE, "No application element was found."
            )
        declaration = getattr(policy.application, _ATTRIBUTES[attribute])
        if declaration == BooleanDeclaration.UNKNOWN:
            return RuleOutcome(
                CheckStatus.UNSUPPORTED,
                "This declaration did not resolve to a literal boolean.",
            )
        if declaration != expected_value:
            return RuleOutcome(
                CheckStatus.PASSED,
                "The explicit declaration does not match the local definition.",
            )
        reason = "The explicit declaration matches the local definition."
        evidence = Evidence(
            EvidenceSource.MANIFEST,
            f"AndroidManifest.xml / application / @{attribute}",
            reason,
            f'android:{attribute}="{expected_value}"',
        )
        return RuleOutcome(
            CheckStatus.FINDING_REPORTED,
            reason,
            matches=(
                RuleMatch(
                    f"custom-{attribute}-{expected_value}", Confidence.HIGH, evidence
                ),
            ),
        )

    return Rule(replace(rule_meta, version=version), evaluate)
