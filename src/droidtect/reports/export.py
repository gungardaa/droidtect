from contextlib import suppress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from enum import StrEnum
from html import escape
from importlib.metadata import version
from json import dumps
from os import fsync, replace
from pathlib import Path
from tempfile import NamedTemporaryFile

from droidtect.domain.history import ScanRecord
from droidtect.domain.redaction import redact_data
from droidtect.domain.scan import ScanStatus, Severity

REPORT_SCHEMA_VERSION = 1


class ReportFormat(StrEnum):
    JSON = "json"
    HTML = "html"


@dataclass(frozen=True, slots=True)
class ReportRequest:
    format: ReportFormat
    destination: Path
    finding_ids: frozenset[str]
    include_evidence: bool = False


class ReportError(Exception):
    pass


def report_data(record: ScanRecord, request: ReportRequest) -> dict:
    result = record.result
    if result.status == ScanStatus.RUNNING:
        raise ReportError("Wait for the scan to finish before exporting it.")
    selected = [
        finding
        for finding in result.findings
        if finding.finding_id in request.finding_ids
    ]
    if len(selected) != len(request.finding_ids):
        raise ReportError(
            "Some selected findings are no longer available. Reopen the report preview."
        )

    checks = []
    for check in result.checks:
        summary = {
            "rule_id": check.rule_id,
            "rule_version": check.rule_version,
            "title": check.rule.title,
            "coverage": check.status,
            "reason": check.reason,
            "applicability": check.rule.applicability,
            "limitations": check.rule.limitations,
            "finding_count": len(check.findings),
            "observation_count": len(check.observations),
        }
        if request.include_evidence:
            summary["observations"] = [asdict(item) for item in check.observations]
        checks.append(summary)

    findings = []
    for finding in selected:
        data = asdict(finding)
        if not request.include_evidence:
            del data["evidence"]
        findings.append(data)

    return redact_data(
        {
            "schema_version": REPORT_SCHEMA_VERSION,
            "product_version": version("droidtect"),
            "exported_at": datetime.now(UTC).isoformat(),
            "input": asdict(record.apk),
            "scan": {
                "scan_id": result.scan_id,
                "mode": result.mode,
                "status": result.status,
                "started_at": result.started_at.astimezone(UTC).isoformat(),
                "ended_at": result.ended_at.astimezone(UTC).isoformat(),
                "profile": asdict(result.profile),
                "request": asdict(result.request),
                "rule_set_version": result.rule_set_version,
                "tool_versions": dict(result.tool_versions),
                "limitations": list(result.limitations),
            },
            "selection": {
                "finding_count": len(findings),
                "scan_finding_count": len(result.findings),
                "severity_counts": {
                    severity.value: sum(item.severity == severity for item in selected)
                    for severity in Severity
                },
                "evidence": "redacted" if request.include_evidence else "omitted",
            },
            "checks": checks,
            "findings": findings,
        }
    )


def _value(value) -> str:
    return escape(str(value) if value is not None else "Unknown")


def _fields(items) -> str:
    return (
        "<dl>"
        + "".join(
            f"<dt>{_value(label)}</dt><dd>{_value(value)}</dd>"
            for label, value in items
        )
        + "</dl>"
    )


def _evidence(items: list[dict]) -> str:
    return "".join(
        '<div class="evidence">'
        f"<strong>{_value(item['source_kind'])}</strong> · {_value(item['location'])}"
        f"<p>{_value(item['observation'])}</p><pre>{_value(item['redacted_excerpt'])}</pre></div>"
        for item in items
    )


def render_html(data: dict) -> str:
    scan, apk, selection = data["scan"], data["input"], data["selection"]
    report_header = _fields(
        (
            ("APK file", apk["filename"]),
            ("Package", apk["package_name"]),
            ("Version name", apk["version_name"]),
            ("Version code", apk["version_code"]),
            ("Size (bytes)", apk["size_bytes"]),
            ("SHA-256", apk["sha256"]),
            (
                "Declared minimum / target SDK",
                f"{apk['min_sdk'] or 'Unknown'} / {apk['target_sdk'] or 'Unknown'}",
            ),
            (
                "Profile",
                f"{scan['profile']['title']} ({scan['profile']['profile_id']})",
            ),
            ("Mode", scan["mode"]),
            ("Scan ID", scan["scan_id"]),
            ("Started (UTC)", scan["started_at"]),
            ("Finished (UTC)", scan["ended_at"]),
            ("Timeout (seconds)", scan["request"]["timeout_seconds"]),
            ("Observations per rule", scan["request"]["max_observations_per_rule"]),
            ("Rule set", scan["rule_set_version"]),
            ("Droidtect", data["product_version"]),
            ("Report schema", data["schema_version"]),
            ("Exported (UTC)", data["exported_at"]),
        )
    )
    tools = (
        _fields(scan["tool_versions"].items())
        if scan["tool_versions"]
        else "<p>No tool versions were recorded.</p>"
    )
    limitations = "".join(f"<li>{_value(item)}</li>" for item in scan["limitations"])
    checks = "".join(_render_check(check) for check in data["checks"])
    findings = (
        "".join(_render_finding(finding) for finding in data["findings"])
        or "<p>No findings were selected for this report.</p>"
    )
    severity = " · ".join(
        f"{_value(level)} {_value(count)}"
        for level, count in selection["severity_counts"].items()
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Droidtect scan report</title><style>
body {{ color:#14233a; background:#f4f6fa; font:16px/1.55 system-ui,sans-serif; margin:0; }}
main {{ max-width:58rem; margin:auto; padding:clamp(1rem,4vw,3rem); overflow-wrap:anywhere; }}
h1,h2,h3 {{ line-height:1.2; margin:.3em 0 .65em; }} h1 {{font-size:2.25rem;}}
section,header {{ background:#fff; border:1px solid #d7deea; border-radius:.65rem; padding:1.25rem; margin-bottom:1rem; }}
article {{ border-top:1px solid #d7deea; margin-top:1rem; padding-top:1rem; }}
dl {{ display:grid; grid-template-columns:minmax(8rem,1fr) minmax(0,3fr); gap:.25rem 1.1rem; }}
dt,.support {{ color:#40536e; }} dd {{ margin:0; }} pre {{ white-space:pre-wrap; overflow-wrap:anywhere; margin:.4em 0; }}
.evidence {{ background:#eef2f8; padding:.65rem .85rem; margin:.5rem 0; }} .evidence p {{ margin:.35em 0; }}
@media(max-width:32rem) {{ dl {{ grid-template-columns:1fr; gap:.15rem; }} dd {{ margin-bottom:.45rem; }} }}
</style></head><body><main>
<header><h1>Droidtect scan report</h1><p><strong>{_value(scan["status"])}</strong> · {_value(selection["finding_count"])} of {_value(selection["scan_finding_count"])} findings selected · Evidence {_value(selection["evidence"])}</p>
{report_header}</header>
<section><h2>Scope and limitations</h2><ul>{limitations}</ul><h3>Tool versions</h3>{tools}</section>
<section><h2>Check coverage</h2>{checks}</section>
<section><h2>Selected findings</h2><p class="support">{severity}</p>{findings}</section>
</main></body></html>\n"""


def _render_check(check: dict) -> str:
    return (
        f"<article><h3>{_value(check['title'])}</h3>"
        f'<p class="support">{_value(check["rule_id"])} v{_value(check["rule_version"])} · {_value(check["coverage"])}'
        f" · {_value(check['finding_count'])} findings · {_value(check['observation_count'])} inventory observations</p>"
        f"<p>{_value(check['reason'])}</p>"
        + _fields(
            (
                ("Applicability", check["applicability"]),
                ("Limitations", check["limitations"]),
            )
        )
        + _evidence(check.get("observations", []))
        + "</article>"
    )


def _render_finding(finding: dict) -> str:
    fields = _fields(
        (
            ("Rule", f"{finding['rule_id']} v{finding['rule_version']}"),
            ("Source", finding["source"]),
            ("Category", finding["category"]),
            ("Severity", finding["severity"]),
            ("Confidence", finding["confidence"]),
            ("Review", finding["review_status"]),
            ("Finding ID", finding["finding_id"]),
            ("Fingerprint", finding["fingerprint"]),
            ("Explanation", finding["description"]),
            ("Potential impact", finding["potential_impact"]),
            ("Remediation", finding["remediation"]),
        )
    )
    references = _fields(
        (
            ref["label"],
            f"{ref['url']} · {ref['mapping']} · Reviewed {ref['reviewed_on']}",
        )
        for ref in finding["references"]
    )
    return f"<article><h3>{_value(finding['title'])}</h3>{fields}{_evidence(finding.get('evidence', []))}{references}</article>"


def export_report(record: ScanRecord, request: ReportRequest) -> Path:
    path = request.destination
    if (
        path.suffix.lower() != f".{request.format.value}"
        or not path.is_absolute()
        or path.drive.startswith("\\\\")
    ):
        raise ReportError(f"Choose a local file ending in .{request.format.value}.")
    data = report_data(record, request)
    if request.format == ReportFormat.JSON:
        content = (
            dumps(
                data,
                ensure_ascii=True,
                indent=2,
                allow_nan=False,
                default=lambda value: value.isoformat(),
            )
            + "\n"
        )
    else:
        content = render_html(data)

    temporary = None
    try:
        with NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            errors="replace",
            newline="\n",
            prefix=".droidtect-",
            suffix=".tmp",
            dir=path.parent,
            delete=False,
        ) as file:
            temporary = Path(file.name)
            file.write(content)
            file.flush()
            fsync(file.fileno())
        replace(temporary, path)
        temporary = None
        return path
    except OSError:
        raise ReportError(
            "The report could not be saved. Choose a writable folder and try again."
        ) from None
    finally:
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink(missing_ok=True)
