import json
import sqlite3
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from socket import socket

import pytest

from droidtect.app.apk_service import inspect_apk
from droidtect.domain.history import ApkIdentity, Retention, ScanRecord
from droidtect.domain.scan import CheckStatus, JobEventKind, ScanContext, ScanStatus
from droidtect.engine.static_scan import run_static_scan
from droidtect.reports.export import (
    ReportError,
    ReportFormat,
    ReportRequest,
    export_report,
)
from droidtect.storage.codec import utc_text
from droidtect.storage.history import HistoryStore, StorageError
from droidtect.storage.schema import _MIGRATIONS, SCHEMA_VERSION


@pytest.fixture
def outcome(review_apk):
    inspection = inspect_apk(review_apk)
    events = []
    result = run_static_scan(
        ScanContext.from_inspection(inspection), on_event=events.append
    )
    identity = ApkIdentity.from_inspection(inspection, result.package_name)
    return ScanRecord(identity, result), events


def test_history_survives_restart_and_cascades_per_scan_deletion(tmp_path, outcome):
    record, events = outcome
    path = tmp_path / "history.sqlite3"
    store = HistoryStore(path)
    store.start(ScanRecord(record.apk, events[0].result), Retention.UNTIL_DELETED)
    running = store.list()[0][0]
    assert running.status == ScanStatus.RUNNING
    assert not store.delete(running.scan_id)
    with pytest.raises(StorageError, match="finished scan"):
        store.open(running.scan_id)
    for event in events:
        if event.kind == JobEventKind.CHECK_COMPLETED:
            store.checkpoint(event.scan_id, event.completed_checks - 1, event.check)
    store.finish(record)

    reopened = HistoryStore(path)
    assert reopened.open(record.result.scan_id) == record
    assert reopened.list("NO MATCH") == ((), False)
    assert (
        reopened.list("REVIEW-FIXTURE", ScanStatus.COMPLETED)[0][0].finding_count == 3
    )
    assert reopened.list(status=ScanStatus.PARTIAL) == ((), False)
    other_result = replace(record.result, scan_id="metadata-only", checks=())
    reopened.start(ScanRecord(record.apk, other_result), Retention.UNTIL_DELETED)
    assert reopened.delete(record.result.scan_id)
    assert [entry.scan_id for entry in reopened.list()[0]] == ["metadata-only"]
    with sqlite3.connect(path) as db:
        for table in ("checks", "findings", "reviews", "evidence"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == 0
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_policy_and_interrupted_checkpoints(tmp_path, outcome):
    record, events = outcome
    store = HistoryStore(tmp_path / "history.sqlite3")
    store.start(record, Retention.SESSION)
    assert not store.database.exists()
    running = events[0].result
    started = running.started_at - timedelta(minutes=3)
    interrupted = replace(running, started_at=started, ended_at=started)
    store.start(ScanRecord(record.apk, interrupted), Retention.UNTIL_DELETED)
    store.checkpoint(interrupted.scan_id, 0, record.result.checks[0])
    entries, _ = store.list()
    assert entries[0].status == ScanStatus.PARTIAL
    reopened = store.open(interrupted.scan_id).result
    assert reopened.findings == record.result.checks[0].findings
    assert all(check.status == CheckStatus.CANCELLED for check in reopened.checks[1:])
    assert "Only saved checks" in reopened.limitations[-1]

    expiring = replace(record.result, scan_id="expiry", checks=())
    store.start(ScanRecord(record.apk, expiring), Retention.THIRTY_DAYS)
    active = next(entry for entry in store.list()[0] if entry.scan_id == "expiry")
    assert active.expires_at == expiring.started_at + timedelta(days=30)
    with sqlite3.connect(store.database) as db:
        db.execute(
            "UPDATE scans SET expires_at = ? WHERE scan_id = 'expiry'",
            (utc_text(datetime.now(UTC) - timedelta(seconds=1)),),
        )
    assert [entry.scan_id for entry in store.list()[0]] == [interrupted.scan_id]


def test_migration_preserves_historical_versions_and_rolls_back_on_failure(
    tmp_path, outcome, monkeypatch
):
    import droidtect.storage.schema as schema

    record, _ = outcome
    store = HistoryStore(tmp_path / "history.sqlite3")
    store.start(record, Retention.UNTIL_DELETED)
    with sqlite3.connect(store.database) as db:
        db.execute("DROP INDEX scans_by_expiry")
        db.execute("ALTER TABLE scans DROP COLUMN expires_at")
        db.execute("PRAGMA user_version = 1")
    with monkeypatch.context() as patch:
        patch.setattr(
            schema, "_MIGRATIONS", (_MIGRATIONS[0], (*_MIGRATIONS[1], "INVALID SQL"))
        )
        with pytest.raises(StorageError):
            store.open(record.result.scan_id)
        with sqlite3.connect(store.database) as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 1
            assert "expires_at" not in [
                row[1] for row in db.execute("PRAGMA table_info(scans)")
            ]
    assert store.open(record.result.scan_id) == record
    with sqlite3.connect(store.database) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        db.execute("PRAGMA user_version = 99")
    with pytest.raises(StorageError, match="newer version"):
        store.delete(record.result.scan_id)


class _Markup(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags = []
        self.visible = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        assert not {"src", "href", "onerror", "srcset"}.intersection(dict(attrs))

    def handle_data(self, data):
        self.visible.append(data)


def test_offline_exports_share_selected_data_and_escape_untrusted_fields(
    tmp_path, outcome, monkeypatch
):
    record, _ = outcome
    sabotage = '<img src="https://example.invalid/image" onerror="alert(1)">'
    secret = "SyntheticToken-12345"
    check = record.result.checks[0]
    finding = check.findings[0]
    evidence = replace(
        finding.evidence[0], redacted_excerpt=f"{sabotage} password={secret}"
    )
    check = replace(
        check, findings=(replace(finding, title=sabotage, evidence=(evidence,)),)
    )
    record = ScanRecord(
        replace(record.apk, filename=sabotage),
        replace(record.result, checks=(check, *record.result.checks[1:])),
    )
    store = HistoryStore(tmp_path / "history.sqlite3")

    def no_network(*args, **kwargs):
        raise AssertionError("network used by local storage or reporting")

    monkeypatch.setattr(socket, "connect", no_network)
    monkeypatch.setattr(socket, "connect_ex", no_network)
    store.start(record, Retention.UNTIL_DELETED)
    assert secret.encode() not in store.database.read_bytes()
    reopened = store.open(record.result.scan_id)
    assert (
        reopened.result.findings[0]
        .evidence[0]
        .redacted_excerpt.endswith("password=[REDACTED]")
    )
    ids = frozenset((finding.finding_id,))
    json_path = export_report(
        record, ReportRequest(ReportFormat.JSON, tmp_path / "scan.json", ids, True)
    )
    html_path = export_report(
        reopened, ReportRequest(ReportFormat.HTML, tmp_path / "scan.html", ids, True)
    )
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["schema_version"] == 1
    assert report["input"]["filename"] == sabotage
    assert report["selection"]["finding_count"] == 1
    assert report["selection"]["scan_finding_count"] == 3
    assert report["selection"]["evidence"] == "redacted"
    assert len(report["checks"]) == 6
    assert [item["finding_id"] for item in report["findings"]] == [finding.finding_id]
    markup = _Markup()
    markup.feed(html_path.read_text(encoding="utf-8"))
    assert not {"script", "img", "iframe", "link"}.intersection(markup.tags)
    assert finding.finding_id in markup.visible and sabotage in markup.visible
    assert secret not in json_path.read_text(
        encoding="utf-8"
    ) and secret not in "".join(markup.visible)

    without_evidence = export_report(
        record, ReportRequest(ReportFormat.JSON, tmp_path / "summary.json", ids)
    )
    summary = json.loads(without_evidence.read_text(encoding="utf-8"))
    assert "evidence" not in summary["findings"][0]
    assert all("observations" not in item for item in summary["checks"])


def test_failed_export_cleans_temp_and_preserves_existing_file(
    tmp_path, outcome, monkeypatch
):
    record, _ = outcome
    destination = tmp_path / "report.html"
    destination.write_text("existing report", encoding="utf-8")

    def fail_replace(*args):
        raise PermissionError("private filesystem error")

    monkeypatch.setattr("droidtect.reports.export.replace", fail_replace)
    with pytest.raises(ReportError, match="could not be saved"):
        export_report(
            record, ReportRequest(ReportFormat.HTML, destination, frozenset())
        )
    assert destination.read_text(encoding="utf-8") == "existing report"
    assert list(tmp_path.glob(".droidtect-*.tmp")) == []
    with pytest.raises(ReportError, match="no longer available"):
        export_report(
            record,
            ReportRequest(ReportFormat.HTML, destination, frozenset({"wrong id"})),
        )
