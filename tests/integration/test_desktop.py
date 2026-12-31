import sys
from dataclasses import replace
from threading import Event
from time import monotonic, sleep
from unittest.mock import Mock

import pytest
from apk_fixture import manifest_bytes, review_manifest, write_apk
from PySide6.QtCore import Qt, QTimer
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableView,
    QWidget,
)

from droidtect import APP_NAME
from droidtect.app.apk_job import ApkJob
from droidtect.app.apk_service import inspect_apk
from droidtect.app.startup import main
from droidtect.domain.apk import ApkErrorCode, ApkInspectionError
from droidtect.domain.scan import ScanContext
from droidtect.engine.rules.registry import BUILTIN_REGISTRY, RuleRegistry
from droidtect.engine.static_scan import run_static_scan
from droidtect.ui.apk_details import ApkDetails
from droidtect.ui.findings import FindingsPage
from droidtect.ui.main_window import MainWindow


@pytest.mark.parametrize(("width", "height"), [(1280, 800), (1000, 640)])
def test_home_shows_the_import_state_at_supported_sizes(qt_app, width, height):
    window = MainWindow()
    window.resize(width, height)
    window.show()
    try:
        qt_app.processEvents()
        panel = window.findChild(QFrame, "importPanel")
        labels = {
            label.text(): label for label in window.findChildren(QLabel) if label.text()
        }

        assert window.windowTitle() == APP_NAME
        assert (window.width(), window.height()) == (width, height)
        assert window.findChild(QPushButton, "nav-home").isChecked()
        assert not window.findChild(QPushButton, "nav-setup").isVisible()
        assert labels["Home"].isVisible()
        assert panel.accessibleName() == "APK import"
        for text in (
            "No APK selected",
            "Choose a local APK to begin a review.",
        ):
            label = labels[text]
            assert label.isVisible()
            assert panel.contentsRect().contains(label.geometry())
            assert label.height() >= label.heightForWidth(label.width())

        assert window.findChild(QPushButton, "importButton").isEnabled()
    finally:
        window.close()


def test_startup_runs_the_event_loop_and_shows_the_window(qt_app, monkeypatch):
    monkeypatch.setattr("PySide6.QtWidgets.QApplication", lambda argv: qt_app)
    shown_windows = []

    def verify_window() -> None:
        shown_windows.extend(
            window.windowTitle()
            for window in qt_app.topLevelWidgets()
            if isinstance(window, MainWindow) and window.isVisible()
        )
        qt_app.closeAllWindows()
        qt_app.quit()

    QTimer.singleShot(0, verify_window)
    assert main() == 0
    assert shown_windows == [APP_NAME]


def test_startup_reports_missing_qt(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "PySide6.QtWidgets", None)

    assert main() == 1
    assert "uv sync --locked" in capsys.readouterr().err


def test_startup_failure_shows_a_safe_message(qt_app, monkeypatch, capsys):
    monkeypatch.setattr("PySide6.QtWidgets.QApplication", lambda argv: qt_app)
    failure = Mock(side_effect=RuntimeError("private path C:/Users/example"))
    critical = Mock()
    monkeypatch.setattr("droidtect.ui.main_window.MainWindow", failure)
    monkeypatch.setattr(QMessageBox, "critical", critical)

    assert main() == 1
    error = capsys.readouterr().err.strip()
    assert "Restart the application" in error
    assert "C:/Users/example" not in error
    critical.assert_called_once_with(None, APP_NAME, error)


def _wait_for(condition, timeout: float = 12) -> None:
    deadline = monotonic() + timeout
    while not condition() and monotonic() < deadline:
        QTest.qWait(20)
    assert condition()


def _visible_label(window, text: str) -> bool:
    return any(
        label.text() == text and label.isVisible()
        for label in window.findChildren(QLabel)
    )


def test_keyboard_import_runs_worker_and_shows_details(qt_app, monkeypatch, tmp_path):
    archive_path = "assets/" + "long/" * 60 + "<b>example</b>.txt"
    path = write_apk(
        tmp_path / ("long-" * 20 + "example.apk"),
        manifest_bytes(sparse=True, label="@7F010001"),
        entries=[(archive_path, b"data")],
    )
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *args: (str(path), ""))
    window = MainWindow()
    window.resize(1000, 640)
    window.show()
    try:
        button = window.findChild(QPushButton, "importButton")
        button.setFocus()
        QTest.keyClick(button, Qt.Key_Space)
        assert _visible_label(window, "Inspecting APK")
        assert not button.isEnabled()

        loading_ticks = []
        QTimer.singleShot(
            0, lambda: loading_ticks.append(_visible_label(window, "Inspecting APK"))
        )
        _wait_for(lambda: _visible_label(window, "APK metadata loaded"))
        assert loading_ticks == [True]
        assert window.findChild(QPushButton, "nav-setup").isChecked()
        QTest.keyClick(window.findChild(QPushButton, "nav-apk"), Qt.Key_Space)
        details = window.findChild(ApkDetails)
        assert details.isVisible()
        fields = {
            field.accessibleName(): field.text()
            for field in details.findChildren(QLineEdit)
        }
        assert fields["Package"] == "com.example.droidtectfixture"
        assert fields["File name"] == path.name
        assert fields["App label"] == fields["Target SDK"] == "Unknown"
        assert len(fields["SHA-256"]) == 64
        details.setCurrentIndex(3)
        files = details.currentWidget()
        table = files.findChild(QTableView)
        table.setCurrentIndex(table.model().index(1, 0))
        assert files.findChild(QLineEdit).text() == archive_path
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def test_invalid_import_can_be_retried(qt_app, monkeypatch, tmp_path, synthetic_apk):
    invalid = tmp_path / "broken.apk"
    invalid.write_bytes(b"invalid")
    selections = iter([str(invalid), str(synthetic_apk)])
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *args: (next(selections), "")
    )
    window = MainWindow()
    window.show()
    try:
        button = window.findChild(QPushButton, "importButton")
        button.click()
        _wait_for(lambda: _visible_label(window, "APK import failed"))
        assert _visible_label(window, "This file is not an APK archive.")
        assert button.isEnabled()
        button.click()
        _wait_for(button.isEnabled)
        assert _visible_label(window, "APK metadata loaded"), [
            label.text() for label in window.findChildren(QLabel) if label.isVisible()
        ]
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def test_cancel_import_restores_usable_workspace(qt_app, monkeypatch, synthetic_apk):
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *args: (str(synthetic_apk), "")
    )
    window = MainWindow()
    window.show()
    try:
        button = window.findChild(QPushButton, "importButton")
        button.click()
        cancel = next(
            button
            for button in window.findChildren(QPushButton)
            if button.text() == "Cancel import"
        )
        assert cancel.isVisible()
        QTest.keyClick(cancel, Qt.Key_Space)
        _wait_for(lambda: _visible_label(window, "Import cancelled"))
        assert button.isEnabled()
        assert window.findChild(ApkDetails) is None
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def test_worker_deadline_stops_import(qt_app, synthetic_apk):
    job = ApkJob(timeout_ms=1)
    failed = []
    job.failed.connect(failed.append)
    job.start(str(synthetic_apk))
    _wait_for(lambda: bool(failed))
    assert not job.running
    assert failed[0].code == ApkErrorCode.TOOL_TIMEOUT


@pytest.mark.parametrize(("width", "height"), [(1000, 640), (1280, 800)])
def test_scan_overview_shows_actual_counts_coverage_and_evidence(
    qt_app, monkeypatch, review_apk, width, height
):
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *args: (str(review_apk), "")
    )
    window = MainWindow()
    window.resize(width, height)
    window.show()
    try:
        import_button = window.findChild(QPushButton, "importButton")
        import_button.click()
        _wait_for(lambda: _visible_label(window, "APK metadata loaded"))
        run = window.findChild(QPushButton, "startScan")
        assert (
            run.isVisible()
            and not window.findChild(QPushButton, "nav-overview").isVisible()
        )

        run.setFocus()
        QTest.keyClick(run, Qt.Key_Space)
        assert not import_button.isEnabled()
        _wait_for(lambda: _visible_label(window, "Static scan · Completed"))
        assert import_button.isEnabled()
        assert window.findChild(QPushButton, "nav-overview").isChecked()
        table = window.findChild(QTableView, "checkCoverage")
        evidence = window.findChild(QPlainTextEdit, "checkEvidence")
        assert table.model().rowCount() == 6
        assert table.model().index(0, 0).data() == "DT-MAN-001 v1.0.0"
        assert table.model().index(0, 2).data() == "Finding reported"
        assert 'android:debuggable="true"' in evidence.toPlainText()
        severity = window.findChild(QWidget, "severityChart")
        coverage = window.findChild(QWidget, "coverageChart")
        assert {label.accessibleName() for label in severity.findChildren(QLabel)} >= {
            "Critical: 0",
            "High: 0",
            "Medium: 2",
            "Low: 1",
            "Informational: 0",
        }
        assert {label.accessibleName() for label in coverage.findChildren(QLabel)} >= {
            "Passed: 3",
            "With findings: 3",
            "Failed: 0",
            "Unsupported: 0",
            "Cancelled: 0",
            "Not applicable: 0",
        }
        table.setCurrentIndex(table.model().index(2, 0))
        assert "Explicitly exported activity" in evidence.toPlainText()
        assert "PRIVATE_SCOPE" not in evidence.toPlainText()
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


@pytest.mark.parametrize("close_window", [False, True])
def test_static_checks_can_stop_while_the_desktop_processes_events(
    qt_app, monkeypatch, review_apk, close_window
):
    profile, rules = BUILTIN_REGISTRY.resolve("standard")
    running = Event()

    def controlled_check(context, control):
        running.set()
        while True:
            control.checkpoint()
            sleep(0.005)

    registry = RuleRegistry(
        (rules[0], replace(rules[1], evaluate=controlled_check), *rules[2:]), (profile,)
    )

    def controlled_scan(context, request, **options):
        return run_static_scan(context, request, registry=registry, **options)

    monkeypatch.setattr("droidtect.app.scan_job.run_static_scan", controlled_scan)
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *args: (str(review_apk), "")
    )
    window = MainWindow()
    window.show()
    try:
        window.findChild(QPushButton, "importButton").click()
        _wait_for(lambda: _visible_label(window, "APK metadata loaded"))
        window.findChild(QPushButton, "startScan").click()
        _wait_for(running.is_set)
        _wait_for(
            lambda: _visible_label(window, "Backup policy · 1 of 6 checks evaluated")
        )
        ticks = []
        QTimer.singleShot(
            0,
            lambda: ticks.append(
                not window.findChild(QPushButton, "importButton").isEnabled()
            ),
        )
        _wait_for(lambda: bool(ticks))
        assert ticks == [True]

        if close_window:
            window.close()
            _wait_for(lambda: not window.isVisible())
        else:
            window.findChild(QPushButton, "nav-apk").click()
            assert window.findChild(ApkDetails).isVisible()
            cancel = window.findChild(QPushButton, "cancelScan")
            QTest.keyClick(cancel, Qt.Key_Space)
            _wait_for(lambda: _visible_label(window, "Static scan · Cancelled"))
            assert window.findChild(ApkDetails).isVisible()
            window.findChild(QPushButton, "nav-overview").click()
            table = window.findChild(QTableView, "checkCoverage")
            assert table.model().rowCount() == 6
            assert table.model().index(0, 2).data() == "Finding reported"
            assert all(
                table.model().index(row, 2).data() == "Cancelled" for row in range(1, 6)
            )
            assert window.findChild(QPushButton, "importButton").isEnabled()
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def _open_apk(window, monkeypatch, path):
    monkeypatch.setattr(QFileDialog, "getOpenFileName", lambda *args: (str(path), ""))
    window.findChild(QPushButton, "importButton").click()
    _wait_for(lambda: _visible_label(window, "APK metadata loaded"))


def _choose_profile(window, profile_id):
    profile = window.findChild(QComboBox, "scanProfile")
    profile.setCurrentIndex(profile.findData(profile_id))


def test_findings_can_be_searched_filtered_sorted_and_opened_by_keyboard(
    qt_app, monkeypatch, review_apk
):
    window = MainWindow()
    window.resize(1000, 640)
    window.show()
    try:
        _open_apk(window, monkeypatch, review_apk)
        window.findChild(QPushButton, "startScan").click()
        _wait_for(lambda: _visible_label(window, "Static scan · Completed"))
        window.findChild(QPushButton, "openFindings").click()
        table = window.findChild(QTableView, "findingsTable")
        search = window.findChild(QLineEdit, "findingSearch")
        severity = window.findChild(QComboBox, "filterSeverity")
        category = window.findChild(QComboBox, "filterCategory")
        confidence = window.findChild(QComboBox, "filterConfidence")

        assert _visible_label(window, "3 of 3 findings · Completed scan")
        assert table.model().index(0, 1).data() == "Medium"
        assert table.model().index(0, 2).data() == "High"
        assert table.model().index(0, 4).data() == "Static"
        assert table.model().index(0, 5).data() == "Unreviewed"
        search.setFocus()
        QTest.keyClicks(search, "DEBUGGABLE")
        assert table.model().rowCount() == 1
        assert _visible_label(window, "1 of 3 findings · Completed scan")
        severity.setCurrentIndex(severity.findData("Low"))
        assert _visible_label(window, "No findings match these filters")
        assert not table.isVisible()
        window.findChild(QPushButton, "resetFindingFilters").click()
        assert _visible_label(window, "3 of 3 findings · Completed scan")
        category.setCurrentIndex(category.findData("Network configuration"))
        assert table.model().index(0, 3).data() == "DT-NET-001"
        confidence.setCurrentIndex(confidence.findData("Low"))
        assert table.model().rowCount() == 0
        window.findChild(QPushButton, "resetFindingFilters").click()

        table.sortByColumn(1, Qt.DescendingOrder)
        assert table.model().index(0, 0).data() == "Backup policy"
        table.setCurrentIndex(table.model().index(0, 0))
        button = window.findChild(QPushButton, "openEvidence")
        button.setFocus()
        QTest.keyClick(button, Qt.Key_Space)
        assert _visible_label(window, "Backup policy")
        evidence = window.findChild(QPlainTextEdit, "findingEvidence")
        assert evidence.isReadOnly()
        assert 'android:allowBackup="true"' in evidence.toPlainText()
        assert _visible_label(window, "High confidence")
        assert _visible_label(window, "Remediation")
        QTest.keyClick(window.findChild(QPushButton, "backToFindings"), Qt.Key_Space)
        assert table.isVisible() and table.currentIndex().row() == 0
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def test_unsigned_apk_shows_partial_and_manifest_rerun_has_only_selected_checks(
    qt_app, monkeypatch, tmp_path
):
    path = write_apk(tmp_path / "unsigned.apk", review_manifest())
    window = MainWindow()
    window.show()
    try:
        _open_apk(window, monkeypatch, path)
        assert _visible_label(
            window, "No supported signing records were available at import."
        )
        window.findChild(QPushButton, "startScan").click()
        _wait_for(lambda: _visible_label(window, "Static scan · Partial"))
        coverage = window.findChild(QTableView, "checkCoverage")
        assert coverage.model().rowCount() == 6
        assert coverage.model().index(5, 2).data() == "Unsupported"
        evidence = window.findChild(QPlainTextEdit, "checkEvidence")
        assert "No supported signing records" in evidence.toPlainText()
        window.findChild(QPushButton, "nav-setup").click()
        _choose_profile(window, "manifest")
        window.findChild(QPushButton, "startScan").click()
        _wait_for(lambda: _visible_label(window, "Static scan · Completed"))
        coverage = window.findChild(QTableView, "checkCoverage")
        assert coverage.model().rowCount() == 5
        assert all(
            "DT-SGN" not in coverage.model().index(row, 0).data() for row in range(5)
        )
        assert any(
            label.isVisible()
            and label.text().startswith("Manifest only · Rules v1.0.0")
            for label in window.findChildren(QLabel)
        )
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def test_completed_scan_with_no_findings_keeps_coverage_visible(
    qt_app, monkeypatch, tmp_path
):
    manifest = manifest_bytes(
        application=(
            ("debuggable", False),
            ("allowBackup", False),
            ("usesCleartextTraffic", False),
        )
    )
    path = write_apk(tmp_path / "negative.apk", manifest)
    window = MainWindow()
    window.show()
    try:
        _open_apk(window, monkeypatch, path)
        _choose_profile(window, "manifest")
        window.findChild(QPushButton, "startScan").click()
        _wait_for(lambda: _visible_label(window, "Static scan · Completed"))
        assert _visible_label(window, "0 findings")
        assert _visible_label(window, "5 checks")
        window.findChild(QPushButton, "nav-findings").click()
        assert _visible_label(window, "0 of 0 findings · Completed scan")
        assert _visible_label(window, "No findings to display")
        assert not window.findChild(QPushButton, "openEvidence").isEnabled()
        window.findChild(QPushButton, "nav-setup").click()
        _choose_profile(window, "standard")
        window.findChild(QPushButton, "startScan").click()
        _wait_for(lambda: _visible_label(window, "Static scan · Partial"))
        window.findChild(QPushButton, "nav-findings").click()
        assert _visible_label(
            window,
            "This scan has incomplete coverage. Review the check statuses in Overview.",
        )
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def test_failed_scan_has_coverage_and_can_retry(qt_app, monkeypatch, review_apk):
    profile, rules = BUILTIN_REGISTRY.resolve("standard")

    def fail(context, control):
        raise RuntimeError("private parser detail")

    registry = RuleRegistry(
        tuple(replace(rule, evaluate=fail) for rule in rules), (profile,)
    )

    def controlled_scan(context, request, **options):
        return run_static_scan(context, request, registry=registry, **options)

    monkeypatch.setattr("droidtect.app.scan_job.run_static_scan", controlled_scan)
    window = MainWindow()
    window.show()
    try:
        _open_apk(window, monkeypatch, review_apk)
        window.findChild(QPushButton, "startScan").click()
        _wait_for(lambda: _visible_label(window, "Static scan · Failed"))
        table = window.findChild(QTableView, "checkCoverage")
        assert all(table.model().index(row, 2).data() == "Failed" for row in range(6))
        assert (
            "private parser detail"
            not in window.findChild(QPlainTextEdit, "checkEvidence").toPlainText()
        )
        window.findChild(QPushButton, "nav-setup").click()
        monkeypatch.setattr("droidtect.app.scan_job.run_static_scan", run_static_scan)
        window.findChild(QPushButton, "startScan").click()
        _wait_for(lambda: _visible_label(window, "Static scan · Completed"))
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def test_missing_parser_has_actionable_home_error(qt_app, monkeypatch, synthetic_apk):
    message = "The APK parser is unavailable. Run `uv sync --locked` and try again."

    def missing(job, path):
        job.failed.emit(ApkInspectionError(ApkErrorCode.MISSING_TOOL, message))

    monkeypatch.setattr(ApkJob, "start", missing)
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", lambda *args: (str(synthetic_apk), "")
    )
    window = MainWindow()
    window.show()
    try:
        button = window.findChild(QPushButton, "importButton")
        button.click()
        assert _visible_label(window, message)
        assert _visible_label(window, "APK import failed")
        assert button.isEnabled()
        assert not window.findChild(QPushButton, "nav-overview").isVisible()
    finally:
        window.close()


def test_worker_failure_shows_retry_and_keeps_the_imported_apk(
    qt_app, monkeypatch, synthetic_apk
):
    def worker_failed(*args, **kwargs):
        raise RuntimeError("private worker diagnostic")

    monkeypatch.setattr("droidtect.app.scan_job.run_static_scan", worker_failed)
    window = MainWindow()
    window.show()
    try:
        _open_apk(window, monkeypatch, synthetic_apk)
        start = window.findChild(QPushButton, "startScan")
        start.click()
        _wait_for(lambda: _visible_label(window, "Static scan failed"))
        assert window.findChild(QPushButton, "nav-setup").isChecked()
        assert _visible_label(
            window, "Droidtect could not start or finish the static scan. Try again."
        )
        assert start.isEnabled()
        assert not window.findChild(QPushButton, "nav-overview").isVisible()
        assert window.findChild(QPushButton, "nav-apk").isVisible()
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def test_failed_replacement_keeps_previous_result_and_successful_replacement_resets_it(
    qt_app, monkeypatch, tmp_path, review_apk, synthetic_apk
):
    broken = tmp_path / "broken-replacement.apk"
    broken.write_bytes(b"invalid")
    window = MainWindow()
    window.show()
    try:
        _open_apk(window, monkeypatch, review_apk)
        window.findChild(QPushButton, "startScan").click()
        _wait_for(lambda: _visible_label(window, "Static scan · Completed"))
        monkeypatch.setattr(
            QFileDialog, "getOpenFileName", lambda *args: (str(broken), "")
        )
        window.findChild(QPushButton, "importButton").click()
        _wait_for(lambda: _visible_label(window, "APK import failed"))
        window.findChild(QPushButton, "nav-overview").click()
        assert _visible_label(window, "3 findings")
        _open_apk(window, monkeypatch, synthetic_apk)
        assert not window.findChild(QPushButton, "nav-overview").isVisible()
        assert not window.findChild(QPushButton, "nav-findings").isVisible()
        assert window.findChild(QPushButton, "nav-setup").isChecked()
    finally:
        window.close()
        _wait_for(lambda: not window.isVisible())


def test_long_evidence_and_untrusted_markup_remain_readable_and_plain(
    qt_app, review_apk
):
    result = run_static_scan(ScanContext.from_inspection(inspect_apk(review_apk)))
    check = result.checks[0]
    finding = check.findings[0]
    title = "Long synthetic finding " * 20
    location = "assets/" + "x" * 400
    excerpt = '<img src="https://example.invalid/synthetic.png">'
    evidence = replace(finding.evidence[0], location=location, redacted_excerpt=excerpt)
    altered = replace(finding, title=title, evidence=(evidence,))
    page = FindingsPage()
    page.resize(744, 500)
    page.show_result(replace(result, checks=(replace(check, findings=(altered,)),)))
    page.show()
    try:
        page.findChild(QPushButton, "openEvidence").click()
        editor = page.findChild(QPlainTextEdit, "findingEvidence")
        assert location in editor.toPlainText()
        assert excerpt in editor.toPlainText()
        assert "&lt;img" in editor.document().toHtml()
        assert page.findChild(QLabel, "findingDetailTitle").text() == title
    finally:
        page.close()
