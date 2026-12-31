from pathlib import Path

from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from droidtect.app.local_job import LocalJob
from droidtect.domain.history import ScanRecord
from droidtect.domain.redaction import redact_text
from droidtect.reports.export import ReportFormat, ReportRequest, export_report
from droidtect.ui.widgets import (
    ElidedLabel,
    page_heading,
    read_only_value,
    set_property,
    surface,
    text_label,
    wrapping_label,
)


class ReportsPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("reportsPage")
        self.job = LocalJob(self)
        self._record: ScanRecord | None = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        actions = QWidget()
        action_row = QHBoxLayout(actions)
        action_row.setContentsMargins(0, 0, 0, 0)
        self._format = QComboBox()
        self._format.setObjectName("reportFormat")
        self._format.setAccessibleName("Report format")
        self._format.addItem("HTML report", ReportFormat.HTML)
        self._format.addItem("JSON report", ReportFormat.JSON)
        self._save = QPushButton("&Export report…")
        self._save.setObjectName("exportReport")
        self._save.setProperty("role", "primary")
        self._save.clicked.connect(self._export)
        action_row.addWidget(self._format)
        action_row.addWidget(self._save)
        layout.addLayout(page_heading("Reports", actions))

        card, content = surface()
        self._identity = ElidedLabel("identity")
        content.addWidget(self._identity)
        self._context = wrapping_label()
        content.addWidget(self._context)
        self._digest = read_only_value("Report APK SHA-256", monospace=True)
        digest = QHBoxLayout()
        digest.addWidget(text_label("SHA-256", "supporting"))
        digest.addWidget(self._digest, 1)
        content.addLayout(digest)
        layout.addWidget(card)

        card, content = surface()
        header = QHBoxLayout()
        header.addWidget(text_label("Findings to include", "section-title"), 1)
        self._selected_count = text_label("", "supporting")
        self._selected_count.setObjectName("reportSelectionCount")
        header.addWidget(self._selected_count)
        self._all = QPushButton("Select all")
        self._all.clicked.connect(lambda: self._select_all(Qt.Checked))
        self._none = QPushButton("Clear selection")
        self._none.clicked.connect(lambda: self._select_all(Qt.Unchecked))
        header.addWidget(self._all)
        header.addWidget(self._none)
        content.addLayout(header)
        self._findings = QListWidget()
        self._findings.setObjectName("reportFindings")
        self._findings.setAccessibleName("Select findings for export")
        self._findings.setAlternatingRowColors(True)
        self._findings.setTextElideMode(Qt.ElideRight)
        self._findings.itemChanged.connect(self._refresh_count)
        content.addWidget(self._findings, 1)
        self._empty = wrapping_label(
            "This scan has no findings. You can export its check coverage."
        )
        content.addWidget(self._empty)
        self._evidence = QCheckBox("Include redacted evidence and check observations")
        self._evidence.setObjectName("includeReportEvidence")
        content.addWidget(self._evidence)
        content.addWidget(
            wrapping_label(
                "Every report includes scan identity, versions, check coverage and limitations. Reports may still contain sensitive metadata."
            )
        )
        layout.addWidget(card, 1)

        self._notice = wrapping_label()
        self._notice.setObjectName("reportNotice")
        self._notice.hide()
        layout.addWidget(self._notice)
        self._destination = read_only_value("Saved report path")
        self._destination.setObjectName("savedReportPath")
        self._destination.hide()
        layout.addWidget(self._destination)
        self.job.idle.connect(self._update_actions)

    def set_record(self, record: ScanRecord | None) -> None:
        self._record = record
        self._set_notice("")
        self._evidence.setChecked(False)
        with QSignalBlocker(self._findings):
            self._findings.clear()
            if record is not None:
                self._show_preview(record)
        has_findings = bool(self._findings.count())
        self._findings.setVisible(has_findings)
        self._empty.setVisible(not has_findings)
        self._all.setVisible(has_findings)
        self._none.setVisible(has_findings)
        self._refresh_count()
        self._update_actions()

    def _show_preview(self, record: ScanRecord) -> None:
        apk, result = record.apk, record.result
        self._identity.set_value(redact_text(apk.package_name or apk.filename))
        self._context.setText(
            redact_text(
                f"Version {apk.version} · {result.profile.title} · {result.status} · {len(result.checks)} checks"
            )
        )
        self._digest.setText(apk.sha256)
        self._digest.setCursorPosition(0)
        for finding in result.findings:
            label = redact_text(
                f"{finding.severity} · {finding.title} · {finding.rule_id}"
            )
            item = QListWidgetItem(label, self._findings)
            item.setData(Qt.UserRole, finding.finding_id)
            item.setCheckState(Qt.Checked)

    def _selected_ids(self) -> frozenset[str]:
        return frozenset(
            item.data(Qt.UserRole)
            for item in self._items()
            if item.checkState() == Qt.Checked
        )

    def _items(self):
        return (self._findings.item(index) for index in range(self._findings.count()))

    def _select_all(self, state: Qt.CheckState) -> None:
        with QSignalBlocker(self._findings):
            for item in self._items():
                item.setCheckState(state)
        self._refresh_count()

    def _refresh_count(self) -> None:
        self._selected_count.setText(
            f"{len(self._selected_ids())} of {self._findings.count()} selected"
        )

    def _export(self) -> None:
        if self._record is None or self.job.running:
            return
        record = self._record
        format = ReportFormat(self._format.currentData())
        suffix = f".{format.value}"
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export local report",
            f"droidtect-{record.result.scan_id[:8]}{suffix}",
            f"{format.value.upper()} report (*{suffix})",
        )
        if not path:
            return
        destination = Path(path)
        if not destination.suffix:
            destination = destination.with_suffix(suffix)
            if (
                destination.exists()
                and QMessageBox.question(
                    self,
                    "Replace report?",
                    "A report with the selected name and extension already exists. Replace it?",
                    QMessageBox.Yes | QMessageBox.No,
                    QMessageBox.No,
                )
                != QMessageBox.Yes
            ):
                return
        request = ReportRequest(
            format, destination, self._selected_ids(), self._evidence.isChecked()
        )
        self._set_notice("Saving report…")
        self.job.start(
            lambda: export_report(record, request), self._saved, self._failed
        )
        self._update_actions()

    def _update_actions(self) -> None:
        enabled = self._record is not None and not self.job.running
        for widget in (
            self._format,
            self._save,
            self._findings,
            self._all,
            self._none,
            self._evidence,
        ):
            widget.setEnabled(enabled)

    def _saved(self, path: Path) -> None:
        self._set_notice("Report saved.")
        self._destination.setText(str(path))
        self._destination.setCursorPosition(0)
        self._destination.show()

    def _failed(self, message: str) -> None:
        self._set_notice(message, error=True)

    def _set_notice(self, text: str, *, error: bool = False) -> None:
        self._notice.setText(text)
        self._notice.setVisible(bool(text))
        self._destination.hide()
        set_property(self._notice, "state", "error" if error else "normal")
