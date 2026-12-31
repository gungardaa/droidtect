from collections import Counter

from PySide6.QtCore import QModelIndex, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from droidtect.domain.history import ApkIdentity
from droidtect.domain.scan import (
    CheckResult,
    CheckStatus,
    ScanResult,
    ScanStatus,
    Severity,
)
from droidtect.ui.charts import count_chart
from droidtect.ui.theme import COVERAGE_COLORS, SCAN_STYLES, SEVERITY_COLORS
from droidtect.ui.widgets import (
    ElidedLabel,
    TextTableModel,
    evidence_view,
    page_heading,
    read_only_value,
    scroll_page,
    set_property,
    surface,
    text_label,
    wrapping_label,
)

COVERAGE_ORDER = (
    CheckStatus.PASSED,
    CheckStatus.FINDING_REPORTED,
    CheckStatus.UNSUPPORTED,
    CheckStatus.FAILED,
    CheckStatus.CANCELLED,
    CheckStatus.NOT_APPLICABLE,
)


def _check_text(check: CheckResult) -> str:
    lines = [f"{check.rule_id} v{check.rule_version} · {check.status}", check.reason]
    evidence = (
        tuple(item for finding in check.findings for item in finding.evidence)
        + check.observations
    )
    for item in evidence:
        lines.extend(("", item.location, item.redacted_excerpt))
        if item.observation != check.reason:
            lines.append(item.observation)
    if check.findings:
        lines.extend(("", "Remediation", check.rule.remediation))
    lines.extend(
        (
            "",
            "Scope",
            check.rule.applicability,
            "",
            "Limitations",
            check.rule.limitations,
        )
    )
    if check.rule.references:
        lines.extend(("", "References"))
        lines.extend(
            f"{reference.label} · {reference.url}"
            for reference in check.rule.references
        )
    return "\n".join(lines)


class ScanOverview(QWidget):
    findings_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("overviewPage")
        self._layout = QVBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(16)
        findings = QPushButton("View &findings")
        findings.setObjectName("openFindings")
        findings.clicked.connect(self.findings_requested)
        self._layout.addLayout(page_heading("Overview", findings))
        self._storage = wrapping_label()
        self._storage.setObjectName("resultStorageNotice")
        self._storage.hide()
        self._layout.addWidget(self._storage)
        self._content: QWidget | None = None

    def clear(self) -> None:
        if self._content is not None:
            self._layout.removeWidget(self._content)
            self._content.setParent(None)
            self._content.deleteLater()
            self._content = None

    def set_storage_notice(self, message: str, *, error: bool = False) -> None:
        self._storage.setText(message)
        self._storage.setVisible(bool(message))
        set_property(self._storage, "state", "error" if error else "normal")

    def show_result(self, apk: ApkIdentity, result: ScanResult) -> None:
        self.clear()
        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(0, 0, 3, 0)
        layout.setSpacing(12)
        counts = Counter(check.status for check in result.checks)
        layout.addWidget(self._identity(apk, result))

        if result.status != ScanStatus.COMPLETED:
            notices = {
                ScanStatus.PARTIAL: "Some checks could not finish or were outside their supported scope. Review their coverage below.",
                ScanStatus.FAILED: "The selected scan did not complete. Review the check coverage below.",
                ScanStatus.CANCELLED: "The scan was stopped. Coverage shows which checks ran and which were cancelled.",
            }
            message = wrapping_label(notices[result.status])
            message.setObjectName("coverageNotice")
            message.setProperty("state", SCAN_STYLES[result.status])
            layout.addWidget(message)

        severity_counts = Counter(finding.severity for finding in result.findings)
        charts = QHBoxLayout()
        charts.setSpacing(12)
        charts.addWidget(
            count_chart(
                "Findings by severity",
                [
                    (str(level), severity_counts[level], SEVERITY_COLORS[level])
                    for level in Severity
                ],
                scale=max(severity_counts.values(), default=0),
                unit="finding",
                name="severityChart",
            ),
            1,
        )
        charts.addWidget(
            count_chart(
                "Check coverage",
                [
                    (
                        "With findings"
                        if status == CheckStatus.FINDING_REPORTED
                        else str(status),
                        counts[status],
                        COVERAGE_COLORS[status],
                    )
                    for status in COVERAGE_ORDER
                ],
                scale=len(result.checks),
                unit="check",
                name="coverageChart",
            ),
            1,
        )
        layout.addLayout(charts)
        layout.addWidget(self._coverage(result))
        for limitation in result.limitations:
            layout.addWidget(wrapping_label(limitation))
        layout.addStretch()
        self._content = scroll_page(body)
        self._layout.addWidget(self._content, 1)

    def _identity(self, apk: ApkIdentity, result: ScanResult) -> QWidget:
        card, layout = surface()
        heading = QHBoxLayout()
        filename = ElidedLabel("identity")
        filename.set_value(apk.filename)
        heading.addWidget(filename, 1)
        badge = text_label(str(result.status), "badge")
        badge.setObjectName("resultStatus")
        badge.setProperty("state", SCAN_STYLES[result.status])
        heading.addWidget(badge)
        layout.addLayout(heading)
        identity = ElidedLabel("supporting")
        identity.set_value(
            f"{apk.package_name or 'Unknown package'} · Version {apk.version}"
        )
        layout.addWidget(identity)
        finished = result.ended_at.astimezone().strftime("%d %b %Y, %H:%M local")
        layout.addWidget(
            wrapping_label(
                f"{result.profile.title} · Rules v{result.rule_set_version} · {finished}"
            )
        )
        digest = QHBoxLayout()
        digest.addWidget(text_label("SHA-256", "supporting"))
        digest.addWidget(
            read_only_value("Scan SHA-256", result.apk_sha256, monospace=True), 1
        )
        layout.addLayout(digest)
        return card

    def _coverage(self, result: ScanResult) -> QWidget:
        card, layout = surface()
        layout.addWidget(text_label("Checks and evidence", "section-title"))
        table = QTableView()
        table.setObjectName("checkCoverage")
        table.setAccessibleName("Check coverage and rule versions")
        table.setModel(
            TextTableModel(
                ("Rule version", "Check", "Coverage"),
                [
                    (
                        f"{check.rule_id} v{check.rule_version}",
                        check.rule.title,
                        str(check.status),
                    )
                    for check in result.checks
                ],
                table,
            )
        )
        table.setSelectionBehavior(QAbstractItemView.SelectRows)
        table.setSelectionMode(QAbstractItemView.SingleSelection)
        table.setAlternatingRowColors(True)
        table.verticalHeader().hide()
        table.verticalHeader().setDefaultSectionSize(28)
        table.horizontalHeader().setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        rows = min(8, len(result.checks))
        table.setFixedHeight(
            table.horizontalHeader().sizeHint().height()
            + rows * 28
            + 2 * table.frameWidth()
        )
        layout.addWidget(table)
        evidence = evidence_view("Selected check evidence", monospace=False)
        evidence.setObjectName("checkEvidence")
        evidence.setMinimumHeight(112)
        evidence.setMaximumHeight(148)
        layout.addWidget(evidence)

        def update(current: QModelIndex) -> None:
            evidence.setPlainText(
                _check_text(result.checks[current.row()]) if current.isValid() else ""
            )

        table.selectionModel().currentChanged.connect(update)
        first = next(
            (
                row
                for row, check in enumerate(result.checks)
                if check.status in (CheckStatus.UNSUPPORTED, CheckStatus.FAILED)
            ),
            0,
        )
        table.setCurrentIndex(table.model().index(first, 0))
        return card
