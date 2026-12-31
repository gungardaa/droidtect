from dataclasses import dataclass

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from droidtect.domain.scan import (
    CheckResult,
    Confidence,
    Finding,
    ScanResult,
    ScanStatus,
    Severity,
)
from droidtect.ui.theme import SEVERITY_STYLES
from droidtect.ui.widgets import (
    evidence_view,
    page_heading,
    read_only_value,
    scroll_page,
    surface,
    text_label,
    wrapping_label,
)

_HEADERS = ("Finding", "Severity", "Confidence", "Rule", "Source", "Review")
_SEVERITY_ORDER = {level: index for index, level in enumerate(Severity)}
_CONFIDENCE_ORDER = {level: index for index, level in enumerate(Confidence)}


@dataclass(frozen=True, slots=True)
class _Row:
    finding: Finding
    check: CheckResult

    @property
    def fields(self) -> dict[str, str]:
        return {
            "severity": str(self.finding.severity),
            "confidence": str(self.finding.confidence),
            "category": self.finding.category,
            "source": self.finding.source.capitalize(),
            "coverage": str(self.check.status),
            "review": str(self.finding.review_status),
        }

    def matches(self, query: str, filters: dict[str, str]) -> bool:
        fields = self.fields
        if any(fields[key] != value for key, value in filters.items()):
            return False
        finding = self.finding
        haystack = " ".join(
            (
                finding.title,
                finding.rule_id,
                finding.category,
                finding.description,
                *(item.location for item in finding.evidence),
                *(item.redacted_excerpt for item in finding.evidence),
            )
        ).casefold()
        return all(term in haystack for term in query.split())


class _FindingsModel(QAbstractTableModel):
    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.rows: tuple[_Row, ...] = ()

    def set_result(self, result: ScanResult | None) -> None:
        self.beginResetModel()
        self.rows = (
            tuple(
                _Row(finding, check)
                for check in result.checks
                for finding in check.findings
            )
            if result
            else ()
        )
        self.endResetModel()

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(_HEADERS)

    def headerData(
        self, section: int, orientation: Qt.Orientation, role: int = Qt.DisplayRole
    ) -> str | None:
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return _HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole) -> str | int | None:
        if not index.isValid():
            return None
        finding = self.rows[index.row()].finding
        column = index.column()
        values = (
            finding.title,
            str(finding.severity),
            str(finding.confidence),
            finding.rule_id,
            finding.source.capitalize(),
            str(finding.review_status),
        )
        if role == Qt.DisplayRole:
            return values[column]
        if role == Qt.UserRole:
            if column == 1:
                return _SEVERITY_ORDER[finding.severity]
            if column == 2:
                return _CONFIDENCE_ORDER[finding.confidence]
            return values[column].casefold()
        return None


class _FindingsProxy(QSortFilterProxyModel):
    def __init__(self, model: _FindingsModel, parent: QWidget) -> None:
        super().__init__(parent)
        self._model = model
        self._query = ""
        self._filters: dict[str, str] = {}
        self.setSourceModel(model)
        self.setSortRole(Qt.UserRole)

    def apply(self, text: str, filters: dict[str, str]) -> None:
        self.beginFilterChange()
        self._query = text.casefold().strip()
        self._filters = filters
        self.endFilterChange(QSortFilterProxyModel.Direction.Rows)

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        return self._model.rows[source_row].matches(self._query, self._filters)


class FindingsPage(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("findingsPage")
        self._result: ScanResult | None = None
        self._detail: QWidget | None = None
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self._pages = QStackedWidget()
        outer.addWidget(self._pages)

        self._list = QWidget()
        layout = QVBoxLayout(self._list)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        self._open = QPushButton("Open &evidence")
        self._open.setObjectName("openEvidence")
        self._open.setProperty("role", "primary")
        self._open.clicked.connect(self._open_current)
        layout.addLayout(page_heading("Findings", self._open))

        bar = QHBoxLayout()
        self._search = QLineEdit()
        self._search.setObjectName("findingSearch")
        self._search.setAccessibleName("Search findings")
        self._search.setPlaceholderText("Search findings by title, rule or evidence…")
        self._search.setProperty("role", "search")
        self._search.setClearButtonEnabled(True)
        self._search.textChanged.connect(self._apply_filters)
        bar.addWidget(self._search, 1)
        self._reset = QPushButton("Reset filters")
        self._reset.setObjectName("resetFindingFilters")
        self._reset.clicked.connect(self._reset_filters)
        bar.addWidget(self._reset)
        layout.addLayout(bar)

        self._filters = {
            "severity": self._filter("Severity", tuple(map(str, Severity))),
            "confidence": self._filter("Confidence", tuple(map(str, Confidence))),
            "category": self._filter("Category"),
            "source": self._filter("Source"),
            "coverage": self._filter("Coverage"),
            "review": self._filter("Review"),
        }
        self._more_filters = QWidget()
        main_filters = QHBoxLayout()
        extra_filters = QHBoxLayout(self._more_filters)
        extra_filters.setContentsMargins(0, 0, 0, 0)
        for key, combo in self._filters.items():
            combo.currentIndexChanged.connect(self._apply_filters)
            line = (
                main_filters
                if key in ("severity", "confidence", "category")
                else extra_filters
            )
            line.addWidget(combo)
        main_filters.addStretch()
        extra_filters.addStretch()
        layout.addLayout(main_filters)
        layout.addWidget(self._more_filters)

        self._count = wrapping_label()
        self._count.setObjectName("findingCount")
        layout.addWidget(self._count)
        self._results_panel = QStackedWidget()
        self._table = QTableView()
        self._table.setObjectName("findingsTable")
        self._table.setAccessibleName("Findings table")
        self._model = _FindingsModel(self)
        self._proxy = _FindingsProxy(self._model, self)
        self._table.setModel(self._proxy)
        self._table.setSortingEnabled(True)
        self._table.sortByColumn(1, Qt.AscendingOrder)
        self._table.setSelectionMode(QAbstractItemView.SingleSelection)
        self._table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self._table.setAlternatingRowColors(True)
        self._table.verticalHeader().hide()
        self._table.verticalHeader().setDefaultSectionSize(32)
        self._table.horizontalHeader().setDefaultAlignment(
            Qt.AlignLeft | Qt.AlignVCenter
        )
        self._table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeToContents
        )
        self._table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self._table.activated.connect(self._open_row)
        self._table.selectionModel().currentChanged.connect(self._update_action)
        self._results_panel.addWidget(self._table)

        empty, empty_layout = surface()
        self._empty_title = text_label("", "section-title")
        self._empty_title.setAlignment(Qt.AlignCenter)
        self._empty_reason = wrapping_label()
        self._empty_reason.setAlignment(Qt.AlignCenter)
        empty_layout.addStretch(1)
        empty_layout.addWidget(self._empty_title)
        empty_layout.addWidget(self._empty_reason)
        empty_layout.addStretch(1)
        self._results_panel.addWidget(empty)
        layout.addWidget(self._results_panel, 1)
        self._pages.addWidget(self._list)
        search_key = QShortcut(
            QKeySequence.Find, self._list, activated=self._search.setFocus
        )
        search_key.setContext(Qt.WidgetWithChildrenShortcut)
        self.show_result(None)

    @staticmethod
    def _filter(label: str, choices: tuple[str, ...] = ()) -> QComboBox:
        combo = QComboBox()
        combo.setObjectName(f"filter{label}")
        combo.setAccessibleName(f"Filter by {label.lower()}")
        combo.addItem(f"{label}: Any", None)
        for choice in choices:
            combo.addItem(f"{label}: {choice}", choice)
        return combo

    def show_result(self, result: ScanResult | None) -> None:
        self.show_list()
        self._result = result
        self._model.set_result(result)
        for key in ("category", "source", "coverage", "review"):
            combo = self._filters[key]
            label = key.capitalize()
            combo.blockSignals(True)
            combo.clear()
            combo.addItem(f"{label}: Any", None)
            values = sorted({row.fields[key] for row in self._model.rows})
            for value in values:
                combo.addItem(f"{label}: {value}", value)
            combo.blockSignals(False)
            combo.setVisible(key == "category" or len(values) > 1)
        self._more_filters.setVisible(
            any(
                not self._filters[key].isHidden()
                for key in ("source", "coverage", "review")
            )
        )
        self._table.sortByColumn(1, Qt.AscendingOrder)
        self._reset_filters()

    def show_list(self) -> None:
        self._pages.setCurrentWidget(self._list)
        if self._detail is not None:
            self._pages.removeWidget(self._detail)
            self._detail.setParent(None)
            self._detail.deleteLater()
            self._detail = None

    def _reset_filters(self) -> None:
        self._search.blockSignals(True)
        self._search.clear()
        self._search.blockSignals(False)
        for combo in self._filters.values():
            combo.blockSignals(True)
            combo.setCurrentIndex(0)
            combo.blockSignals(False)
        self._apply_filters()

    def _apply_filters(self) -> None:
        filters = {
            key: combo.currentData()
            for key, combo in self._filters.items()
            if combo.currentData() is not None
        }
        self._proxy.apply(self._search.text(), filters)
        active = bool(self._search.text().strip() or filters)
        self._reset.setEnabled(active)
        total = self._model.rowCount()
        shown = self._proxy.rowCount()
        status = f" · {self._result.status} scan" if self._result else ""
        self._count.setText(f"{shown} of {total} findings{status}")
        self._results_panel.setCurrentIndex(0 if shown else 1)
        if shown and not self._table.currentIndex().isValid():
            self._table.setCurrentIndex(self._proxy.index(0, 0))
        elif not shown:
            self._table.clearSelection()
            self._empty_title.setText(
                "No findings match these filters" if total else "No findings to display"
            )
            if total:
                reason = "Reset filters or change your search to see more findings."
            elif self._result and self._result.status != ScanStatus.COMPLETED:
                reason = "This scan has incomplete coverage. Review the check statuses in Overview."
            else:
                reason = (
                    "Review Overview for the scope and results of the selected checks."
                )
            self._empty_reason.setText(reason)
        self._update_action()

    def _update_action(self) -> None:
        self._open.setEnabled(
            self._proxy.rowCount() > 0 and self._table.currentIndex().isValid()
        )

    def _open_current(self) -> None:
        self._open_row(self._table.currentIndex())

    def _open_row(self, index: QModelIndex) -> None:
        source = self._proxy.mapToSource(index)
        if not source.isValid():
            return
        self._detail = self._build_detail(self._model.rows[source.row()])
        self._pages.addWidget(self._detail)
        self._pages.setCurrentWidget(self._detail)
        self._detail.findChild(QPushButton, "backToFindings").setFocus()

    def _return_to_list(self) -> None:
        self.show_list()
        self._table.setFocus()

    def _build_detail(self, row: _Row) -> QWidget:
        finding, check = row.finding, row.check
        detail = QWidget()
        detail.setObjectName("findingDetail")
        layout = QVBoxLayout(detail)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        back = QPushButton("Back to &findings")
        back.setObjectName("backToFindings")
        back.clicked.connect(self._return_to_list)
        layout.addWidget(back, alignment=Qt.AlignLeft)

        body = QWidget()
        sections = QVBoxLayout(body)
        sections.setContentsMargins(0, 0, 3, 0)
        sections.setSpacing(12)
        title = wrapping_label(finding.title, "page-title")
        title.setObjectName("findingDetailTitle")
        title.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        sections.addWidget(title)
        tags = QHBoxLayout()
        level = text_label(f"{finding.severity} severity", "badge")
        level.setProperty("state", SEVERITY_STYLES[finding.severity])
        tags.addWidget(level)
        for text in (
            f"{finding.confidence} confidence",
            str(finding.review_status),
        ):
            tags.addWidget(text_label(text, "badge"))
        tags.addStretch()
        sections.addLayout(tags)
        sections.addWidget(
            wrapping_label(
                f"{finding.rule_id} v{finding.rule_version} · {finding.category} · {finding.source.capitalize()} · {check.status}"
            )
        )

        block, content = surface()
        content.addWidget(text_label("Explanation", "section-title"))
        content.addWidget(wrapping_label(finding.description))
        content.addWidget(wrapping_label(finding.potential_impact))
        sections.addWidget(block)

        block, content = surface()
        content.addWidget(text_label("Evidence", "section-title"))
        editor = evidence_view("Read-only redacted finding evidence")
        editor.setObjectName("findingEvidence")
        records = []
        for item in finding.evidence:
            lines = [f"{item.source_kind} · {item.location}", item.redacted_excerpt]
            if item.observation != finding.description:
                lines.append(item.observation)
            records.append("\n".join(lines))
        text = "\n\n".join(records)
        editor.setPlainText(text)
        editor.setFixedHeight(
            min(
                156,
                max(
                    76, (text.count("\n") + 1) * editor.fontMetrics().lineSpacing() + 32
                ),
            )
        )
        content.addWidget(editor)
        sections.addWidget(block)

        block, content = surface()
        content.addWidget(text_label("Remediation", "section-title"))
        content.addWidget(wrapping_label(finding.remediation))
        content.addWidget(text_label("Limitations", "section-title"))
        content.addWidget(wrapping_label(check.rule.limitations))
        if finding.references:
            content.addWidget(text_label("References", "section-title"))
            for reference in finding.references:
                content.addWidget(wrapping_label(reference.label))
                content.addWidget(read_only_value(reference.label, reference.url))
        sections.addWidget(block)
        sections.addStretch()
        layout.addWidget(scroll_page(body), 1)
        return detail
