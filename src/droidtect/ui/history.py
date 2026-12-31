from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from droidtect.app.local_job import LocalJob
from droidtect.domain.history import HistoryEntry
from droidtect.domain.scan import ScanStatus
from droidtect.storage.history import HistoryStore
from droidtect.ui.widgets import (
    TextTableModel,
    page_heading,
    set_property,
    surface,
    wrapping_label,
)


class HistoryPage(QWidget):
    opened = Signal(object)
    deleted = Signal(str)

    def __init__(self, store: HistoryStore) -> None:
        super().__init__()
        self.setObjectName("historyPage")
        self._store = store
        self.job = LocalJob(self)
        self._entries: tuple[HistoryEntry, ...] = ()
        self._page = 0
        self._query = None
        self._has_more = False
        self._review_locked = False
        self._refresh_pending = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)
        self._open = QPushButton("&Open scan")
        self._open.setObjectName("openSavedScan")
        self._open.setProperty("role", "primary")
        self._open.clicked.connect(self._open_scan)
        layout.addLayout(page_heading("History", self._open))

        card, content = surface()
        filters = QHBoxLayout()
        self._search = QLineEdit()
        self._search.setObjectName("historySearch")
        self._search.setPlaceholderText("Search package, APK, version or SHA-256")
        self._search.setAccessibleName("Search saved scans")
        self._search.setClearButtonEnabled(True)
        self._search.setMaxLength(300)
        filters.addWidget(self._search, 1)
        self._filter = QComboBox()
        self._filter.setObjectName("historyStatusFilter")
        self._filter.setAccessibleName("Filter history by scan status")
        self._filter.addItem("All statuses", None)
        for status in ScanStatus:
            self._filter.addItem(str(status), status)
        filters.addWidget(self._filter)
        self._refresh = QPushButton("Refresh")
        self._refresh.clicked.connect(self.refresh)
        filters.addWidget(self._refresh)
        content.addLayout(filters)

        self._table = QTableView()
        self._table.setObjectName("historyTable")
        self._table.setAccessibleName("Saved scans")
        self._model = TextTableModel(
            (
                "Package / APK",
                "Version",
                "Started locally",
                "Profile",
                "Status",
                "Findings",
            ),
            [],
            self._table,
        )
        self._table.setModel(self._model)
        self._table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SingleSelection)
        self._table.setAlternatingRowColors(True)
        self._table.setTextElideMode(Qt.ElideMiddle)
        self._table.verticalHeader().hide()
        header = self._table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(0, QHeaderView.Stretch)
        for column, width in ((1, 68), (3, 99)):
            header.setSectionResizeMode(column, QHeaderView.Fixed)
            header.resizeSection(column, width)
        self._table.selectionModel().currentChanged.connect(self._update_actions)
        self._table.activated.connect(self._open_scan)
        self._body = QStackedWidget()
        self._body.addWidget(self._table)
        self._placeholder = QWidget()
        empty = QVBoxLayout(self._placeholder)
        empty.setContentsMargins(24, 0, 24, 0)
        self._empty_title = wrapping_label("", "section-title")
        self._empty_detail = wrapping_label()
        self._empty_title.setAlignment(Qt.AlignCenter)
        self._empty_detail.setAlignment(Qt.AlignCenter)
        empty.addStretch()
        empty.addWidget(self._empty_title)
        empty.addWidget(self._empty_detail)
        empty.addStretch()
        self._body.addWidget(self._placeholder)
        self._body.setCurrentWidget(self._placeholder)
        content.addWidget(self._body, 1)

        self._notice = wrapping_label()
        self._notice.setObjectName("historyNotice")
        content.addWidget(self._notice)
        footer = QHBoxLayout()
        self._retention = wrapping_label()
        footer.addWidget(self._retention, 1)
        self._previous = QPushButton("Previous")
        self._previous.clicked.connect(lambda: self._load(self._page - 1))
        self._next = QPushButton("Next")
        self._next.clicked.connect(lambda: self._load(self._page + 1))
        footer.addWidget(self._previous)
        footer.addWidget(self._next)
        self._delete = QPushButton("Delete scan…")
        self._delete.setObjectName("deleteSavedScan")
        self._delete.clicked.connect(self._delete_scan)
        footer.addWidget(self._delete)
        content.addLayout(footer)
        layout.addWidget(card, 1)

        self._debounce = QTimer(self)
        self._debounce.setSingleShot(True)
        self._debounce.setInterval(180)
        self._debounce.timeout.connect(self._reload_filter)
        self._search.textChanged.connect(lambda: self._debounce.start())
        self._filter.currentIndexChanged.connect(self._reload_filter)
        self.job.idle.connect(self._update_actions)
        self.job.idle.connect(self._refresh_if_pending)
        self._update_actions()

    def lock_review(self, locked: bool) -> None:
        self._review_locked = locked
        self._update_actions()

    def refresh(self) -> None:
        if self.job.running:
            self._refresh_pending = True
        else:
            self._load(self._page)

    def _refresh_if_pending(self) -> None:
        if self._refresh_pending:
            self._refresh_pending = False
            self.refresh()

    def _current_query(self):
        return self._search.text().strip(), self._filter.currentData()

    def _reload_filter(self) -> None:
        if not self.job.running and self._query != self._current_query():
            self._load(0)

    def _load(self, page: int, notice: str = "") -> None:
        search, status = self._current_query()
        query = (search, status)
        self._page = page if self._query == query else 0
        self._query = query
        selected = self._selection()
        current_page = self._page
        if self._entries:
            self._set_notice("Loading local history…")
        else:
            self._show_placeholder("Loading local history…")
        self.job.start(
            lambda: self._store.list(search, status, current_page),
            lambda result: self._loaded(result, selected, notice),
            self._failed,
        )
        self._update_actions()

    def _loaded(self, result, selected: HistoryEntry | None, notice: str) -> None:
        if self._query != self._current_query():
            self._load(0, notice)
            return
        self._entries, self._has_more = result
        if not self._entries and self._page > 0:
            self._load(self._page - 1, notice)
            return
        self._model.set_rows(
            [
                (
                    entry.apk.package_name or entry.apk.filename,
                    entry.apk.version,
                    entry.started_at.astimezone().strftime("%d %b %y, %H:%M"),
                    entry.profile,
                    str(entry.status),
                    str(entry.finding_count),
                )
                for entry in self._entries
            ]
        )
        if self._entries:
            self._body.setCurrentWidget(self._table)
            index = next(
                (
                    i
                    for i, entry in enumerate(self._entries)
                    if selected and entry.scan_id == selected.scan_id
                ),
                0,
            )
            self._table.setCurrentIndex(self._model.index(index, 0))
            self._set_notice(notice)
        else:
            filtered = bool(self._query[0] or self._query[1])
            if filtered:
                self._show_placeholder(
                    "No saved scans match these filters.",
                    "Try a different search or scan status.",
                )
            else:
                self._show_placeholder(
                    "No saved scans yet",
                    "Use Scan setup to keep your next scan in local history.",
                )
            self._set_notice(notice)

    def _selection(self) -> HistoryEntry | None:
        index = self._table.currentIndex()
        return self._entries[index.row()] if index.isValid() else None

    def _update_actions(self) -> None:
        busy = self.job.running
        entry = self._selection()
        finished = bool(entry and entry.status != ScanStatus.RUNNING)
        self._open.setEnabled(finished and not (busy or self._review_locked))
        self._delete.setEnabled(finished and not (busy or self._review_locked))
        self._previous.setEnabled(self._page > 0 and not busy)
        self._next.setEnabled(self._has_more and not busy)
        self._previous.setVisible(self._page > 0 or self._has_more)
        self._next.setVisible(self._page > 0 or self._has_more)
        self._delete.setVisible(bool(entry))
        self._refresh.setEnabled(not busy)
        self._retention.setText(
            f"{entry.mode.title()} · Expires {entry.expires_at.astimezone():%d %b %Y}"
            if entry and entry.expires_at
            else f"{entry.mode.title()} · Kept until deleted"
            if entry
            else "Stored on this device"
        )

    def _open_scan(self) -> None:
        if not self._open.isEnabled():
            return
        entry = self._selection()
        self._set_notice("Opening saved scan…")
        self.job.start(
            lambda: self._store.open(entry.scan_id), self._opened, self._failed
        )
        self._update_actions()

    def _opened(self, record) -> None:
        self._set_notice("")
        self.opened.emit(record)
        self._reload_filter()

    def _delete_scan(self) -> None:
        if not self._delete.isEnabled():
            return
        entry = self._selection()
        dialog = QMessageBox(
            QMessageBox.Warning,
            "Delete saved scan?",
            "Delete this scan and its saved evidence from local history? The original APK and exported reports are kept.",
            QMessageBox.Cancel,
            self,
        )
        dialog.setTextFormat(Qt.PlainText)
        dialog.setText(
            dialog.text()
            + f"\n\n{entry.apk.package_name or entry.apk.filename}\n{entry.started_at.astimezone():%d %b %Y, %H:%M}"
        )
        confirm = dialog.addButton("Delete scan", QMessageBox.DestructiveRole)
        dialog.setDefaultButton(QMessageBox.Cancel)
        dialog.exec()
        if dialog.clickedButton() != confirm:
            return
        self._set_notice("Deleting saved scan…")
        self.job.start(
            lambda: self._store.delete(entry.scan_id),
            lambda removed: self._after_delete(entry.scan_id, removed),
            self._failed,
        )
        self._update_actions()

    def _after_delete(self, scan_id: str, removed: bool) -> None:
        if removed:
            self.deleted.emit(scan_id)
        self._load(
            self._page,
            "Scan deleted from local history."
            if removed
            else "This scan is no longer available.",
        )

    def _failed(self, message: str) -> None:
        if not self._entries:
            self._show_placeholder("History unavailable", "Use Refresh to try again.")
        self._set_notice(message, error=True)

    def _show_placeholder(self, title: str, detail: str = "") -> None:
        self._empty_title.setText(title)
        self._empty_detail.setText(detail)
        self._empty_detail.setVisible(bool(detail))
        self._body.setCurrentWidget(self._placeholder)

    def _set_notice(self, text: str, *, error: bool = False) -> None:
        self._notice.setText(text)
        self._notice.setVisible(bool(text))
        set_property(self._notice, "state", "error" if error else "normal")
