from enum import StrEnum
from pathlib import Path

from PySide6.QtCore import QSize, Qt, Slot
from PySide6.QtGui import QCloseEvent, QIcon, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QButtonGroup,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from droidtect import APP_NAME
from droidtect.app.apk_job import ApkJob
from droidtect.app.scan_job import StaticScanJob
from droidtect.config.paths import local_data_directory
from droidtect.domain.apk import ApkErrorCode, ApkInspection, ApkInspectionError
from droidtect.domain.history import ApkIdentity, Retention, ScanRecord
from droidtect.domain.scan import (
    JobEvent,
    JobEventKind,
    ScanRequest,
    ScanResult,
    ScanStatus,
)
from droidtect.storage.history import HistoryStore
from droidtect.ui.apk_details import ApkDetails
from droidtect.ui.findings import FindingsPage
from droidtect.ui.history import HistoryPage
from droidtect.ui.icons import apk_icon, brand_icon, home_icon, workspace_icon
from droidtect.ui.reports import ReportsPage
from droidtect.ui.scan_overview import ScanOverview
from droidtect.ui.scan_setup import ScanSetup
from droidtect.ui.theme import SCAN_STYLES
from droidtect.ui.widgets import (
    ElidedLabel,
    page_heading,
    set_property,
    text_label,
    wrapping_label,
)

DEFAULT_SIZE = QSize(1280, 800)
MINIMUM_SIZE = QSize(1000, 640)


class _Page(StrEnum):
    HOME = "home"
    SETUP = "setup"
    OVERVIEW = "overview"
    FINDINGS = "findings"
    APK = "apk"
    HISTORY = "history"
    REPORTS = "reports"


_PAGE_NAMES = {
    _Page.HOME: "Home",
    _Page.SETUP: "Scan setup",
    _Page.OVERVIEW: "Overview",
    _Page.FINDINGS: "Findings",
    _Page.APK: "APK details",
    _Page.HISTORY: "History",
    _Page.REPORTS: "Reports",
}


def _icon_label(icon: QIcon, size: int) -> QLabel:
    label = QLabel()
    label.setPixmap(icon.pixmap(QSize(size, size), label.devicePixelRatioF()))
    return label


class MainWindow(QMainWindow):
    """Coordinate the imported APK, local history and active review."""

    def __init__(self, *, data_directory: Path | None = None) -> None:
        super().__init__()
        brand = brand_icon()
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(brand)
        self.setMinimumSize(MINIMUM_SIZE)
        self.resize(DEFAULT_SIZE)
        self._apk_job = ApkJob(self)
        self._apk_job.succeeded.connect(self._show_inspection)
        self._apk_job.failed.connect(self._show_import_failure)
        self._scan_job: StaticScanJob | None = None
        self._inspection: ApkInspection | None = None
        self._result: ScanResult | None = None
        self._record: ScanRecord | None = None
        self._live_record: ScanRecord | None = None
        self._live_notice = ""
        self._live_storage_error = False
        self._historical = False
        self._store = HistoryStore(
            (data_directory if data_directory is not None else local_data_directory())
            / "history.sqlite3"
        )
        self._pending_filename: str | None = None
        self._scan_stopping = False
        self._closing = False
        self._home_problem = False
        self._current_page = _Page.HOME

        shell = QWidget()
        shell.setObjectName("shell")
        layout = QVBoxLayout(shell)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._top_bar(brand))
        workspace = QHBoxLayout()
        workspace.setSpacing(0)
        workspace.addWidget(self._sidebar())
        workspace.addWidget(self._workspace(), 1)
        layout.addLayout(workspace, 1)
        layout.addWidget(self._status_bar())
        self.setCentralWidget(shell)

        QShortcut(QKeySequence.Open, self, activated=self._choose_apk)
        self._home_message("No APK selected", "Choose a local APK to begin a review.")
        self._refresh_shell()
        self._navigate(_Page.HOME)

    def _top_bar(self, brand: QIcon) -> QFrame:
        bar = QFrame()
        bar.setObjectName("topBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(24, 12, 24, 12)
        layout.setSpacing(12)
        layout.addWidget(_icon_label(brand, 32))
        layout.addWidget(text_label(APP_NAME, "brand"))
        layout.addSpacing(28)
        self._context = ElidedLabel("supporting")
        self._context.setObjectName("currentApkContext")
        layout.addWidget(self._context, 1)
        self._badge = text_label("", "badge")
        self._badge.setObjectName("workspaceStatus")
        layout.addWidget(self._badge)
        self._import_button = QPushButton("&Import APK…")
        self._import_button.setObjectName("importButton")
        self._import_button.clicked.connect(self._choose_apk)
        layout.addWidget(self._import_button)
        return bar

    def _sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(208)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(16, 20, 16, 16)
        layout.setSpacing(4)
        group = QButtonGroup(sidebar)
        self._navigation = {}
        for number, (page, title) in enumerate(_PAGE_NAMES.items(), start=1):
            button = QPushButton(title)
            button.setObjectName(f"nav-{page}")
            button.setCheckable(True)
            button.setProperty("role", "nav")
            button.setIcon(home_icon() if page == _Page.HOME else workspace_icon(page))
            button.setIconSize(QSize(18, 18))
            button.clicked.connect(
                lambda checked=False, page=page: self._navigate(page)
            )
            QShortcut(
                QKeySequence(f"Alt+{number}"),
                self,
                activated=lambda page=page: self._navigate(page),
            )
            group.addButton(button)
            self._navigation[page] = button
            layout.addWidget(button)
        layout.addStretch()
        return sidebar

    def _workspace(self) -> QWidget:
        workspace = QWidget()
        layout = QVBoxLayout(workspace)
        layout.setContentsMargins(24, 20, 24, 20)
        self._stack = QStackedWidget()
        self._home = self._home_page()
        self._setup = ScanSetup()
        self._setup.start_requested.connect(self._start_scan)
        self._overview = ScanOverview()
        self._overview.findings_requested.connect(
            lambda: self._navigate(_Page.FINDINGS)
        )
        self._findings = FindingsPage()
        self._history = HistoryPage(self._store)
        self._history.opened.connect(self._open_saved_scan)
        self._history.deleted.connect(self._clear_deleted_scan)
        self._reports = ReportsPage()
        for job in (self._history.job, self._reports.job):
            job.started.connect(self._refresh_shell)
            job.idle.connect(self._refresh_shell)
            job.idle.connect(self._close_when_idle)
        self._pages = {
            _Page.HOME: self._home,
            _Page.SETUP: self._setup,
            _Page.OVERVIEW: self._overview,
            _Page.FINDINGS: self._findings,
            _Page.HISTORY: self._history,
            _Page.REPORTS: self._reports,
        }
        for page in self._pages.values():
            self._stack.addWidget(page)
        layout.addWidget(self._stack)
        return workspace

    def _home_page(self) -> QWidget:
        page = QWidget()
        page.setObjectName("homePage")
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        layout.addLayout(page_heading("Home"))
        layout.addWidget(
            wrapping_label(
                "APK reviews run locally. Review apps you own or have permission to test."
            )
        )

        panel = QFrame()
        panel.setObjectName("importPanel")
        panel.setAccessibleName("APK import")
        content = QVBoxLayout(panel)
        content.setContentsMargins(24, 24, 24, 24)
        content.setSpacing(12)
        content.addStretch()
        self._home_icon = _icon_label(apk_icon(), 64)
        content.addWidget(self._home_icon, alignment=Qt.AlignHCenter)
        self._import_progress = QProgressBar()
        self._import_progress.setAccessibleName("APK inspection progress")
        self._import_progress.setRange(0, 0)
        self._import_progress.setTextVisible(False)
        self._import_progress.setFixedWidth(184)
        content.addWidget(self._import_progress, alignment=Qt.AlignHCenter)
        self._home_title = text_label("", "section-title")
        self._home_title.setAlignment(Qt.AlignCenter)
        content.addWidget(self._home_title)
        self._home_detail = wrapping_label()
        self._home_detail.setAlignment(Qt.AlignCenter)
        content.addWidget(self._home_detail)
        self._cancel_import = QPushButton("Cancel import")
        self._cancel_import.clicked.connect(self._apk_job.cancel)
        content.addWidget(self._cancel_import, alignment=Qt.AlignHCenter)
        self._open_setup = QPushButton("Set up scan")
        self._open_setup.setProperty("role", "primary")
        self._open_setup.clicked.connect(lambda: self._navigate(_Page.SETUP))
        content.addWidget(self._open_setup, alignment=Qt.AlignHCenter)
        content.addStretch()
        layout.addWidget(panel, 1)
        return page

    def _status_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("statusBar")
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(24, 6, 24, 6)
        layout.setSpacing(12)
        bar.setMinimumHeight(42)
        self._status = text_label("Local workspace", "status")
        self._status.setObjectName("footerStatus")
        layout.addWidget(self._status, 1)
        self._scan_progress = QProgressBar()
        self._scan_progress.setObjectName("scanProgress")
        self._scan_progress.setAccessibleName("Static scan progress")
        self._scan_progress.setTextVisible(False)
        self._scan_progress.setFixedWidth(132)
        self._scan_progress.hide()
        layout.addWidget(self._scan_progress)
        self._cancel_scan = QPushButton("Cancel scan")
        self._cancel_scan.setObjectName("cancelScan")
        self._cancel_scan.clicked.connect(self._stop_scan)
        self._cancel_scan.hide()
        layout.addWidget(self._cancel_scan)
        return bar

    def _home_message(
        self, title: str, detail: str, *, loading: bool = False, error: bool = False
    ) -> None:
        self._home_problem = error
        self._home_title.setText(title)
        self._home_detail.setText(detail)
        set_property(self._home_title, "state", "error" if error else "normal")
        self._home_icon.setVisible(not loading)
        self._import_progress.setVisible(loading)
        self._cancel_import.setVisible(loading)
        self._open_setup.setVisible(
            self._inspection is not None and not loading and not error
        )

    def _navigate(self, page: _Page) -> None:
        if self._navigation[page].isHidden() or page not in self._pages:
            return
        if self._historical and page in (_Page.SETUP, _Page.APK):
            if self._reports.job.running:
                return
            self._historical = False
            self._present_record(
                self._live_record, self._live_notice, error=self._live_storage_error
            )
            self._status.setText(
                "APK metadata loaded"
                if self._result is None
                else f"Static scan · {self._result.status}"
            )
            self._refresh_shell()
        self._current_page = page
        self._navigation[page].setChecked(True)
        self._stack.setCurrentWidget(self._pages[page])
        self._navigation[page].setFocus(Qt.OtherFocusReason)
        self._set_import_role()
        if page == _Page.FINDINGS:
            self._findings.show_list()
        if page == _Page.HISTORY:
            self._history.refresh()

    def _refresh_shell(self) -> None:
        importing = self._pending_filename is not None
        scanning = self._scan_job is not None
        local_busy = self._history.job.running or self._reports.job.running
        apk = self._inspection
        available = apk is not None and not importing
        self._navigation[_Page.SETUP].setVisible(available)
        self._navigation[_Page.APK].setVisible(available)
        for page in (_Page.OVERVIEW, _Page.FINDINGS, _Page.REPORTS):
            self._navigation[page].setVisible(
                not importing and self._record is not None
            )
        for page in (_Page.SETUP, _Page.APK):
            self._navigation[page].setEnabled(
                not (self._historical and self._reports.job.running)
            )
        self._import_button.setEnabled(not (importing or scanning or local_busy))
        self._setup.enable_start(available and not (scanning or local_busy))
        self._history.lock_review(importing or scanning or self._reports.job.running)
        self._set_import_role()
        self._context.set_value(
            self._pending_filename
            if importing
            else f"Saved scan · {self._record.apk.package_name or self._record.apk.filename}"
            if self._historical and self._record is not None
            else f"{apk.filename} · {apk.manifest.package_name}"
            if apk
            else ""
        )
        self._badge.setVisible(importing or apk is not None or self._record is not None)
        if importing or scanning:
            self._badge.setText("Importing" if importing else "Scanning")
            set_property(self._badge, "state", "active")
        elif self._result is not None:
            self._badge.setText(str(self._result.status))
            set_property(self._badge, "state", SCAN_STYLES[self._result.status])
        else:
            self._badge.setText("APK ready")
            set_property(self._badge, "state", "normal")

    def _set_import_role(self) -> None:
        retrying = self._current_page == _Page.HOME and self._home_problem
        set_property(
            self._import_button,
            "role",
            "primary"
            if retrying
            or (
                self._current_page == _Page.HOME
                and self._inspection is None
                and self._record is None
            )
            else "secondary",
        )

    @Slot()
    def _choose_apk(self) -> None:
        if not self._import_button.isEnabled():
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Import a local APK", "", "Android APK (*.apk *.APK);;All files (*)"
        )
        if not path:
            return
        self._pending_filename = Path(path).name
        self._navigate(_Page.HOME)
        self._home_message(
            "Inspecting APK",
            "Reading the file and validating its archive.",
            loading=True,
        )
        self._status.setText("Import in progress")
        self._refresh_shell()
        self._cancel_import.setFocus()
        self._apk_job.start(path)

    @Slot(object)
    def _show_inspection(self, inspection: ApkInspection) -> None:
        self._pending_filename = None
        if self._closing:
            self.close()
            return
        old_page = self._pages.pop(_Page.APK, None)
        if old_page is not None:
            self._stack.removeWidget(old_page)
            old_page.setParent(None)
            old_page.deleteLater()
        self._inspection = inspection
        self._historical = False
        self._live_record = None
        self._clear_results()
        details = QWidget()
        details.setObjectName("apkDetailsPage")
        layout = QVBoxLayout(details)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)
        layout.addLayout(page_heading("APK details"))
        layout.addWidget(ApkDetails(inspection), 1)
        self._pages[_Page.APK] = details
        self._stack.addWidget(details)
        self._setup.set_inspection(inspection)
        self._home_message(
            "APK ready for review", "Choose a profile to run the static checks."
        )
        self._status.setText("APK metadata loaded")
        self._refresh_shell()
        self._navigate(_Page.SETUP)

    @Slot(object)
    def _show_import_failure(self, error: ApkInspectionError) -> None:
        self._pending_filename = None
        if self._closing:
            self.close()
            return
        cancelled = error.code == ApkErrorCode.CANCELLED
        message = "Import cancelled" if cancelled else "APK import failed"
        detail = "Choose an APK to start another import." if cancelled else str(error)
        if self._inspection is not None:
            detail += " The previous APK is still available."
        self._home_message(message, detail, error=not cancelled)
        self._status.setText("Import cancelled" if cancelled else "Import failed")
        self._refresh_shell()
        self._import_button.setFocus()

    def _clear_results(self) -> None:
        self._present_record(None)

    def _present_record(
        self, record: ScanRecord | None, notice: str = "", *, error: bool = False
    ) -> None:
        self._record = record
        self._result = record.result if record is not None else None
        if record is None:
            self._overview.clear()
        else:
            self._overview.show_result(record.apk, record.result)
        self._overview.set_storage_notice(notice, error=error)
        self._findings.show_result(self._result)
        self._reports.set_record(record)

    @Slot(object)
    def _open_saved_scan(self, record: ScanRecord) -> None:
        if self._closing:
            return
        self._historical = True
        self._present_record(record, "Opened from local history.")
        self._status.setText(f"Saved scan · {record.result.status}")
        self._refresh_shell()
        self._navigate(_Page.OVERVIEW)

    @Slot(str)
    def _clear_deleted_scan(self, scan_id: str) -> None:
        if self._live_record and self._live_record.result.scan_id == scan_id:
            self._live_record = None
            self._live_notice = ""
            self._live_storage_error = False
        if self._result is not None and self._result.scan_id == scan_id:
            self._historical = False
            self._clear_results()
            self._status.setText("Saved scan deleted")
            self._refresh_shell()
            if self._current_page != _Page.HISTORY:
                self._navigate(_Page.HISTORY)

    @Slot(object, object)
    def _start_scan(self, request: ScanRequest, retention: Retention) -> None:
        if (
            self._inspection is None
            or self._apk_job.running
            or self._scan_job is not None
            or self._history.job.running
            or self._reports.job.running
        ):
            return
        self._clear_results()
        self._live_record = None
        self._scan_stopping = False
        job = StaticScanJob(
            self._inspection, request, self, history=self._store, retention=retention
        )
        self._scan_job = job
        job.scan_event.connect(self._scan_progress_event)
        job.finished.connect(self._finish_scan)
        self._setup.set_running(True)
        self._home_message(
            "Scan in progress", "Open Scan setup to see the current scan settings."
        )
        self._status.setText("Starting static scan…")
        self._scan_progress.setRange(0, 0)
        self._scan_progress.show()
        self._cancel_scan.setEnabled(True)
        self._cancel_scan.show()
        self._cancel_scan.setFocus()
        self._refresh_shell()
        job.start()

    @Slot(object)
    def _scan_progress_event(self, event: JobEvent) -> None:
        if self._scan_job is None or self._scan_stopping:
            return
        if event.kind in (
            JobEventKind.JOB_STARTED,
            JobEventKind.STAGE_CHANGED,
            JobEventKind.CHECK_COMPLETED,
        ):
            self._scan_progress.setRange(0, event.total_checks)
            self._scan_progress.setValue(event.completed_checks)
            progress = (
                f"{event.completed_checks} of {event.total_checks} checks evaluated"
            )
            if event.kind == JobEventKind.STAGE_CHANGED:
                progress = f"{event.message} · {progress}"
            self._status.setText(progress)
        elif event.status is not None and event.status != ScanStatus.RUNNING:
            self._cancel_scan.setEnabled(False)
            self._status.setText("Finalizing scan…")

    @Slot()
    def _stop_scan(self) -> None:
        if (
            self._scan_job is not None
            and not self._scan_stopping
            and self._cancel_scan.isEnabled()
        ):
            self._scan_stopping = True
            self._scan_job.cancel()
            self._cancel_scan.setEnabled(False)
            self._status.setText("Cancelling static scan…")

    @Slot()
    def _finish_scan(self) -> None:
        job = self._scan_job
        if job is None:
            return
        result, error, saved, storage_error = (
            job.result,
            job.error,
            job.saved,
            job.storage_error,
        )
        self._scan_job = None
        job.deleteLater()
        if self._closing:
            self.close()
            return
        self._setup.set_running(False)
        self._home_message(
            "APK ready for review", "Choose a profile to run the static checks."
        )
        self._scan_progress.hide()
        self._cancel_scan.hide()
        if result is not None and self._inspection is not None:
            self._live_record = ScanRecord(
                ApkIdentity.from_inspection(self._inspection, result.package_name),
                result,
            )
            self._live_storage_error = bool(storage_error)
            self._live_notice = (
                f"The final result could not be saved. {storage_error}"
                if storage_error
                else "Saved to local history."
                if saved
                else "Retained for this session."
            )
            self._present_record(
                self._live_record, self._live_notice, error=self._live_storage_error
            )
            self._status.setText(f"Static scan · {result.status}")
            self._refresh_shell()
            if self._current_page == _Page.SETUP:
                self._navigate(_Page.OVERVIEW)
            elif self._current_page == _Page.HISTORY:
                self._history.refresh()
        else:
            self._setup.show_error(
                error or "The static scan stopped unexpectedly. Try again."
            )
            self._status.setText("Static scan failed")
            self._refresh_shell()
            self._badge.setText("Scan failed")
            set_property(self._badge, "state", "error")
            if self._current_page == _Page.HISTORY:
                self._history.refresh()
            else:
                self._navigate(_Page.SETUP)

    def _close_when_idle(self) -> None:
        if self._closing:
            self.close()

    def closeEvent(self, event: QCloseEvent) -> None:
        if self._apk_job.running or self._scan_job is not None:
            self._closing = True
            event.ignore()
            if self._apk_job.running:
                self._apk_job.cancel()
            else:
                self._stop_scan()
            return
        if self._history.job.running or self._reports.job.running:
            self._closing = True
            event.ignore()
            return
        super().closeEvent(event)
