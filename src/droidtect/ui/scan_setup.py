from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from droidtect.app.scan_job import available_profiles
from droidtect.domain.apk import ApkInspection
from droidtect.domain.history import Retention
from droidtect.domain.scan import ScanRequest
from droidtect.ui.widgets import (
    page_heading,
    read_only_value,
    scroll_page,
    set_property,
    surface,
    text_label,
    wrapping_label,
)


class ScanSetup(QWidget):
    start_requested = Signal(object, object)

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("scanSetupPage")
        self._inspection: ApkInspection | None = None
        self._profiles = available_profiles()

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(16)
        self._start = QPushButton("&Start scan")
        self._start.setObjectName("startScan")
        self._start.setProperty("role", "primary")
        self._start.clicked.connect(self._request_scan)
        outer.addLayout(page_heading("Scan setup", self._start))

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(0, 0, 2, 0)
        layout.setSpacing(12)
        self._notice = wrapping_label()
        self._notice.setObjectName("setupNotice")
        self._notice.hide()
        layout.addWidget(self._notice)

        card, content = surface()
        content.addWidget(text_label("Selected APK", "section-title"))
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        form.setHorizontalSpacing(16)
        form.setVerticalSpacing(8)
        self._file = read_only_value("APK file name")
        self._package = read_only_value("APK package")
        self._size = text_label("", "supporting")
        form.addRow(text_label("File name", "supporting"), self._file)
        form.addRow(text_label("Package", "supporting"), self._package)
        form.addRow(text_label("File size", "supporting"), self._size)
        content.addLayout(form)
        layout.addWidget(card)

        card, content = surface()
        content.addWidget(text_label("Static profile", "section-title"))
        self._profile = QComboBox()
        self._profile.setObjectName("scanProfile")
        self._profile.setAccessibleName("Static scan profile")
        for profile, rules in self._profiles:
            self._profile.addItem(
                f"{profile.title} ({len(rules)} checks)", profile.profile_id
            )
        self._profile.currentIndexChanged.connect(self._describe_profile)
        form = QFormLayout()
        form.addRow(text_label("Profile", "supporting"), self._profile)
        content.addLayout(form)
        self._groups = wrapping_label()
        content.addWidget(self._groups)
        self._readiness = wrapping_label()
        self._readiness.setProperty("state", "warning")
        content.addWidget(self._readiness)
        self._tools = wrapping_label()
        content.addWidget(self._tools)
        layout.addWidget(card)

        card, content = surface()
        form = QFormLayout()
        self._retention = QComboBox()
        self._retention.setObjectName("scanRetention")
        self._retention.setAccessibleName("History retention")
        for option in Retention:
            self._retention.addItem(str(option), option)
        form.addRow(text_label("History retention", "supporting"), self._retention)
        content.addLayout(form)
        content.addWidget(
            wrapping_label("Saved scans include redacted evidence in local history.")
        )
        layout.addWidget(card)

        defaults = ScanRequest()
        layout.addWidget(
            wrapping_label(
                f"Runs locally with a {defaults.timeout_seconds:g}-second deadline and up to "
                f"{defaults.max_observations_per_rule} evidence records per check."
            )
        )
        layout.addStretch()
        outer.addWidget(scroll_page(body), 1)

    def set_inspection(self, inspection: ApkInspection) -> None:
        self._inspection = inspection
        self._file.setText(inspection.filename)
        self._file.setCursorPosition(0)
        self._package.setText(inspection.manifest.package_name)
        self._package.setCursorPosition(0)
        self._size.setText(f"{inspection.size_bytes:,} bytes")
        tools = " · ".join(
            f"{name} {version}" for name, version in inspection.tool_versions
        )
        self._tools.setText(tools)
        self._tools.setVisible(bool(tools))
        self._profile.setCurrentIndex(0)
        self._describe_profile(0)
        self.set_running(False)

    def set_running(self, running: bool) -> None:
        self._profile.setEnabled(not running)
        self._retention.setEnabled(not running)
        self._start.setEnabled(not running)
        self._set_notice(
            "Scan in progress. You can inspect the APK while the checks run."
            if running
            else ""
        )

    def show_error(self, message: str) -> None:
        self._set_notice(message, error=True)

    def enable_start(self, enabled: bool) -> None:
        self._start.setEnabled(enabled)

    def _set_notice(self, message: str, *, error: bool = False) -> None:
        self._notice.setText(message)
        set_property(self._notice, "state", "error" if error else "normal")
        self._notice.setVisible(bool(message))

    def _describe_profile(self, index: int) -> None:
        if self._inspection is None or index < 0:
            return
        _, rules = self._profiles[index]
        groups = " · ".join(dict.fromkeys(rule.category for rule in rules))
        self._groups.setText(groups)
        ids = {rule.rule_id for rule in rules}
        gaps = []
        if "DT-SGN-001" in ids and not self._inspection.signing.schemes:
            gaps.append("No supported signing records were available at import.")
        policy = self._inspection.manifest.policy
        if (
            "DT-NET-001" in ids
            and policy is not None
            and policy.application is not None
            and policy.application.network_config_declared
        ):
            gaps.append(
                "The APK declares a Network Security Config. This profile checks the manifest policy only."
            )
        self._readiness.setText(" ".join(gaps))
        self._readiness.setVisible(bool(gaps))

    def _request_scan(self) -> None:
        self.start_requested.emit(
            ScanRequest(profile_id=self._profile.currentData()),
            Retention(self._retention.currentData()),
        )
