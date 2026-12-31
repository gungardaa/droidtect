from PySide6.QtCore import QModelIndex, Qt
from PySide6.QtWidgets import (
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QScrollArea,
    QSizePolicy,
    QTableView,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from droidtect.domain.apk import ApkInspection, BooleanDeclaration
from droidtect.ui.widgets import (
    TextTableModel,
    read_only_value,
    text_label,
    wrapping_label,
)

UNKNOWN = "Unknown"


def _display(value: int | str | None) -> str:
    return UNKNOWN if value is None else str(value)


_DECLARATION_LABELS = {
    BooleanDeclaration.TRUE: "True",
    BooleanDeclaration.FALSE: "False",
    BooleanDeclaration.ABSENT: "Omitted",
    BooleanDeclaration.UNKNOWN: "Unknown",
}


def _table(
    headers: tuple[str, ...], rows: list[tuple[str, ...]], empty_message: str
) -> QWidget:
    panel = QWidget()
    layout = QVBoxLayout(panel)
    layout.setContentsMargins(16, 16, 16, 16)
    if not rows:
        empty = text_label(empty_message, "supporting")
        empty.setWordWrap(True)
        empty.setAlignment(Qt.AlignCenter)
        layout.addWidget(empty, 1)
        return panel

    table = QTableView()
    table.setAccessibleName(headers[0] + " table")
    table.setModel(TextTableModel(headers, rows, table))
    table.setAlternatingRowColors(True)
    table.setSelectionMode(QTableView.SingleSelection)
    table.verticalHeader().hide()
    table.verticalHeader().setDefaultSectionSize(30)
    table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
    for column in range(1, len(headers)):
        table.horizontalHeader().setSectionResizeMode(
            column, QHeaderView.ResizeToContents
        )
    layout.addWidget(table, 1)

    full_value = read_only_value("Selected table value", monospace=True)
    full_value.setPlaceholderText("Select a cell to view and copy its full value")

    def show_selected(index: QModelIndex) -> None:
        full_value.setText(index.data() if index.isValid() else "")
        full_value.setCursorPosition(0)

    table.selectionModel().currentChanged.connect(show_selected)
    layout.addWidget(full_value)
    return panel


def _form(entries: tuple[tuple[str, str], ...]) -> QFormLayout:
    form = QFormLayout()
    form.setContentsMargins(0, 0, 0, 0)
    form.setHorizontalSpacing(12)
    form.setVerticalSpacing(8)
    form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
    for name, value in entries:
        label = text_label(name, "supporting")
        field = read_only_value(name, value, monospace=name == "SHA-256")
        label.setBuddy(field)
        form.addRow(label, field)
    return form


def _overview(inspection: ApkInspection) -> QScrollArea:
    contents = QWidget()
    contents.setObjectName("metadataSurface")
    layout = QVBoxLayout(contents)
    layout.setContentsMargins(24, 24, 24, 24)
    layout.setSpacing(12)
    layout.addWidget(text_label("App identity", "section-title"))

    manifest = inspection.manifest
    grid = QHBoxLayout()
    grid.setSpacing(24)
    grid.addLayout(
        _form(
            (
                ("Package", manifest.package_name),
                ("App label", _display(manifest.label)),
                ("Version name", _display(manifest.version_name)),
            )
        ),
        1,
    )
    grid.addLayout(
        _form(
            (
                ("Version code", _display(manifest.version_code)),
                ("Minimum SDK", _display(manifest.min_sdk)),
                ("Target SDK", _display(manifest.target_sdk)),
            )
        ),
        1,
    )
    layout.addLayout(grid)
    layout.addSpacing(12)
    layout.addWidget(text_label("APK file", "section-title"))
    layout.addLayout(
        _form(
            (
                ("File name", inspection.filename),
                ("Size", f"{inspection.size_bytes:,} bytes"),
                ("SHA-256", inspection.sha256),
            )
        )
    )
    layout.addStretch()

    scroll = QScrollArea()
    scroll.setFrameShape(QFrame.NoFrame)
    scroll.setWidgetResizable(True)
    scroll.setWidget(contents)
    return scroll


def _signing(inspection: ApkInspection) -> QWidget:
    panel = QWidget()
    layout = QVBoxLayout(panel)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(0)

    summary = QFrame()
    summary.setObjectName("signingSummary")
    summary_layout = QVBoxLayout(summary)
    summary_layout.setContentsMargins(16, 16, 16, 12)
    signing = inspection.signing
    if signing.schemes:
        heading = "Signing records  " + ", ".join(signing.schemes)
    elif signing.limitations:
        heading = "Signing metadata unavailable"
    else:
        heading = "No supported signing records found"
    summary_layout.addWidget(text_label(heading, "section-title"))
    details = text_label(
        "Certificate fingerprints come from signing records. Signature validity is unverified.",
        "supporting",
    )
    details.setWordWrap(True)
    summary_layout.addWidget(details)
    for limitation in signing.limitations:
        notice = text_label(limitation, "supporting")
        notice.setWordWrap(True)
        summary_layout.addWidget(notice)
    layout.addWidget(summary)
    layout.addWidget(
        _table(
            ("Certificate SHA-256", "Scheme"),
            [
                (certificate.sha256, certificate.scheme)
                for certificate in signing.certificates
            ],
            "No certificate fingerprints available.",
        ),
        1,
    )
    return panel


def _manifest(inspection: ApkInspection) -> QWidget:
    panel = QWidget()
    layout = QVBoxLayout(panel)
    layout.setContentsMargins(24, 24, 24, 24)
    layout.setSpacing(12)
    layout.addWidget(text_label("Application declarations", "section-title"))
    policy = inspection.manifest.policy
    if policy is None or policy.application is None:
        message = (
            "Manifest policy metadata is unavailable."
            if policy is None
            else "The manifest has no application element."
        )
        layout.addWidget(wrapping_label(message))
    else:
        application = policy.application
        layout.addLayout(
            _form(
                (
                    ("Debuggable", _DECLARATION_LABELS[application.debuggable]),
                    ("Allow backup", _DECLARATION_LABELS[application.allow_backup]),
                    (
                        "Uses cleartext traffic",
                        _DECLARATION_LABELS[application.cleartext],
                    ),
                    (
                        "Network Security Config",
                        "Declared"
                        if application.network_config_declared
                        else "Omitted",
                    ),
                )
            )
        )
        layout.addWidget(
            wrapping_label(
                "These values describe the compiled manifest. Check the scan results for policy scope and limitations."
            )
        )
    layout.addStretch()
    return panel


class ApkDetails(QTabWidget):
    def __init__(self, inspection: ApkInspection) -> None:
        super().__init__()
        self.setObjectName("apkDetails")
        self.setAccessibleName("APK details")
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Ignored)
        manifest = inspection.manifest
        self.addTab(_overview(inspection), "Identit&y")
        self.addTab(
            _table(
                ("Declared name", "Type", "Export flag"),
                [
                    (
                        _display(component.name),
                        component.kind,
                        _DECLARATION_LABELS[component.exported],
                    )
                    for component in manifest.components
                ],
                "No supported Android components are declared in the manifest.",
            ),
            f"&Components ({len(manifest.components):,})",
        )
        self.addTab(_signing(inspection), "&Signing")
        self.addTab(
            _table(
                ("Archive path", "Size (bytes)", "Compressed (bytes)"),
                [
                    (entry.path, f"{entry.size_bytes:,}", f"{entry.compressed_bytes:,}")
                    for entry in inspection.entries
                ],
                "No archive entries found.",
            ),
            f"&Files ({len(inspection.entries):,})",
        )
        self.addTab(_manifest(inspection), "&Manifest")
        policy = manifest.policy
        permissions = policy.permissions if policy else ()
        self.addTab(
            _table(
                ("Declared permission", "Declaration", "Maximum SDK"),
                [
                    (
                        _display(permission.name),
                        "API 23+" if permission.sdk_23 else "Standard",
                        _display(permission.max_sdk)
                        if permission.max_sdk_declared
                        else "Omitted",
                    )
                    for permission in permissions
                ],
                "Permission declarations are unavailable."
                if policy is None
                else "No supported permission declarations found.",
            ),
            f"&Permissions ({len(permissions):,})" if policy else "&Permissions",
        )
