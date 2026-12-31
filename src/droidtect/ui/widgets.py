from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QFontDatabase, QResizeEvent, QTextOption
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)


def text_label(text: str, role: str | None = None) -> QLabel:
    label = QLabel(text)
    label.setTextFormat(Qt.PlainText)
    if role:
        label.setProperty("role", role)
    return label


def read_only_value(
    name: str, value: str = "", *, monospace: bool = False
) -> QLineEdit:
    field = QLineEdit(value)
    field.setAccessibleName(name)
    field.setReadOnly(True)
    if monospace:
        field.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
    field.setCursorPosition(0)
    field.setProperty("role", "metadata")
    return field


def set_property(widget: QWidget, name: str, value: str) -> None:
    if widget.property(name) != value:
        widget.setProperty(name, value)
        widget.style().unpolish(widget)
        widget.style().polish(widget)


def wrapping_label(text: str = "", role: str = "supporting") -> QLabel:
    label = text_label(text, role)
    label.setWordWrap(True)
    return label


class ElidedLabel(QLabel):
    """Keep long identities readable without making the shell wider."""

    def __init__(self, role: str) -> None:
        super().__init__()
        self.setTextFormat(Qt.PlainText)
        self.setProperty("role", role)
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self._full_text = ""

    def set_value(self, value: str) -> None:
        self._full_text = value
        self.setAccessibleName(value)
        self._elide()

    def resizeEvent(self, event: QResizeEvent) -> None:
        super().resizeEvent(event)
        self._elide()

    def _elide(self) -> None:
        self.setText(
            self.fontMetrics().elidedText(
                self._full_text, Qt.ElideMiddle, self.contentsRect().width()
            )
        )


def page_heading(title: str, action: QWidget | None = None) -> QHBoxLayout:
    layout = QHBoxLayout()
    layout.addWidget(text_label(title, "page-title"), 1)
    if action is not None:
        layout.addWidget(action)
    return layout


def surface() -> tuple[QFrame, QVBoxLayout]:
    frame = QFrame()
    frame.setProperty("role", "surface")
    layout = QVBoxLayout(frame)
    layout.setContentsMargins(16, 16, 16, 16)
    layout.setSpacing(8)
    return frame, layout


def scroll_page(contents: QWidget) -> QScrollArea:
    scroll = QScrollArea()
    scroll.setObjectName("pageScroll")
    scroll.setFrameShape(QFrame.NoFrame)
    scroll.setWidgetResizable(True)
    scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
    scroll.setWidget(contents)
    return scroll


def evidence_view(name: str, *, monospace: bool = True) -> QPlainTextEdit:
    editor = QPlainTextEdit()
    editor.setProperty("role", "evidence")
    editor.setAccessibleName(name)
    editor.setReadOnly(True)
    editor.setTabChangesFocus(True)
    editor.setWordWrapMode(QTextOption.WrapAtWordBoundaryOrAnywhere)
    if monospace:
        editor.setFont(QFontDatabase.systemFont(QFontDatabase.FixedFont))
    return editor


class TextTableModel(QAbstractTableModel):
    def __init__(
        self,
        headers: tuple[str, ...],
        rows: list[tuple[str, ...]],
        parent: QWidget,
    ) -> None:
        super().__init__(parent)
        self._headers = headers
        self._rows = rows

    def set_rows(self, rows: list[tuple[str, ...]]) -> None:
        self.beginResetModel()
        self._rows = rows
        self.endResetModel()

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._headers)

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole) -> str | None:
        if index.isValid() and role == Qt.DisplayRole:
            return self._rows[index.row()][index.column()]
        return None

    def headerData(
        self, section: int, orientation: Qt.Orientation, role: int = Qt.DisplayRole
    ) -> str | None:
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return self._headers[section]
        return None
