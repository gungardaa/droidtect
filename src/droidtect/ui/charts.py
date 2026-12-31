from PySide6.QtCore import QRectF, Qt
from PySide6.QtGui import QColor, QPainter, QPaintEvent
from PySide6.QtWidgets import QFrame, QHBoxLayout, QWidget

from droidtect.ui.theme import SURFACE_MUTED
from droidtect.ui.widgets import surface, text_label


class _Bar(QWidget):
    def __init__(self, count: int, scale: int, color: str) -> None:
        super().__init__()
        self._count = count
        self._scale = max(scale, 1)
        self._color = QColor(color)
        self.setFixedHeight(8)

    def paintEvent(self, event: QPaintEvent) -> None:
        with QPainter(self) as painter:
            painter.setRenderHint(QPainter.Antialiasing)
            painter.setPen(Qt.NoPen)
            track = QRectF(self.rect())
            painter.setBrush(QColor(SURFACE_MUTED))
            painter.drawRoundedRect(track, 4, 4)
            if self._count:
                bar = QRectF(track)
                bar.setWidth(track.width() * self._count / self._scale)
                painter.setBrush(self._color)
                painter.drawRoundedRect(bar, 4, 4)


def count_chart(
    title: str,
    rows: list[tuple[str, int, str]],
    *,
    scale: int,
    unit: str,
    name: str,
) -> QFrame:
    card, layout = surface()
    card.setObjectName(name)
    card.setAccessibleName(title)
    heading = QHBoxLayout()
    heading.addWidget(text_label(title, "section-title"), 1)
    total = sum(count for _, count, _ in rows)
    heading.addWidget(
        text_label(f"{total} {unit if total == 1 else unit + 's'}", "status")
    )
    layout.addLayout(heading)
    for label, count, color in rows:
        row = QHBoxLayout()
        row.setSpacing(10)
        caption = text_label(label, "supporting")
        caption.setMinimumWidth(96)
        row.addWidget(caption)
        row.addWidget(_Bar(count, scale, color), 1)
        value = text_label(str(count), "chart-count")
        value.setAccessibleName(f"{label}: {count}")
        value.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        value.setMinimumWidth(22)
        row.addWidget(value)
        layout.addLayout(row)
    layout.addStretch()
    return card
