from collections.abc import Callable

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap

from droidtect.ui.theme import ACCENT, ON_ACCENT, SURFACE_MUTED, TEXT_SECONDARY


def _icon(draw: Callable[[QPainter], None], view_size: int) -> QIcon:
    pixmap = QPixmap(view_size * 3, view_size * 3)
    pixmap.fill(Qt.transparent)
    with QPainter(pixmap) as painter:
        painter.setRenderHint(QPainter.Antialiasing)
        painter.scale(3, 3)
        draw(painter)
    return QIcon(pixmap)


def _stroke(color: str, width: float) -> QPen:
    return QPen(QColor(color), width, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)


def brand_icon() -> QIcon:
    def draw(painter: QPainter) -> None:
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(ACCENT))
        painter.drawRoundedRect(QRectF(0, 0, 32, 32), 8, 8)
        painter.setBrush(Qt.NoBrush)
        painter.setPen(_stroke(ON_ACCENT, 1.5))
        painter.drawRoundedRect(QRectF(8.5, 5.75, 11, 20.5), 2.4, 2.4)
        painter.drawLine(QPointF(12.5, 22.75), QPointF(15.5, 22.75))
        painter.setBrush(QColor(ACCENT))
        painter.drawEllipse(QPointF(20.25, 15.25), 4.3, 4.3)
        painter.drawLine(QPointF(23.4, 18.4), QPointF(26, 21))

    return _icon(draw, 32)


def home_icon() -> QIcon:
    def draw(painter: QPainter) -> None:
        painter.setPen(_stroke(TEXT_SECONDARY, 1.5))
        outline = QPainterPath(QPointF(2.5, 8))
        for point in (
            (9, 2.5),
            (15.5, 8),
            (14.25, 8),
            (14.25, 15.5),
            (3.75, 15.5),
            (3.75, 8),
        ):
            outline.lineTo(*point)
        outline.closeSubpath()
        painter.drawPath(outline)
        painter.drawLine(QPointF(9, 11.75), QPointF(9, 15.25))

    return _icon(draw, 18)


def workspace_icon(section: str) -> QIcon:
    def draw(painter: QPainter) -> None:
        painter.setPen(_stroke(TEXT_SECONDARY, 1.4))
        if section == "setup":
            for y, marker in ((4, 6), (9, 12), (14, 8)):
                painter.drawLine(QPointF(3, y), QPointF(15, y))
                painter.setBrush(QColor(SURFACE_MUTED))
                painter.drawEllipse(QPointF(marker, y), 1.6, 1.6)
        elif section == "overview":
            for x, top in ((4, 10), (9, 6), (14, 3)):
                painter.drawLine(QPointF(x, top), QPointF(x, 14.5))
        elif section == "findings":
            painter.drawEllipse(QPointF(7.5, 7.5), 4.25, 4.25)
            painter.drawLine(QPointF(10.5, 10.5), QPointF(15, 15))
        elif section == "history":
            painter.drawEllipse(QPointF(9, 9), 6.3, 6.3)
            painter.drawLine(QPointF(9, 5.2), QPointF(9, 9))
            painter.drawLine(QPointF(9, 9), QPointF(12, 10.5))
        elif section == "reports":
            outline = QPainterPath(QPointF(4, 2.5))
            for point in ((10, 2.5), (14, 6.5), (14, 15.5), (4, 15.5)):
                outline.lineTo(*point)
            outline.closeSubpath()
            painter.drawPath(outline)
            for y in (8.5, 11.75):
                painter.drawLine(QPointF(6.5, y), QPointF(11.5, y))
        else:
            painter.drawRoundedRect(QRectF(4.75, 2.5, 8.5, 13), 2, 2)
            painter.drawLine(QPointF(8, 13), QPointF(10, 13))

    return _icon(draw, 18)


def apk_icon() -> QIcon:
    def draw(painter: QPainter) -> None:
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(SURFACE_MUTED))
        painter.drawRoundedRect(QRectF(0, 0, 64, 64), 16, 16)
        painter.setBrush(Qt.NoBrush)
        painter.setPen(_stroke(TEXT_SECONDARY, 1.7))
        document = QPainterPath(QPointF(20.5, 17.5))
        for point in ((35.5, 17.5), (43.5, 25.5), (43.5, 46.5), (20.5, 46.5)):
            document.lineTo(*point)
        document.closeSubpath()
        painter.drawPath(document)
        painter.drawLine(QPointF(35.5, 17.5), QPointF(35.5, 25.5))
        painter.drawLine(QPointF(35.5, 25.5), QPointF(43.5, 25.5))
        painter.drawRoundedRect(QRectF(27.5, 28, 9, 13.5), 2, 2)
        painter.drawLine(QPointF(31, 38.5), QPointF(33, 38.5))

    return _icon(draw, 64)
