from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

from droidtect.domain.scan import CheckStatus, ScanStatus, Severity

WINDOW = "#F6F8FA"
SURFACE = "#FFFFFF"
SURFACE_MUTED = "#F1F4F7"
BORDER = "#DDE3EA"
TEXT = "#182230"
TEXT_SECONDARY = "#475569"
ACCENT = "#2563EB"
ACCENT_SOFT = "#EAF1FF"
ON_ACCENT = "#FFFFFF"
DANGER = "#B42318"
SUCCESS = "#166534"
WARNING = "#92400E"
NEUTRAL = "#64748B"
SEVERITY_COLORS = {
    Severity.CRITICAL: "#7A1B55",
    Severity.HIGH: DANGER,
    Severity.MEDIUM: WARNING,
    Severity.LOW: "#315E9D",
    Severity.INFORMATIONAL: "#334E68",
}
SEVERITY_STYLES = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "active",
    Severity.INFORMATIONAL: "normal",
}
COVERAGE_COLORS = {
    CheckStatus.PASSED: SUCCESS,
    CheckStatus.FINDING_REPORTED: ACCENT,
    CheckStatus.UNSUPPORTED: WARNING,
    CheckStatus.FAILED: DANGER,
    CheckStatus.CANCELLED: NEUTRAL,
    CheckStatus.NOT_APPLICABLE: "#475569",
}
SCAN_STYLES = {
    ScanStatus.RUNNING: "active",
    ScanStatus.COMPLETED: "success",
    ScanStatus.PARTIAL: "warning",
    ScanStatus.FAILED: "error",
    ScanStatus.CANCELLED: "warning",
}


def apply_light_theme(application: QApplication) -> None:
    application.setStyle("Fusion")
    palette = application.palette()
    for role, color in {
        QPalette.Window: WINDOW,
        QPalette.WindowText: TEXT,
        QPalette.Base: SURFACE,
        QPalette.AlternateBase: SURFACE_MUTED,
        QPalette.Text: TEXT,
        QPalette.Button: SURFACE,
        QPalette.ButtonText: TEXT,
        QPalette.PlaceholderText: TEXT_SECONDARY,
        QPalette.Highlight: ACCENT,
        QPalette.HighlightedText: ON_ACCENT,
    }.items():
        palette.setColor(role, QColor(color))
    for role in (QPalette.WindowText, QPalette.Text, QPalette.ButtonText):
        palette.setColor(QPalette.Disabled, role, QColor(TEXT_SECONDARY))
    application.setPalette(palette)
    application.setStyleSheet(f"""
        QWidget#shell {{ background: {WINDOW}; }}
        QLabel {{ color: {TEXT}; font-size: 14px; }}
        QLabel[role="brand"] {{ font-size: 19px; font-weight: 600; }}
        QLabel[role="page-title"] {{ font-size: 28px; font-weight: 600; }}
        QLabel[role="section-title"] {{ font-size: 18px; font-weight: 600; }}
        QLabel[role="identity"] {{ font-size: 18px; font-weight: 600; }}
        QLabel[role="supporting"] {{ color: {TEXT_SECONDARY}; }}
        QLabel[state="error"] {{ color: {DANGER}; }}
        QLabel[state="warning"] {{ color: {WARNING}; }}
        QLabel[role="status"] {{ color: {TEXT_SECONDARY}; font-size: 12px; }}
        QLabel[role="chart-count"] {{ color: {TEXT}; font-weight: 600; }}
        QLabel[role="badge"] {{
            color: {TEXT_SECONDARY}; background: {SURFACE_MUTED}; border-radius: 6px;
            padding: 4px 8px; font-size: 12px; font-weight: 600;
        }}
        QLabel[role="badge"][state="active"] {{ background: {ACCENT_SOFT}; color: #1E40AF; }}
        QLabel[role="badge"][state="success"] {{ background: #E8F5EB; color: {SUCCESS}; }}
        QLabel[role="badge"][state="warning"] {{ background: #FFF2DD; color: {WARNING}; }}
        QLabel[role="badge"][state="error"] {{ background: #FEECEB; color: {DANGER}; }}
        QLabel[role="badge"][state="critical"] {{ background: #F7E8F1; color: #7A1B55; }}
        QFrame#topBar {{ background: {SURFACE}; border-bottom: 1px solid {BORDER}; }}
        QFrame#sidebar {{ background: {SURFACE}; border-right: 1px solid {BORDER}; }}
        QFrame#importPanel, QFrame[role="surface"] {{
            background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 12px;
        }}
        QScrollArea#pageScroll, QScrollArea#pageScroll > QWidget > QWidget {{ background: {WINDOW}; }}
        QScrollArea#pageScroll QScrollBar:vertical {{ background: {SURFACE_MUTED}; width: 12px; border: none; }}
        QScrollArea#pageScroll QScrollBar::handle:vertical {{
            background: #899AAF; min-height: 28px; margin: 2px; border-radius: 4px;
        }}
        QScrollArea#pageScroll QScrollBar::handle:vertical:hover {{ background: {NEUTRAL}; }}
        QScrollArea#pageScroll QScrollBar::add-line:vertical, QScrollArea#pageScroll QScrollBar::sub-line:vertical {{ height: 0px; }}
        QScrollArea#pageScroll QScrollBar::add-page:vertical, QScrollArea#pageScroll QScrollBar::sub-page:vertical {{ background: transparent; }}
        QFrame#statusBar {{ background: {SURFACE}; border-top: 1px solid {BORDER}; }}
        QPushButton {{
            background: {SURFACE}; color: {TEXT}; border: 1px solid {BORDER};
            border-radius: 8px; padding: 6px 14px; font-size: 14px;
        }}
        QPushButton:hover {{ background: {SURFACE_MUTED}; }}
        QPushButton:focus {{ border-color: {ACCENT}; }}
        QPushButton:disabled {{ background: {SURFACE_MUTED}; color: {TEXT_SECONDARY}; }}
        QPushButton[role="primary"] {{
            background: {ACCENT}; color: {ON_ACCENT}; border: 2px solid {ACCENT};
            padding: 7px 14px; font-weight: 600;
        }}
        QPushButton[role="primary"]:hover {{ background: #1D4ED8; }}
        QPushButton[role="primary"]:pressed {{ background: #1E40AF; }}
        QPushButton[role="primary"]:focus {{ border-color: {TEXT}; }}
        QPushButton[role="primary"]:disabled {{
            background: {SURFACE_MUTED}; color: {TEXT_SECONDARY}; border-color: {BORDER};
        }}
        QPushButton[role="nav"] {{
            text-align: left; background: {SURFACE}; color: {TEXT_SECONDARY};
            border: 1px solid transparent; padding: 9px 12px;
        }}
        QPushButton[role="nav"]:hover {{ background: {SURFACE_MUTED}; color: {TEXT}; }}
        QPushButton[role="nav"]:checked {{ background: {ACCENT_SOFT}; color: {TEXT}; font-weight: 600; }}
        QPushButton[role="nav"]:focus {{ border-color: {ACCENT}; }}
        QPushButton[role="nav"]:disabled {{ background: {SURFACE}; color: {NEUTRAL}; }}
        QLineEdit[role="search"] {{
            background: {SURFACE}; color: {TEXT}; border: 1px solid {BORDER};
            border-radius: 8px; padding: 7px 10px; font-size: 14px;
        }}
        QLineEdit[role="search"]:focus {{ border-color: {ACCENT}; }}
        QLineEdit[role="metadata"] {{
            background: {SURFACE_MUTED}; color: {TEXT}; border: 1px solid {BORDER};
            border-radius: 6px; padding: 4px 8px; font-size: 13px;
        }}
        QLineEdit[role="metadata"]:focus {{ border-color: {ACCENT}; }}
        QWidget#metadataSurface {{ background: {SURFACE}; }}
        QTabWidget::pane {{ background: {SURFACE}; border: 1px solid {BORDER}; }}
        QTabBar::tab {{
            background: {SURFACE_MUTED}; color: {TEXT_SECONDARY}; font-size: 14px;
            border: 1px solid {BORDER}; border-bottom-width: 2px;
            border-top-left-radius: 6px; border-top-right-radius: 6px;
            margin-right: 4px; padding: 8px 12px;
        }}
        QTabBar::tab:hover {{ background: {SURFACE}; }}
        QTabBar::tab:selected {{ color: {TEXT}; background: {SURFACE}; border-bottom: 2px solid {ACCENT}; }}
        QTabBar::tab:focus {{ outline: 1px solid {ACCENT}; }}
        QHeaderView::section {{
            background: {SURFACE_MUTED}; color: {TEXT}; border: none;
            border-bottom: 1px solid {BORDER}; padding: 6px 8px;
        }}
        QTableView {{ border: 1px solid {BORDER}; gridline-color: {BORDER}; }}
        QListWidget#reportFindings {{ border: 1px solid {BORDER}; }}
        QListWidget#reportFindings::item {{ padding: 6px; }}
        QPlainTextEdit[role="evidence"] {{ border: 1px solid {BORDER}; padding: 5px; font-size: 13px; }}
        QPlainTextEdit[role="evidence"]:focus {{ border-color: {ACCENT}; }}
        QFrame#signingSummary {{ background: {SURFACE_MUTED}; }}
    """)
