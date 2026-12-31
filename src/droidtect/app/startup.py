import sys

from droidtect import APP_NAME


def main() -> int:
    """Launch the desktop application and report initialization errors safely."""
    try:
        from PySide6.QtWidgets import QApplication, QMessageBox
    except ImportError:
        print(
            "Droidtect could not load Qt. Run `uv sync --locked` and try again.",
            file=sys.stderr,
        )
        return 1

    application = None
    try:
        from droidtect.ui.main_window import MainWindow
        from droidtect.ui.theme import apply_light_theme

        application = QApplication(sys.argv)
        application.setApplicationName(APP_NAME)
        apply_light_theme(application)
        window = MainWindow()
        window.show()
    except Exception:
        message = "Droidtect could not open the workspace. Restart the application and try again."
        print(message, file=sys.stderr)
        if application is not None:
            QMessageBox.critical(None, APP_NAME, message)
        return 1

    return application.exec()
