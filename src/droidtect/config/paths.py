from pathlib import Path

from PySide6.QtCore import QStandardPaths


def local_data_directory() -> Path:
    """Resolve Droidtect's user data directory after Qt sets the app name."""
    path = Path(QStandardPaths.writableLocation(QStandardPaths.AppLocalDataLocation))
    if not path.is_absolute():
        raise RuntimeError("Qt could not resolve a local user data directory.")
    return path
