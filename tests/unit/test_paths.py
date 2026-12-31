from pathlib import Path

import pytest
from PySide6.QtCore import QStandardPaths

from droidtect import APP_NAME
from droidtect.config.paths import local_data_directory


def test_local_data_directory_is_scoped_to_the_application(qt_app):
    directory = local_data_directory()
    assert directory.is_absolute()
    assert directory.name == APP_NAME
    assert not directory.is_relative_to(Path.cwd())


@pytest.mark.parametrize("unavailable_path", ["", "relative/data"])
def test_no_fallback_to_a_relative_data_directory(monkeypatch, unavailable_path):
    monkeypatch.setattr(
        QStandardPaths, "writableLocation", lambda location: unavailable_path
    )

    with pytest.raises(
        RuntimeError, match="could not resolve a local user data directory"
    ):
        local_data_directory()
