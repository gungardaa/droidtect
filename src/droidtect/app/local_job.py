from collections.abc import Callable

from PySide6.QtCore import QObject, QThread, Signal, Slot

from droidtect.reports.export import ReportError
from droidtect.storage.history import StorageError


class _Worker(QThread):
    def __init__(self, action: Callable, parent: QObject) -> None:
        super().__init__(parent)
        self._action = action
        self.value = None
        self.error = None

    def run(self) -> None:
        try:
            self.value = self._action()
        except (ReportError, StorageError) as error:
            self.error = str(error)
        except Exception:
            self.error = "Droidtect could not finish the local operation. Try again."


class LocalJob(QObject):
    """One storage or report operation, with callbacks on the desktop thread."""

    idle = Signal()
    started = Signal()

    def __init__(self, parent: QObject) -> None:
        super().__init__(parent)
        self._worker: _Worker | None = None

    @property
    def running(self) -> bool:
        return self._worker is not None

    def start(
        self, action: Callable, success: Callable, failure: Callable[[str], None]
    ) -> None:
        if self.running:
            raise RuntimeError("A local operation is already running.")
        self._success = success
        self._failure = failure
        self._worker = _Worker(action, self)
        self._worker.finished.connect(self._finish)
        self.started.emit()
        self._worker.start()

    @Slot()
    def _finish(self) -> None:
        worker = self._worker
        self._worker = None
        worker.deleteLater()
        if worker.error is None:
            self._success(worker.value)
        else:
            self._failure(worker.error)
        if not self.running:
            self.idle.emit()
