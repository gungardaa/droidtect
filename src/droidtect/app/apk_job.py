"""Run the APK worker outside the GUI thread with a bounded lifetime."""

import json
import sys
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QProcessEnvironment, QTimer, Signal

from droidtect.app.apk_protocol import MAX_REPLY_BYTES, decode_reply
from droidtect.domain.apk import ApkErrorCode, ApkInspectionError


class ApkJob(QObject):
    succeeded = Signal(object)
    failed = Signal(object)

    def __init__(
        self, parent: QObject | None = None, *, timeout_ms: int = 30_000
    ) -> None:
        super().__init__(parent)
        self._timeout_ms = timeout_ms
        self._process = QProcess(self)
        environment = QProcessEnvironment.systemEnvironment()
        environment.insert("LOGURU_LEVEL", "CRITICAL")
        self._process.setProcessEnvironment(environment)
        self._process.setStandardErrorFile(QProcess.nullDevice())
        self._process.started.connect(self._send_request)
        self._process.readyReadStandardOutput.connect(self._read_output)
        self._process.finished.connect(self._finished)
        self._process.errorOccurred.connect(self._process_error)
        self._timer = QTimer(self, singleShot=True)
        self._timer.timeout.connect(self._timeout)
        self._cancel_timer = QTimer(self, singleShot=True)
        self._cancel_timer.timeout.connect(self._process.kill)
        self.running = False
        self._output = bytearray()
        self._request = b""
        self._failure: ApkInspectionError | None = None

    def start(self, path: str) -> None:
        if self.running:
            return
        self.running = True
        self._failure = None
        self._output.clear()
        self._request = json.dumps({"path": path}).encode("ascii") + b"\n"
        executable = Path(sys.executable)
        if executable.name.lower() == "pythonw.exe":
            executable = executable.with_name("python.exe")
        self._timer.start(self._timeout_ms)
        self._process.start(
            str(executable), ["-I", "-B", "-m", "droidtect.app._apk_worker"]
        )

    def cancel(self) -> None:
        if not self.running or self._failure is not None:
            return
        self._failure = ApkInspectionError(
            ApkErrorCode.CANCELLED, "APK import cancelled."
        )
        self._timer.stop()
        if self._process.state() == QProcess.Running:
            self._process.write(b"!")
        self._cancel_timer.start(300)

    def _send_request(self) -> None:
        if self._failure is None:
            self._process.write(self._request)
        self._request = b""

    def _read_output(self) -> None:
        chunk = bytes(self._process.readAllStandardOutput())
        if self._failure is not None:
            return
        if len(self._output) + len(chunk) > MAX_REPLY_BYTES:
            self._failure = ApkInspectionError(
                ApkErrorCode.RESOURCE_LIMIT,
                "The APK metadata exceeds the import limit.",
            )
            self._process.kill()
        else:
            self._output.extend(chunk)

    def _timeout(self) -> None:
        self._failure = ApkInspectionError(
            ApkErrorCode.TOOL_TIMEOUT, "APK inspection timed out. Try a smaller APK."
        )
        self._process.kill()

    def _process_error(self, error: QProcess.ProcessError) -> None:
        if error == QProcess.FailedToStart and self.running:
            self._finish_error(
                self._failure
                or ApkInspectionError(
                    ApkErrorCode.WORKER_FAILED,
                    "Droidtect could not start the APK worker. Restart the application.",
                )
            )

    def _reset(self) -> None:
        self.running = False
        self._timer.stop()
        self._cancel_timer.stop()
        self._request = b""
        self._output.clear()

    def _finish_error(self, error: ApkInspectionError) -> None:
        self._reset()
        self.failed.emit(error)

    def _finished(self, exit_code: int, exit_status: QProcess.ExitStatus) -> None:
        if not self.running:
            return
        self._read_output()
        if self._failure is not None:
            self._finish_error(self._failure)
            return
        try:
            if exit_code or exit_status != QProcess.NormalExit:
                raise ValueError("APK worker exited unexpectedly")
            inspection = decode_reply(bytes(self._output))
        except ApkInspectionError as error:
            self._finish_error(error)
        except (KeyError, TypeError, ValueError, RecursionError):
            self._finish_error(
                ApkInspectionError(
                    ApkErrorCode.WORKER_FAILED,
                    "The APK worker stopped unexpectedly. Try importing the APK again.",
                )
            )
        else:
            self._reset()
            self.succeeded.emit(inspection)
