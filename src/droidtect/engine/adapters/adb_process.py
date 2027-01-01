"""Bounded local ADB client subprocesses. Output stays in memory."""

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Thread
from time import monotonic


class AdbError(Exception):
    pass


class AdbCancelled(AdbError):
    pass


class AdbTimedOut(AdbError):
    pass


class AdbCleanupError(AdbError):
    pass


@dataclass(frozen=True, slots=True)
class CommandResult:
    code: int
    output: str


@dataclass(frozen=True, slots=True)
class CommandBudget:
    cancel: Event
    deadline: float

    def remaining(self) -> float:
        if self.cancel.is_set():
            raise AdbCancelled("The operation was cancelled.")
        remaining = self.deadline - monotonic()
        if remaining <= 0:
            raise AdbTimedOut("The operation reached its time limit.")
        return remaining


class AdbProcess:
    def __init__(self, executable: Path) -> None:
        try:
            path = executable.resolve(strict=True)
        except OSError:
            raise AdbError(
                "Choose the local Android SDK Platform-Tools adb executable."
            ) from None
        if (
            not executable.is_absolute()
            or executable.drive.startswith("\\\\")
            or path.drive.startswith("\\\\")
            or path.name.lower() not in ("adb", "adb.exe")
            or not path.is_file()
        ):
            raise AdbError(
                "Choose the local Android SDK Platform-Tools adb executable."
            )
        self.executable = path
        self.cleanup_complete = True

    def run(
        self,
        arguments: tuple[str, ...],
        budget: CommandBudget,
        *,
        max_bytes: int = 16_384,
        timeout: float = 3.0,
    ) -> CommandResult:
        allowed = min(timeout, budget.remaining())
        env = {
            name: value
            for name, value in os.environ.items()
            if name.upper()
            not in (
                "ADB_SERVER_SOCKET",
                "ANDROID_ADB_SERVER_ADDRESS",
                "ANDROID_ADB_SERVER_PORT",
                "ANDROID_SERIAL",
            )
        }
        env["ADB_MDNS_AUTO_CONNECT"] = "0"
        try:
            process = subprocess.Popen(
                (str(self.executable), "-H", "127.0.0.1", "-P", "5037", *arguments),
                cwd=self.executable.parent,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                shell=False,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError:
            raise AdbError("Droidtect could not start the local ADB client.") from None

        buffer = bytearray()
        overflow, read_error = Event(), Event()
        stdout = process.stdout

        def read_output() -> None:
            try:
                while block := stdout.read1(min(8192, max_bytes + 1 - len(buffer))):
                    buffer.extend(block)
                    if len(buffer) > max_bytes:
                        overflow.set()
                        break
            except OSError:
                read_error.set()
            finally:
                stdout.close()

        reader = Thread(target=read_output, daemon=True, name="droidtect-adb-output")
        started = False
        deadline = monotonic() + allowed
        try:
            reader.start()
            started = True
            while process.poll() is None:
                if overflow.is_set():
                    raise AdbError("ADB output exceeded the bounded capture limit.")
                budget.remaining()
                if monotonic() >= deadline:
                    raise AdbTimedOut("An ADB command reached its time limit.")
                budget.cancel.wait(0.04)
        finally:
            self._finish(process, reader, started)

        if overflow.is_set():
            raise AdbError("ADB output exceeded the bounded capture limit.")
        if read_error.is_set():
            raise AdbError("ADB client output could not be read.")
        return CommandResult(process.returncode, buffer.decode("utf-8", "replace"))

    def _finish(self, process: subprocess.Popen, reader: Thread, started: bool) -> None:
        if process.poll() is None:
            try:
                process.kill()
                process.wait(timeout=0.5)
            except (OSError, subprocess.TimeoutExpired):
                self.cleanup_complete = False
        if started:
            reader.join(timeout=0.5)
            if reader.is_alive():
                self.cleanup_complete = False
        else:
            process.stdout.close()
        if not self.cleanup_complete:
            raise AdbCleanupError(
                "Droidtect could not confirm that its local ADB client stopped."
            )
