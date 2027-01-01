"""Versioned Java CLI adapter for the official JADX 1.5.3 distribution."""

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from threading import Event
from time import monotonic
from zipfile import BadZipFile, ZipFile

from droidtect.domain.apk import MIB
from droidtect.domain.scan import CheckStatus, SourceAnalysis, SourceUnit

ADAPTER_VERSION = "1.0.0"
SUPPORTED_VERSION = "1.5.3"
_DEX = re.compile(r"classes(?:[1-9][0-9]{0,2})?\.dex\Z")
_MAGIC = re.compile(rb"dex\n[0-9]{3}\x00")
_MAX_SOURCE_BYTES = 12 * MIB
_MAX_UNIT_BYTES = 512 * 1024
_MAX_TREE_ENTRIES = 4_096


class _Unavailable(Exception):
    def __init__(self, status: CheckStatus, reason: str) -> None:
        super().__init__(reason)
        self.status = status


def _unsupported(reason: str) -> _Unavailable:
    return _Unavailable(CheckStatus.UNSUPPORTED, reason)


def _dex_files(snapshot: Path, work: Path, cancellation: Event) -> list[Path]:
    with ZipFile(snapshot) as archive:
        entries = [
            entry for entry in archive.infolist() if _DEX.fullmatch(entry.filename)
        ]
        if not entries:
            raise _unsupported("The APK has no supported top-level DEX members.")
        if len(entries) > 16 or sum(entry.file_size for entry in entries) > 64 * MIB:
            raise _unsupported("The APK exceeds the JADX input limit for DEX members.")
        result = []
        for index, entry in enumerate(entries):
            path = work / f"input-{index}.dex"
            with archive.open(entry) as source, path.open("xb") as destination:
                header = source.read(8)
                if not _MAGIC.fullmatch(header):
                    raise _unsupported("A DEX member has an unsupported header.")
                destination.write(header)
                while chunk := source.read(131_072):
                    if cancellation.is_set():
                        raise _Unavailable(
                            CheckStatus.CANCELLED, "JADX preparation was cancelled."
                        )
                    destination.write(chunk)
            result.append(path)
    return result


def _outputs(root: Path) -> list[Path]:
    if not root.exists():
        return []
    if root.is_symlink() or root.is_junction() or not root.is_dir():
        raise _unsupported("JADX created an unsupported output directory.")
    files = []
    total = count = 0
    pending = [root]
    while pending:
        directory = pending.pop()
        for item in directory.iterdir():
            count += 1
            if count > _MAX_TREE_ENTRIES:
                raise _unsupported("JADX exceeded the bounded source output inventory.")
            info = item.lstat()
            if item.is_symlink() or item.is_junction():
                raise _unsupported("JADX output contained a link.")
            if stat.S_ISDIR(info.st_mode):
                pending.append(item)
            elif stat.S_ISREG(info.st_mode):
                total += info.st_size
                if total > _MAX_SOURCE_BYTES or info.st_size > _MAX_UNIT_BYTES:
                    raise _unsupported("JADX exceeded the bounded source output size.")
                if item.suffix == ".java":
                    files.append(item)
            else:
                raise _unsupported("JADX output contained an unsupported file.")
    return sorted(files)


def _environment(work: Path) -> dict[str, str]:
    blocked = {"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH"}
    env = {
        key: value for key, value in os.environ.items() if key.upper() not in blocked
    }
    for key in (
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "TEMP",
        "TMP",
        "TMPDIR",
    ):
        env[key] = str(work)
    return env


def _run(
    args: list[str],
    work: Path,
    cancellation: Event,
    seconds: float,
    output: Path | None = None,
) -> int:
    log = work / "version.txt"
    with log.open("wb") if output is None else open(os.devnull, "wb") as message:
        with subprocess.Popen(
            args,
            cwd=work,
            env=_environment(work),
            stdin=subprocess.DEVNULL,
            stdout=message,
            stderr=subprocess.DEVNULL,
            shell=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ) as process:
            try:
                deadline = monotonic() + seconds
                while process.poll() is None:
                    if cancellation.wait(0.08):
                        raise _Unavailable(CheckStatus.CANCELLED, "JADX was cancelled.")
                    if monotonic() >= deadline:
                        raise _Unavailable(
                            CheckStatus.FAILED, "JADX reached its separate time limit."
                        )
                    if output is not None:
                        _outputs(output)
                    elif log.stat().st_size > 2_048:
                        raise _unsupported(
                            "JADX did not return a supported version response."
                        )
                return process.returncode
            finally:
                if process.poll() is None:
                    process.kill()


def decompile(
    jar: Path, snapshot: Path, work: Path, cancellation: Event
) -> SourceAnalysis:
    """Run a trusted local CLI JAR with bounded, normalized DEX inputs."""
    seen_version = None
    try:
        if cancellation.is_set():
            return SourceAnalysis(CheckStatus.CANCELLED, "JADX was cancelled.")
        if not jar.is_absolute():
            raise _unsupported(
                "Select the local CLI JAR from the official JADX distribution."
            )
        jar = jar.resolve()
        if (
            jar.drive.startswith("\\\\")
            or jar.suffix.lower() != ".jar"
            or os.pathsep in str(jar)
            or "*" in str(jar)
            or not jar.is_file()
        ):
            raise _unsupported(
                "Select the local CLI JAR from the official JADX distribution."
            )
        java = shutil.which("java")
        if java is None:
            raise _unsupported("A compatible local Java runtime is unavailable.")
        dex_files = _dex_files(snapshot, work, cancellation)
        base = [
            str(Path(java).resolve()),
            "-Xmx512m",
            "-XX:ActiveProcessorCount=2",
            f"-Duser.home={work}",
            f"-Djava.io.tmpdir={work}",
            "-cp",
            str(jar),
            "jadx.cli.JadxCLI",
        ]
        if _run([*base, "--version"], work, cancellation, 10.0):
            raise _unsupported("The selected JAR could not run the supported JADX CLI.")
        with (work / "version.txt").open("rb") as log:
            reply = log.read(2_049).strip()
        if reply != SUPPORTED_VERSION.encode("ascii"):
            raise _unsupported(f"This adapter supports JADX {SUPPORTED_VERSION}.")
        seen_version = SUPPORTED_VERSION
        output = work / "sources"
        if _run(
            [
                *base,
                "--no-res",
                "--threads-count",
                "1",
                "--output-dir-src",
                str(output),
                "--output-dir",
                str(work / "output"),
                *(str(path) for path in dex_files),
            ],
            work,
            cancellation,
            30.0,
            output,
        ):
            raise _Unavailable(
                CheckStatus.FAILED, "JADX did not complete source-like generation."
            )
        files = _outputs(output)
        if not files:
            raise _unsupported("JADX generated no usable Java source-like units.")
        units = []
        for path in files:
            if cancellation.is_set():
                raise _Unavailable(CheckStatus.CANCELLED, "JADX was cancelled.")
            with path.open("rb") as stream:
                data = stream.read(_MAX_UNIT_BYTES + 1)
            if len(data) > _MAX_UNIT_BYTES:
                raise _unsupported("A source-like unit exceeded the output limit.")
            units.append(SourceUnit(data.decode("utf-8")))
        return SourceAnalysis(
            CheckStatus.PASSED,
            "Bounded source-like output is available.",
            tuple(units),
            seen_version,
        )
    except _Unavailable as error:
        return SourceAnalysis(error.status, str(error), tool_version=seen_version)
    except (BadZipFile, OSError, ValueError):
        return SourceAnalysis(
            CheckStatus.FAILED,
            "Droidtect could not prepare or read the local JADX output.",
            tool_version=seen_version,
        )
