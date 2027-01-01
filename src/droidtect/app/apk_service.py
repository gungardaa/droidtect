"""Inspect one APK in the local worker process."""

import os
import stat
import zipfile
import zlib
from collections.abc import Callable
from hashlib import sha256
from importlib.metadata import version
from io import BytesIO
from pathlib import Path
from threading import Event
from typing import BinaryIO

from droidtect.domain.apk import (
    ApkErrorCode,
    ApkInspection,
    ApkInspectionError,
    ApkLimits,
)
from droidtect.engine.apk_archive import CHUNK_BYTES, check_directory, read_inventory


def copy_snapshot(
    path: Path, target: BinaryIO, limit: int, check_cancelled: Callable[[], None]
) -> tuple[str, int]:
    digest = sha256()
    size = 0
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise ApkInspectionError(
                ApkErrorCode.INVALID_INPUT, "Choose a regular local APK file."
            )
        with os.fdopen(os.open(path, flags), "rb") as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ApkInspectionError(
                    ApkErrorCode.INVALID_INPUT, "Choose a regular local APK file."
                )
            if before.st_size > limit:
                raise ApkInspectionError(
                    ApkErrorCode.RESOURCE_LIMIT, "The APK exceeds the file size limit."
                )
            while chunk := source.read(min(CHUNK_BYTES, limit - size + 1)):
                check_cancelled()
                size += len(chunk)
                if size > limit:
                    raise ApkInspectionError(
                        ApkErrorCode.RESOURCE_LIMIT,
                        "The APK exceeds the file size limit.",
                    )
                digest.update(chunk)
                target.write(chunk)
            after = os.fstat(source.fileno())
            if size != before.st_size or (
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
            ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ApkInspectionError(
                    ApkErrorCode.INVALID_INPUT,
                    "The APK changed while being read. Select it again.",
                )
    except FileNotFoundError:
        raise ApkInspectionError(
            ApkErrorCode.INVALID_INPUT, "The selected APK could not be found."
        ) from None
    except (OSError, ValueError):
        raise ApkInspectionError(
            ApkErrorCode.INVALID_INPUT, "Droidtect could not read the selected APK."
        ) from None
    return digest.hexdigest(), size


def inspect_apk(
    path: Path, limits: ApkLimits = ApkLimits(), cancellation: Event | None = None
) -> ApkInspection:
    def check_cancelled() -> None:
        if cancellation is not None and cancellation.is_set():
            raise ApkInspectionError(ApkErrorCode.CANCELLED, "APK import cancelled.")

    check_cancelled()
    if path.suffix.lower() != ".apk":
        raise ApkInspectionError(
            ApkErrorCode.UNSUPPORTED_INPUT, "Select one .apk file to inspect."
        )
    if os.name == "nt":
        drive = path.drive.removeprefix("\\\\?\\")
        if drive.startswith("\\\\") or (
            path.drive.startswith("\\\\") and drive[1:2] != ":"
        ):
            raise ApkInspectionError(
                ApkErrorCode.UNSUPPORTED_INPUT, "Choose an APK from a local drive."
            )

    try:
        from droidtect.engine.adapters.androguard_apk import read_manifest, read_signing
    except ImportError:
        raise ApkInspectionError(
            ApkErrorCode.MISSING_TOOL,
            "The APK parser is unavailable. Run `uv sync --locked` and try again.",
        ) from None

    with BytesIO() as snapshot:
        digest, size = copy_snapshot(
            path, snapshot, limits.input_bytes, check_cancelled
        )
        try:
            directory_offset, expected_count = check_directory(snapshot, limits)
            with zipfile.ZipFile(snapshot) as archive:
                manifest_bytes, inventory = read_inventory(
                    archive, expected_count, limits, check_cancelled
                )
                check_cancelled()
                manifest = read_manifest(manifest_bytes, limits.entries)
                check_cancelled()
                signing = read_signing(
                    snapshot, archive, directory_offset, limits.signing_bytes
                )
        except (
            zipfile.BadZipFile,
            EOFError,
            NotImplementedError,
            UnicodeError,
            zlib.error,
        ):
            raise ApkInspectionError(
                ApkErrorCode.INVALID_INPUT,
                "The APK archive is damaged or incomplete. Select a fresh copy.",
            ) from None
    check_cancelled()
    tool_versions = tuple(
        (package, version(package)) for package in ("androguard", "cryptography")
    )
    return ApkInspection(
        path.name, size, digest, manifest, signing, inventory, tool_versions
    )
