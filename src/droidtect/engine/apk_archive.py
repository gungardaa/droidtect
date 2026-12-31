"""Validate and read the ZIP structure of a bounded APK snapshot."""

import stat
import zipfile
from collections.abc import Callable
from io import BytesIO

from droidtect.domain.apk import ApkEntry, ApkErrorCode, ApkInspectionError, ApkLimits

MANIFEST_NAME = "AndroidManifest.xml"
CHUNK_BYTES = 1024 * 1024
BASIC_ZIP_METHODS = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}


def check_directory(snapshot: BytesIO, limits: ApkLimits) -> tuple[int, int]:
    snapshot.seek(0)
    if snapshot.read(4) != b"PK\x03\x04":
        raise ApkInspectionError(
            ApkErrorCode.INVALID_INPUT, "This file is not an APK archive."
        )

    # Python 3.12's ZIP reader uses this same locator. Check allocation bounds
    # before ZipFile reads the central directory and creates ZipInfo objects.
    end = zipfile._EndRecData(snapshot)
    if end is None:
        raise zipfile.BadZipFile("Missing central directory")
    if (
        end[zipfile._ECD_SIGNATURE] != zipfile.stringEndArchive
        or end[zipfile._ECD_DISK_NUMBER]
        or end[zipfile._ECD_DISK_START]
    ):
        raise ApkInspectionError(
            ApkErrorCode.UNSUPPORTED_INPUT,
            "Choose a standalone APK in a standard ZIP archive.",
        )
    count = end[zipfile._ECD_ENTRIES_TOTAL]
    length = end[zipfile._ECD_SIZE]
    offset = end[zipfile._ECD_OFFSET]
    if count > limits.entries or length > limits.directory_bytes:
        raise ApkInspectionError(
            ApkErrorCode.RESOURCE_LIMIT,
            "The APK file inventory exceeds the import limit.",
        )
    if (
        offset < 4
        or offset + length != end[zipfile._ECD_LOCATION]
        or count != end[zipfile._ECD_ENTRIES_THIS_DISK]
    ):
        raise zipfile.BadZipFile("Inconsistent central directory")
    return offset, count


def _check_entry(info: zipfile.ZipInfo) -> None:
    # ZipInfo.filename can discard a NUL suffix or normalize backslashes.
    name = info.orig_filename
    parts = name.removesuffix("/").split("/")
    if (
        len(name) > 1024
        or any(part in ("", ".", "..") for part in parts)
        or "\\" in name
        or ":" in name
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        raise ApkInspectionError(
            ApkErrorCode.INVALID_INPUT, "The APK contains an unsafe archive path."
        )
    kind = stat.S_IFMT(info.external_attr >> 16) if info.create_system == 3 else 0
    if kind not in (0, stat.S_IFREG, stat.S_IFDIR) or info.external_attr & 0x400:
        raise ApkInspectionError(
            ApkErrorCode.INVALID_INPUT,
            "The APK contains a link or a special archive entry.",
        )
    if info.flag_bits & 1 or info.compress_type not in BASIC_ZIP_METHODS:
        raise ApkInspectionError(
            ApkErrorCode.UNSUPPORTED_INPUT,
            "The APK uses encryption or an unsupported ZIP method.",
        )
    if info.is_dir() and info.file_size:
        raise zipfile.BadZipFile("Directory entry contains data")


def read_inventory(
    archive: zipfile.ZipFile,
    expected_count: int,
    limits: ApkLimits,
    check_cancelled: Callable[[], None],
) -> tuple[bytes, tuple[ApkEntry, ...]]:
    members = archive.infolist()
    if len(members) > limits.entries:
        raise ApkInspectionError(
            ApkErrorCode.RESOURCE_LIMIT,
            "The APK file inventory exceeds the import limit.",
        )
    if len(members) != expected_count:
        raise zipfile.BadZipFile("Inconsistent file count")
    seen = set()
    for item in members:
        _check_entry(item)
        if item.filename in seen:
            raise ApkInspectionError(
                ApkErrorCode.INVALID_INPUT, "The APK contains duplicate archive paths."
            )
        seen.add(item.filename)
    if MANIFEST_NAME not in seen:
        raise ApkInspectionError(
            ApkErrorCode.UNSUPPORTED_INPUT,
            "Choose an APK with an AndroidManifest.xml at its root.",
        )
    if sum(item.file_size for item in members) > limits.expanded_bytes:
        raise ApkInspectionError(
            ApkErrorCode.RESOURCE_LIMIT, "The APK expands beyond the import limit."
        )
    if archive.getinfo(MANIFEST_NAME).file_size > limits.manifest_bytes:
        raise ApkInspectionError(
            ApkErrorCode.RESOURCE_LIMIT,
            "The Android manifest exceeds the import limit.",
        )

    manifest = b""
    expanded = 0
    for item in members:
        check_cancelled()
        with archive.open(item) as source:
            if item.filename == MANIFEST_NAME:
                manifest = source.read()
                expanded += len(manifest)
            else:
                while chunk := source.read(CHUNK_BYTES):
                    check_cancelled()
                    expanded += len(chunk)
            if source.tell() != item.file_size:
                raise zipfile.BadZipFile("Inconsistent member size")
        if expanded > limits.expanded_bytes:
            raise ApkInspectionError(
                ApkErrorCode.RESOURCE_LIMIT, "The APK expands beyond the import limit."
            )
    return manifest, tuple(
        ApkEntry(item.filename, item.file_size, item.compress_size) for item in members
    )
