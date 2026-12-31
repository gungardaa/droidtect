from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from droidtect.domain.apk import ApkInspection
from droidtect.domain.scan import ScanResult, ScanStatus


class Retention(StrEnum):
    UNTIL_DELETED = "Until deleted"
    THIRTY_DAYS = "30 days"
    SESSION = "This session only"


@dataclass(frozen=True, slots=True)
class ApkIdentity:
    filename: str
    sha256: str
    size_bytes: int
    package_name: str | None
    version_name: str | None
    version_code: int | None
    min_sdk: int | None
    target_sdk: int | None

    @classmethod
    def from_inspection(cls, apk: ApkInspection, package: str | None) -> "ApkIdentity":
        manifest = apk.manifest
        return cls(
            apk.filename,
            apk.sha256,
            apk.size_bytes,
            package,
            manifest.version_name,
            manifest.version_code,
            manifest.min_sdk,
            manifest.target_sdk,
        )

    @property
    def version(self) -> str:
        if self.version_name:
            return self.version_name
        return str(self.version_code) if self.version_code is not None else "Unknown"


@dataclass(frozen=True, slots=True)
class ScanRecord:
    apk: ApkIdentity
    result: ScanResult


@dataclass(frozen=True, slots=True)
class HistoryEntry:
    scan_id: str
    apk: ApkIdentity
    profile: str
    mode: str
    status: ScanStatus
    started_at: datetime
    finding_count: int
    expires_at: datetime | None
