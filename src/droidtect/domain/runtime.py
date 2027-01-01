"""Authorization, coverage and results for a local emulator observation session."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class SignalKind(StrEnum):
    LOG = "App log metadata"
    CRASH = "Java crash markers"
    CONNECTION = "Connection metadata"


class ObservationSource(StrEnum):
    LOGCAT = "Filtered logcat"
    COUNTERS = "Per-app TCP byte counters"
    APP_REPORTED = "Approved app protocol"


class Visibility(StrEnum):
    AVAILABLE = "Available"
    UNSUPPORTED = "Unsupported"
    FAILED = "Failed"
    NOT_SAMPLED = "Not sampled"


class EndReason(StrEnum):
    BLOCKED = "Preflight blocked"
    CANCELLED = "Stopped by user"
    DURATION = "Duration limit reached"
    EVENT_LIMIT = "Event limit reached"
    APP_EXITED = "App process exited"
    DISCONNECTED = "Emulator disconnected or identity changed"
    FAILED = "Session failed"


class CleanupState(StrEnum):
    CONFIRMED = "Local observers stopped"
    INCOMPLETE = "Local observer cleanup unconfirmed"
    NOT_REQUIRED = "No session observers started"


class RuntimeRetention(StrEnum):
    SESSION_ONLY = "Current workspace only"
    THIRTY_DAYS = "Save locally for 30 days"
    UNTIL_DELETED = "Save locally until deleted"


@dataclass(frozen=True, slots=True)
class Emulator:
    serial: str
    transport_id: int
    model: str


@dataclass(frozen=True, slots=True)
class EmulatorIdentity:
    emulator: Emulator
    api_level: int
    boot_id: str


@dataclass(frozen=True, slots=True)
class RuntimeApk:
    package: str
    sha256: str

    def matches(self, package: str | None, sha256: str) -> bool:
        return self.package == package and self.sha256 == sha256


@dataclass(frozen=True, slots=True)
class RuntimeRequest:
    emulator: Emulator
    apk: RuntimeApk
    signals: tuple[SignalKind, ...]
    authorized: bool = False
    duration_seconds: int = 30
    event_limit: int = 100
    retention: RuntimeRetention = RuntimeRetention.SESSION_ONLY


@dataclass(frozen=True, slots=True)
class ObservationCoverage:
    signal: SignalKind
    visibility: Visibility
    detail: str
    source: ObservationSource | None = None


@dataclass(frozen=True, slots=True)
class Preflight:
    ready: bool
    detail: str
    identity: EmulatorIdentity | None = None
    adb_version: str | None = None
    coverage: tuple[ObservationCoverage, ...] = ()
    pid: int | None = None
    uid: int | None = None
    request: RuntimeRequest | None = None


@dataclass(frozen=True, slots=True)
class RuntimeObservation:
    signal: SignalKind
    detail: str
    observed_at: datetime


@dataclass(frozen=True, slots=True)
class RuntimeResult:
    session_id: str
    request: RuntimeRequest
    preflight: Preflight
    started_at: datetime | None
    ended_at: datetime
    reason: EndReason
    detail: str
    cleanup: CleanupState
    coverage: tuple[ObservationCoverage, ...] = ()
    observations: tuple[RuntimeObservation, ...] = ()


@dataclass(frozen=True, slots=True)
class RuntimeSummary:
    session_id: str
    apk: RuntimeApk
    retention: RuntimeRetention
    started_at: datetime
    ended_at: datetime
    reason: EndReason
    cleanup: CleanupState
    event_count: int


@dataclass(frozen=True, slots=True)
class RuntimeSession:
    """Reviewable metadata, without reusable consent or device/process identifiers."""

    summary: RuntimeSummary
    api_level: int
    adb_version: str
    adapter_version: str
    duration_seconds: int
    event_limit: int
    coverage: tuple[ObservationCoverage, ...]
    observations: tuple[RuntimeObservation, ...]

    @classmethod
    def from_result(
        cls, result: RuntimeResult, adapter_version: str
    ) -> "RuntimeSession":
        if (
            not result.request.authorized
            or not result.preflight.ready
            or result.preflight.request != result.request
            or result.preflight.identity is None
            or result.started_at is None
        ):
            raise ValueError("Only an authorized, started session can be reviewed.")
        return cls(
            RuntimeSummary(
                result.session_id,
                result.request.apk,
                result.request.retention,
                result.started_at,
                result.ended_at,
                result.reason,
                result.cleanup,
                len(result.observations),
            ),
            result.preflight.identity.api_level,
            result.preflight.adb_version or "Unknown",
            adapter_version,
            result.request.duration_seconds,
            result.request.event_limit,
            result.coverage,
            result.observations,
        )
