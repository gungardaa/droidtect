"""Bounded, explicitly authorized observation sessions for a chosen emulator."""

import re
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from threading import Event
from time import monotonic
from typing import Protocol
from uuid import uuid4

from droidtect.domain.runtime import (
    CleanupState,
    Emulator,
    EmulatorIdentity,
    EndReason,
    ObservationCoverage,
    ObservationSource,
    Preflight,
    RuntimeApk,
    RuntimeObservation,
    RuntimeRequest,
    RuntimeResult,
    RuntimeRetention,
    SignalKind,
    Visibility,
)
from droidtect.engine.adapters.adb import DeviceDisconnected, valid_apk, valid_emulator
from droidtect.engine.adapters.adb_process import (
    AdbCancelled,
    AdbCleanupError,
    AdbError,
    AdbTimedOut,
    CommandBudget,
)

_LOG_LINE = re.compile(
    r"(?P<epoch>\d{10}\.\d{3,9})\s+(?P<pid>\d{1,7})\s+(?P<tid>\d{1,7})\s+"
    r"(?P<level>[VDIWEFA])\s+(?P<tag>[^:\n]{1,96})\s*:\s?(?P<message>.*)\Z"
)
_LEVEL = {
    "V": "verbose",
    "D": "debug",
    "I": "info",
    "W": "warning",
    "E": "error",
    "F": "fatal",
    "A": "assert",
}
_BUFFERS = {SignalKind.LOG: "main", SignalKind.CRASH: "crash"}
_REPORTER_TAG = "DroidtectRuntime"
_REPORTER_READY = "connection-metadata-v1 ready"
_CONNECTION_STATES = {
    "connection-metadata-v1 tcp opened": "opened a TCP connection",
    "connection-metadata-v1 tcp closed": "closed a TCP connection",
    "connection-metadata-v1 udp opened": "opened a UDP socket",
    "connection-metadata-v1 udp closed": "closed a UDP socket",
}
_INTERRUPTS = (AdbCancelled, AdbCleanupError, DeviceDisconnected)


class SessionDevice(Protocol):
    @property
    def clean(self) -> bool: ...
    def version(self, budget: CommandBudget) -> str: ...
    def identity(self, device: Emulator, budget: CommandBudget) -> EmulatorIdentity: ...
    def verify_identity(
        self, expected: EmulatorIdentity, budget: CommandBudget
    ) -> None: ...
    def verified_app(
        self, device: Emulator, apk: RuntimeApk, budget: CommandBudget
    ) -> tuple[int, int]: ...
    def logcat_supports_scope(
        self, device: Emulator, budget: CommandBudget
    ) -> bool: ...
    def uid_is_unique(
        self, device: Emulator, uid: int, package: str, budget: CommandBudget
    ) -> bool: ...
    def tcp_counters(
        self, device: Emulator, uid: int, budget: CommandBudget
    ) -> tuple[int, int] | None: ...
    def device_time(self, device: Emulator, budget: CommandBudget) -> datetime: ...
    def pid(
        self, device: Emulator, package: str, budget: CommandBudget
    ) -> int | None: ...
    def log_window(
        self, device: Emulator, buffer: str, uid: int, pid: int, budget: CommandBudget
    ) -> str: ...


def _request_error(request: RuntimeRequest) -> str:
    if request.authorized is not True:
        return "Confirm authorization for this dedicated emulator and imported APK."
    if not valid_emulator(request.emulator):
        return "Select an online local Android emulator explicitly."
    if not valid_apk(request.apk):
        return "Import an APK with a supported Android package identity."
    if (
        not request.signals
        or len(request.signals) > len(SignalKind)
        or any(not isinstance(signal, SignalKind) for signal in request.signals)
        or len(set(request.signals)) != len(request.signals)
    ):
        return "Select one or more supported observation signals."
    if (
        type(request.duration_seconds) is not int
        or not 1 <= request.duration_seconds <= 120
        or type(request.event_limit) is not int
        or not 1 <= request.event_limit <= 500
    ):
        return "Choose a duration of 1–120 seconds and an event limit of 1–500."
    if not isinstance(request.retention, RuntimeRetention):
        return "Choose a supported local retention preference."
    return ""


def preflight(
    adapter: SessionDevice, request: RuntimeRequest, cancel: Event
) -> Preflight:
    problem = _request_error(request)
    if problem:
        return Preflight(False, problem)
    budget = CommandBudget(cancel, monotonic() + 25)
    identity = version = None
    try:
        budget.remaining()
        version = adapter.version(budget)
        identity = adapter.identity(request.emulator, budget)
        if identity.emulator != request.emulator:
            return Preflight(False, "The selected emulator identity changed.")
        uid, pid = adapter.verified_app(request.emulator, request.apk, budget)
        coverage = _preflight_signals(adapter, request, uid, pid, budget)
        available = any(item.visibility == Visibility.AVAILABLE for item in coverage)
        return Preflight(
            available,
            "Ready. The selected emulator and installed APK digest were checked."
            if available
            else "None of the selected signals is available on this emulator.",
            identity,
            version,
            coverage,
            pid,
            uid,
            request if available else None,
        )
    except AdbError as error:
        return Preflight(False, str(error), identity, version)


def _preflight_signals(
    adapter: SessionDevice,
    request: RuntimeRequest,
    uid: int,
    pid: int,
    budget: CommandBudget,
) -> tuple[ObservationCoverage, ...]:
    log_error = ""
    try:
        log_scope = adapter.logcat_supports_scope(request.emulator, budget)
    except _INTERRUPTS:
        raise
    except AdbError as error:
        budget.remaining()
        log_scope = False
        log_error = str(error)
    result = []
    for signal in request.signals:
        if signal == SignalKind.CONNECTION:
            result.append(
                _connection_coverage(adapter, request, uid, pid, log_scope, budget)
            )
        else:
            detail = (
                (
                    "Only timestamp and priority from recent app PID/UID-filtered log entries."
                    if signal == SignalKind.LOG
                    else "Only AndroidRuntime fatal-exception markers in the app PID/UID-filtered crash buffer."
                )
                if log_scope
                else log_error
                or "The emulator's logcat does not advertise both PID and UID filters."
            )
            result.append(
                ObservationCoverage(
                    signal,
                    Visibility.AVAILABLE
                    if log_scope
                    else Visibility.FAILED
                    if log_error
                    else Visibility.UNSUPPORTED,
                    detail,
                    ObservationSource.LOGCAT if log_scope else None,
                )
            )
    return tuple(result)


def _connection_coverage(
    adapter, request, uid, pid, log_scope, budget
) -> ObservationCoverage:
    counter_error = ""
    try:
        counters_visible = (
            adapter.uid_is_unique(request.emulator, uid, request.apk.package, budget)
            and adapter.tcp_counters(request.emulator, uid, budget) is not None
        )
    except _INTERRUPTS:
        raise
    except AdbError as error:
        budget.remaining()
        counters_visible = False
        counter_error = str(error)
    if counters_visible:
        return ObservationCoverage(
            SignalKind.CONNECTION,
            Visibility.AVAILABLE,
            "Scoped aggregate sent and received bytes. Connection peers and payloads are outside scope.",
            ObservationSource.COUNTERS,
        )
    if log_scope:
        try:
            sample = adapter.log_window(request.emulator, "main", uid, pid, budget)
            for line in sample.splitlines():
                match = _LOG_LINE.fullmatch(line.strip())
                if (
                    match
                    and int(match["pid"]) == pid
                    and match["tag"].strip() == _REPORTER_TAG
                    and match["level"] == "I"
                    and match["message"] == _REPORTER_READY
                ):
                    return ObservationCoverage(
                        SignalKind.CONNECTION,
                        Visibility.AVAILABLE,
                        "The verified app declared connection metadata v1. Events are app-reported protocol and state only.",
                        ObservationSource.APP_REPORTED,
                    )
        except _INTERRUPTS:
            raise
        except AdbError:
            budget.remaining()
            return ObservationCoverage(
                SignalKind.CONNECTION,
                Visibility.UNSUPPORTED,
                "No scoped counters were readable and the app metadata capability could not be checked.",
            )
    return ObservationCoverage(
        SignalKind.CONNECTION,
        Visibility.FAILED if counter_error else Visibility.UNSUPPORTED,
        counter_error
        or "No scoped TCP counters or approved-app connection metadata declaration are available.",
    )


def _log_observations(
    text: str,
    signal: SignalKind,
    pid: int,
    earliest: datetime,
) -> list[tuple[tuple[object, ...], RuntimeObservation]]:
    observations = []
    for line in text.splitlines():
        match = _LOG_LINE.fullmatch(line.strip())
        if match is None or int(match["pid"]) != pid:
            continue
        timestamp = datetime.fromtimestamp(float(match["epoch"]), UTC)
        if timestamp < earliest:
            continue
        if signal == SignalKind.CRASH:
            if (
                match["tag"].strip() != "AndroidRuntime"
                or match["level"] not in ("E", "F")
                or not match["message"].startswith("FATAL EXCEPTION:")
            ):
                continue
            detail = "AndroidRuntime recorded a fatal Java exception marker."
        elif signal == SignalKind.CONNECTION:
            state = _CONNECTION_STATES.get(match["message"])
            if (
                match["tag"].strip() != _REPORTER_TAG
                or match["level"] != "I"
                or state is None
            ):
                continue
            detail = f"The selected app reports that it {state}."
        else:
            detail = f"The selected app process emitted a {_LEVEL[match['level']]}-priority log entry."
        key = (signal, match["epoch"], match["tid"], detail)
        observations.append((key, RuntimeObservation(signal, detail, timestamp)))
    return observations


def run_session(
    adapter: SessionDevice,
    request: RuntimeRequest,
    approval: Preflight,
    cancel: Event,
    *,
    on_started: Callable[[], None] | None = None,
    on_observations: Callable[[tuple[RuntimeObservation, ...]], None] | None = None,
) -> RuntimeResult:
    session_id = str(uuid4())
    started = None
    current = approval
    coverage = {item.signal: item for item in approval.coverage}
    observed = []
    seen = set()
    reason, detail = EndReason.BLOCKED, _request_error(request)
    if not detail and (
        not approval.ready or approval.request != request or not approval.identity
    ):
        detail = (
            "Run a successful preflight for the same emulator, APK and capture scope."
        )

    if not detail:
        try:
            adapter.verify_identity(
                approval.identity, CommandBudget(cancel, monotonic() + 6)
            )
            current = preflight(adapter, request, cancel)
            coverage = {item.signal: item for item in current.coverage}
            if cancel.is_set():
                raise AdbCancelled("The operation was cancelled.")
            if not current.ready:
                detail = current.detail
            elif current.identity != approval.identity or (
                current.uid,
                current.pid,
            ) != (approval.uid, approval.pid):
                detail = "The emulator or app process changed. Run preflight again."
            else:
                reason, detail, started = _observe(
                    adapter,
                    request,
                    current,
                    cancel,
                    coverage,
                    observed,
                    seen,
                    on_started,
                    on_observations,
                )
        except AdbCancelled as error:
            reason, detail = EndReason.CANCELLED, str(error)
        except DeviceDisconnected as error:
            reason, detail = EndReason.DISCONNECTED, str(error)
        except AdbError as error:
            reason, detail = EndReason.FAILED, str(error)

    cleanup = (
        CleanupState.INCOMPLETE
        if not adapter.clean
        else CleanupState.CONFIRMED
        if started is not None
        else CleanupState.NOT_REQUIRED
    )
    return RuntimeResult(
        session_id,
        request,
        current,
        started,
        datetime.now(UTC),
        reason,
        detail,
        cleanup,
        tuple(coverage.values()),
        tuple(sorted(observed, key=lambda event: event.observed_at)),
    )


def _observe(
    adapter,
    request,
    approved,
    cancel,
    coverage,
    observed,
    seen,
    on_started,
    on_observations,
):
    preparing = CommandBudget(cancel, monotonic() + 8)
    emulator = request.emulator
    earliest = adapter.device_time(emulator, preparing)
    counters = (
        adapter.tcp_counters(emulator, approved.uid, preparing)
        if _uses_counters(coverage)
        else None
    )
    if counters is None and _uses_counters(coverage):
        _unavailable(
            coverage,
            SignalKind.CONNECTION,
            "Scoped TCP counters became unavailable during preparation.",
        )
    if not any(item.visibility == Visibility.AVAILABLE for item in coverage.values()):
        return (
            EndReason.BLOCKED,
            "No selected observer remained available after preflight.",
            None,
        )

    started = datetime.now(UTC)
    deadline = monotonic() + request.duration_seconds
    budget = CommandBudget(cancel, deadline)
    buffers = dict(_BUFFERS)
    if (
        _available(coverage, SignalKind.CONNECTION)
        and coverage[SignalKind.CONNECTION].source == ObservationSource.APP_REPORTED
    ):
        buffers[SignalKind.CONNECTION] = "main"
    if on_started is not None:
        on_started()
    sampled: set[SignalKind] = set()
    try:
        while True:
            previous_count = len(observed)
            batch = []
            try:
                budget.remaining()
                adapter.verify_identity(approved.identity, budget)
                exited = (
                    adapter.pid(emulator, request.apk.package, budget) != approved.pid
                )
                windows = {}
                for signal, buffer in buffers.items():
                    if not _available(coverage, signal):
                        continue
                    try:
                        if buffer not in windows:
                            windows[buffer] = adapter.log_window(
                                emulator, buffer, approved.uid, approved.pid, budget
                            )
                        sampled.add(signal)
                        for key, event in _log_observations(
                            windows[buffer], signal, approved.pid, earliest
                        ):
                            if key not in seen:
                                seen.add(key)
                                batch.append(event)
                    except _INTERRUPTS:
                        raise
                    except AdbError as error:
                        budget.remaining()
                        _unavailable(coverage, signal, str(error), Visibility.FAILED)
                if not exited and _uses_counters(coverage):
                    counters = _sample_counters(
                        adapter, approved, budget, coverage, counters, batch
                    )
                    if counters is not None:
                        sampled.add(SignalKind.CONNECTION)
            finally:
                # A poll can end partway through. Keep completed samples within the same cap.
                _retain_poll(batch, observed, request.event_limit, coverage)
            if len(observed) >= request.event_limit:
                return (
                    EndReason.EVENT_LIMIT,
                    "Reached the selected observation limit.",
                    started,
                )
            if exited:
                return (
                    EndReason.APP_EXITED,
                    "The scoped app process stopped or changed. Droidtect did not attach to a replacement.",
                    started,
                )
            if not any(
                item.visibility == Visibility.AVAILABLE for item in coverage.values()
            ):
                return (
                    EndReason.FAILED,
                    "All selected observers became unavailable.",
                    started,
                )
            if on_observations is not None and len(observed) > previous_count:
                on_observations(
                    tuple(sorted(observed, key=lambda event: event.observed_at))
                )
            cancel.wait(max(0, min(0.75, deadline - monotonic())))
    except AdbCancelled as error:
        return EndReason.CANCELLED, str(error), started
    except DeviceDisconnected as error:
        return EndReason.DISCONNECTED, str(error), started
    except AdbTimedOut as error:
        if monotonic() >= deadline:
            return (
                EndReason.DURATION,
                "Reached the selected observation duration.",
                started,
            )
        return EndReason.FAILED, str(error), started
    except AdbError as error:
        return EndReason.FAILED, str(error), started
    finally:
        for signal, item in coverage.items():
            if item.visibility == Visibility.AVAILABLE and signal not in sampled:
                coverage[signal] = replace(
                    item,
                    visibility=Visibility.NOT_SAMPLED,
                    detail="The session ended before the first successful sample.",
                )


def _retain_poll(
    batch: list[RuntimeObservation],
    observed: list[RuntimeObservation],
    limit: int,
    coverage: dict[SignalKind, ObservationCoverage],
) -> None:
    batch.sort(key=lambda event: event.observed_at)
    remaining = limit - len(observed)
    observed.extend(batch[:remaining])
    for signal, count in Counter(event.signal for event in batch[remaining:]).items():
        item = coverage[signal]
        coverage[signal] = replace(
            item,
            detail=f"{item.detail} Events omitted by the session limit in the final sample: {count}.",
        )


def _available(
    coverage: dict[SignalKind, ObservationCoverage], signal: SignalKind
) -> bool:
    return signal in coverage and coverage[signal].visibility == Visibility.AVAILABLE


def _unavailable(coverage, signal, detail, visibility=Visibility.UNSUPPORTED) -> None:
    coverage[signal] = replace(coverage[signal], visibility=visibility, detail=detail)


def _uses_counters(coverage: dict[SignalKind, ObservationCoverage]) -> bool:
    return (
        _available(coverage, SignalKind.CONNECTION)
        and coverage[SignalKind.CONNECTION].source == ObservationSource.COUNTERS
    )


def _sample_counters(adapter, approved, budget, coverage, counters, batch):
    signal = SignalKind.CONNECTION
    try:
        current = adapter.tcp_counters(approved.identity.emulator, approved.uid, budget)
    except _INTERRUPTS:
        raise
    except AdbError as error:
        budget.remaining()
        _unavailable(coverage, signal, str(error), Visibility.FAILED)
        return None
    if (
        counters is None
        or current is None
        or any(new < old for old, new in zip(counters, current))
    ):
        _unavailable(
            coverage, signal, "Scoped TCP byte counters became unavailable or reset."
        )
        return None
    sent, received = (new - old for old, new in zip(counters, current))
    if sent or received:
        batch.append(
            RuntimeObservation(
                signal,
                f"The app UID counters increased by {sent} sent bytes and {received} received bytes.",
                datetime.now(UTC),
            )
        )
    return current
