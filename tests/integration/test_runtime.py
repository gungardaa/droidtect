import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from time import monotonic

import pytest

from droidtect.domain.runtime import (
    CleanupState,
    Emulator,
    EmulatorIdentity,
    EndReason,
    RuntimeApk,
    RuntimeRequest,
    RuntimeRetention,
    RuntimeSession,
    SignalKind,
    Visibility,
)
from droidtect.engine.adapters.adb import AdbAdapter, DeviceDisconnected
from droidtect.engine.adapters.adb_process import (
    AdbCleanupError,
    AdbError,
    AdbProcess,
    CommandBudget,
    CommandResult,
)
from droidtect.engine.runtime import preflight, run_session

DEVICE = Emulator("emulator-5554", 4, "Synthetic")
BOOT = "aabbccdd-1111-2222-3333-abcdef123456"
APK = RuntimeApk("org.example.runtimefixture", "a" * 64)
REQUEST = RuntimeRequest(DEVICE, APK, (SignalKind.LOG, SignalKind.CRASH), True)


class FakeDevice:
    def __init__(self):
        self.calls = []
        self.clean = True
        self.log_scope = True
        self.log = ""
        self.crash = ""
        self.app_pid = 452
        self.verify_error = None
        self.identity_error = None
        self.log_error = None
        self.clock = datetime.fromtimestamp(1_800_000_000, UTC)
        self.counters = None

    def version(self, budget):
        self.calls.append("version")
        return "1.0.41 / test"

    def discover(self, budget):
        return (DEVICE,)

    def identity(self, emulator, budget):
        self.calls.append(("identity", emulator))
        if self.identity_error:
            raise self.identity_error
        return EmulatorIdentity(emulator, 37, BOOT)

    def verify_identity(self, expected, budget):
        self.calls.append(("verify", expected))
        if self.verify_error:
            raise self.verify_error

    def verified_app(self, emulator, apk, budget):
        self.calls.append(("apk", emulator, apk))
        return 10052, 452

    def logcat_supports_scope(self, emulator, budget):
        return self.log_scope

    def uid_is_unique(self, emulator, uid, package, budget):
        return True

    def tcp_counters(self, emulator, uid, budget):
        return self.counters

    def device_time(self, emulator, budget):
        return self.clock

    def pid(self, emulator, package, budget):
        return self.app_pid

    def log_window(self, emulator, buffer, uid, pid, budget):
        self.calls.append(("log", emulator, buffer, uid, pid))
        if self.log_error:
            self.clean = False
            raise self.log_error
        return self.log if buffer == "main" else self.crash


@pytest.mark.parametrize(
    "request_value",
    [
        replace(REQUEST, authorized=False),
        replace(REQUEST, emulator=Emulator("R3FULLDEVICE", 4, "USB")),
        replace(REQUEST, emulator=Emulator("127.0.0.1:5555", 4, "TCP")),
        replace(REQUEST, emulator=Emulator("emulator-5555", 4, "Wrong port")),
        replace(REQUEST, signals=()),
        replace(REQUEST, duration_seconds=121),
    ],
)
def test_preflight_blocks_unapproved_targets_without_adapter_calls(request_value):
    adapter = FakeDevice()
    blocked = preflight(adapter, request_value, Event())
    result = run_session(adapter, request_value, blocked, Event())
    assert not blocked.ready
    assert result.reason == EndReason.BLOCKED
    assert result.cleanup == CleanupState.NOT_REQUIRED
    assert adapter.calls == []


def test_fresh_matching_preflight_is_required():
    adapter = FakeDevice()
    approved = preflight(adapter, REQUEST, Event())
    adapter.calls.clear()
    other = replace(REQUEST, event_limit=2)
    result = run_session(adapter, other, approved, Event())
    assert result.reason == EndReason.BLOCKED and adapter.calls == []
    adapter.identity_error = AdbError("Wait for emulator boot.")
    failed = preflight(adapter, REQUEST, Event())
    assert not failed.ready
    adapter.calls.clear()
    assert run_session(adapter, REQUEST, failed, Event()).reason == EndReason.BLOCKED
    assert adapter.calls == []


def test_blocked_session_cannot_be_converted_to_a_saved_record():
    adapter = FakeDevice()
    request = replace(
        REQUEST, authorized=False, retention=RuntimeRetention.UNTIL_DELETED
    )
    result = run_session(
        adapter, request, preflight(adapter, request, Event()), Event()
    )
    with pytest.raises(ValueError, match="authorized, started"):
        RuntimeSession.from_result(result, "1.0.0")


def test_canonical_log_metadata_is_bounded_deduplicated_and_redacted():
    adapter = FakeDevice()
    adapter.log = (
        "1799999999.999 452 452 I Test: old log\n"
        "1800000001.001 999 302 I Test: wrong process\n"
        "1800000001.010 452 452 I Test: password=ExampleNeverRetained\n"
        "1800000001.010 452 452 I Test: repeated line\n"
        "1800000001.020 452 452 W Test: private message\n"
        "1800000001.030 452 452 E Test: beyond event cap\n"
    )
    request = replace(REQUEST, event_limit=2)
    result = run_session(
        adapter, request, preflight(adapter, request, Event()), Event()
    )
    assert result.reason == EndReason.EVENT_LIMIT
    assert result.cleanup == CleanupState.CONFIRMED
    assert len(result.observations) == 2
    assert [event.signal for event in result.observations] == [
        SignalKind.LOG,
        SignalKind.LOG,
    ]
    assert "warning-priority" in result.observations[1].detail
    assert all(
        value not in repr(result)
        for value in ("ExampleNeverRetained", "private message", "repeated line")
    )
    assert all(
        call[1] == DEVICE
        for call in adapter.calls
        if isinstance(call, tuple) and call[0] == "log"
    )


def test_event_limit_keeps_earlier_crash_and_reports_omitted_log():
    adapter = FakeDevice()
    adapter.log = "1800000002.000 452 452 I Test: ordinary log\n"
    adapter.crash = (
        "1800000001.000 452 452 E AndroidRuntime: FATAL EXCEPTION: fixture\n"
    )
    request = replace(REQUEST, event_limit=1)
    result = run_session(
        adapter, request, preflight(adapter, request, Event()), Event()
    )

    assert result.reason == EndReason.EVENT_LIMIT
    assert [event.signal for event in result.observations] == [SignalKind.CRASH]
    assert any(
        isinstance(call, tuple) and call[0] == "log" and call[2] == "crash"
        for call in adapter.calls
    )
    log_coverage, crash_coverage = result.coverage
    assert log_coverage.visibility == crash_coverage.visibility == Visibility.AVAILABLE
    assert (
        "Events omitted by the session limit in the final sample: 1."
        in log_coverage.detail
    )


def test_interrupted_poll_keeps_completed_sample_and_marks_unsampled_signal():
    class InterruptedDevice(FakeDevice):
        def log_window(self, emulator, buffer, uid, pid, budget):
            if buffer == "crash":
                raise DeviceDisconnected(
                    "Fixture transport ended while reading crash buffer."
                )
            return super().log_window(emulator, buffer, uid, pid, budget)

    adapter = InterruptedDevice()
    adapter.log = "1800000001.000 452 452 I Test: ordinary log\n"
    result = run_session(
        adapter, REQUEST, preflight(adapter, REQUEST, Event()), Event()
    )

    assert result.reason == EndReason.DISCONNECTED
    assert result.cleanup == CleanupState.CONFIRMED
    assert [event.signal for event in result.observations] == [SignalKind.LOG]
    assert [item.visibility for item in result.coverage] == [
        Visibility.AVAILABLE,
        Visibility.NOT_SAMPLED,
    ]


def test_crash_marker_on_app_exit_preserves_partial_observations():
    adapter = FakeDevice()
    adapter.app_pid = None
    adapter.crash = (
        "1800000001.001 452 452 E WrongTag: FATAL EXCEPTION: ignore\n"
        "1800000001.100 452 452 E AndroidRuntime: FATAL EXCEPTION: private thread name\n"
        "1800000001.101 452 452 E AndroidRuntime: at private.code.y\n"
    )
    result = run_session(
        adapter, REQUEST, preflight(adapter, REQUEST, Event()), Event()
    )
    assert result.reason == EndReason.APP_EXITED
    assert result.cleanup == CleanupState.CONFIRMED
    assert len(result.observations) == 1
    assert result.observations[0].signal == SignalKind.CRASH
    assert "private" not in repr(result)


def test_connection_visibility_and_readable_counter_delta():
    adapter = FakeDevice()
    only_tcp = replace(REQUEST, signals=(SignalKind.CONNECTION,))
    result = preflight(adapter, only_tcp, Event())
    assert not result.ready
    assert result.coverage[0].visibility == Visibility.UNSUPPORTED
    adapter.counters = (1, 2)
    request = replace(only_tcp, event_limit=1)
    result = run_session(
        adapter,
        request,
        preflight(adapter, request, Event()),
        Event(),
        on_started=lambda: setattr(adapter, "counters", (4, 9)),
    )
    assert result.reason == EndReason.EVENT_LIMIT
    assert result.observations[0].signal == SignalKind.CONNECTION
    assert "3 sent bytes and 7 received bytes" in result.observations[0].detail


def test_connection_reporter_requires_scoped_capability_and_canonical_state():
    adapter = FakeDevice()
    request = replace(REQUEST, signals=(SignalKind.CONNECTION,), event_limit=2)
    adapter.log = (
        "         1800000000.101 452 452 I DroidtectRuntime: connection-metadata-v1 ready\n"
        "         1800000000.103 452 452 I DroidtectRuntime: connection-metadata-v1 tcp opened\n"
        "         1800000000.103 452 452 I DroidtectRuntime: connection-metadata-v1 tcp closed\n"
        "1800000000.104 452 452 I DroidtectRuntime: unexpected endpoint information\n"
    )
    approved = preflight(adapter, request, Event())
    assert approved.ready and "app-reported" in approved.coverage[0].detail
    result = run_session(adapter, request, approved, Event())
    assert result.reason == EndReason.EVENT_LIMIT
    assert {event.detail for event in result.observations} == {
        "The selected app reports that it opened a TCP connection.",
        "The selected app reports that it closed a TCP connection.",
    }


def test_user_cancel_deadline_disconnect_and_uncertain_cleanup():
    adapter = FakeDevice()
    request = replace(REQUEST, duration_seconds=1)
    approved = preflight(adapter, request, Event())
    cancel = Event()
    result = run_session(adapter, request, approved, cancel, on_started=cancel.set)
    assert (
        result.reason == EndReason.CANCELLED
        and result.cleanup == CleanupState.CONFIRMED
    )
    result = run_session(adapter, request, approved, Event())
    assert result.reason == EndReason.DURATION
    result = run_session(
        adapter,
        request,
        approved,
        Event(),
        on_started=lambda: setattr(
            adapter,
            "verify_error",
            DeviceDisconnected("Selected test transport ended."),
        ),
    )
    assert (
        result.reason == EndReason.DISCONNECTED
        and result.cleanup == CleanupState.CONFIRMED
    )
    adapter.verify_error = None
    adapter.log_error = AdbCleanupError("Controlled local cleanup uncertainty.")
    result = run_session(adapter, request, approved, Event())
    assert (
        result.reason == EndReason.FAILED and result.cleanup == CleanupState.INCOMPLETE
    )


def test_adapter_only_lists_online_local_emulators_and_pins_shell_to_id(monkeypatch):
    calls = []

    class Process:
        cleanup_complete = True

        def __init__(self, executable):
            pass

        def run(self, args, budget, **options):
            calls.append(args)
            if args == ("devices", "-l"):
                return CommandResult(
                    0,
                    "List of devices attached\n"
                    "emulator-5554 device model:Synthetic transport_id:4\n"
                    "emulator-5556 offline model:Other transport_id:9\n"
                    "USB123 device transport_id:2\n"
                    "127.0.0.1:5555 device transport_id:3\n",
                )
            return CommandResult(0, "452\n")

    monkeypatch.setattr("droidtect.engine.adapters.adb.AdbProcess", Process)
    adapter = AdbAdapter(Path("adb"))
    budget = CommandBudget(Event(), monotonic() + 5)
    assert adapter.discover(budget) == (DEVICE,)
    assert adapter.pid(DEVICE, APK.package, budget) == 452
    with pytest.raises(AdbError):
        adapter.pid(DEVICE, "org.example ; other-command", budget)
    with pytest.raises(AdbError):
        adapter.pid(Emulator("USB123", 2, "Physical"), APK.package, budget)
    assert calls == [
        ("devices", "-l"),
        ("-t", "4", "shell", "-n", "pidof", APK.package),
    ]


def test_installed_digest_mismatch_and_unknown_paths_block_before_observation(
    monkeypatch,
):
    calls = []
    returned_path = "/data/app/~~owned-fixture/runtime-base/base.apk"

    class Process:
        cleanup_complete = True

        def __init__(self, executable):
            pass

        def run(self, args, budget, **options):
            calls.append(args)
            if args[4:6] == ("pm", "path"):
                return CommandResult(0, f"package:{returned_path}\n")
            if args[4] == "sha256sum":
                return CommandResult(0, f"{'b' * 64}  {returned_path}\n")
            raise AssertionError(args)

    monkeypatch.setattr("droidtect.engine.adapters.adb.AdbProcess", Process)
    adapter = AdbAdapter(Path("adb"))
    budget = CommandBudget(Event(), monotonic() + 5)
    with pytest.raises(AdbError, match="digest differs"):
        adapter.verified_app(DEVICE, APK, budget)
    assert [entry[4] for entry in calls] == ["pm", "sha256sum"]

    calls.clear()
    returned_path = "/data/app/not a scoped path/base.apk"
    with pytest.raises(AdbError, match="base APK path"):
        adapter.verified_app(DEVICE, APK, budget)
    assert [entry[4] for entry in calls] == ["pm"]


def test_oversized_client_output_stops_the_owned_process(monkeypatch):
    original = subprocess.Popen
    processes = []

    def launch(args, **kwargs):
        assert args[1:5] == ("-H", "127.0.0.1", "-P", "5037")
        process = original(
            (
                sys.executable,
                "-c",
                "import sys,time; sys.stdout.write('A'*20000); sys.stdout.flush(); time.sleep(5)",
            ),
            **kwargs,
        )
        processes.append(process)
        return process

    monkeypatch.setattr(
        "droidtect.engine.adapters.adb_process.subprocess.Popen", launch
    )
    runner = AdbProcess.__new__(AdbProcess)
    runner.executable = Path(sys.executable)
    runner.cleanup_complete = True
    with pytest.raises(AdbError, match="bounded capture"):
        runner.run(
            ("devices", "-l"), CommandBudget(Event(), monotonic() + 5), max_bytes=1024
        )
    assert runner.cleanup_complete and processes[0].poll() is not None
