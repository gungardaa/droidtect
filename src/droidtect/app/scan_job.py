from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Event

from PySide6.QtCore import QObject, QThread, Signal

from droidtect.domain.apk import ApkInspection
from droidtect.domain.history import ApkIdentity, Retention, ScanRecord
from droidtect.domain.scan import (
    JobEvent,
    JobEventKind,
    RuleMetadata,
    ScanContext,
    ScanProfile,
    ScanRequest,
    ScanResult,
)
from droidtect.engine.rules.registry import BUILTIN_REGISTRY
from droidtect.engine.static_scan import run_static_scan
from droidtect.storage.history import HistoryStore, StorageError


def available_profiles() -> tuple[tuple[ScanProfile, tuple[RuleMetadata, ...]], ...]:
    return tuple(
        (
            profile,
            tuple(
                rule.metadata
                for rule in BUILTIN_REGISTRY.resolve(profile.profile_id)[1]
            ),
        )
        for profile in BUILTIN_REGISTRY.profiles
    )


class StaticScanJob(QThread):
    """Evaluate normalized APK data away from the desktop event loop."""

    scan_event = Signal(object)

    def __init__(
        self,
        inspection: ApkInspection,
        request: ScanRequest,
        parent: QObject,
        *,
        history: HistoryStore,
        retention: Retention,
    ) -> None:
        super().__init__(parent)
        self._inspection = inspection
        self._request = request
        self._history = history
        self._retention = retention
        self._saved_id: str | None = None
        self._checkpoint_failed = False
        self._cancellation = Event()
        self.result: ScanResult | None = None
        self.error: str | None = None
        self.storage_error: str | None = None
        self.saved = False

    def cancel(self) -> None:
        self._cancellation.set()

    def run(self) -> None:
        if self._retention == Retention.SESSION:
            self._evaluate(self.scan_event.emit)
            return

        writes: list[Future[None]] = []
        with ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="droidtect-history"
        ) as writer:

            def on_event(event: JobEvent) -> None:
                self.scan_event.emit(event)
                if event.kind == JobEventKind.JOB_STARTED or event.check is not None:
                    writes.append(writer.submit(self._persist_event, event))

            self._evaluate(on_event)

        # Finish after checkpoints drain, without counting filesystem delays as rule time.
        try:
            for write in writes:
                write.result()
            if self.result is None:
                if self._saved_id is not None:
                    self._history.interrupt(self._saved_id)
                return
            record = self._record(self.result)
            if self._saved_id is None:
                self._history.start(record, self._retention)
            else:
                self._history.finish(record)
            self.saved = True
        except StorageError as error:
            self.storage_error = str(error)
        except Exception:
            self.storage_error = "Droidtect could not finish writing local history."

    def _evaluate(self, on_event: Callable[[JobEvent], None]) -> None:
        try:
            self.result = run_static_scan(
                ScanContext.from_inspection(self._inspection),
                self._request,
                cancellation=self._cancellation,
                on_event=on_event,
            )
        except Exception:
            self.error = (
                "Droidtect could not start or finish the static scan. Try again."
            )

    def _record(self, result: ScanResult) -> ScanRecord:
        return ScanRecord(
            ApkIdentity.from_inspection(self._inspection, result.package_name), result
        )

    def _persist_event(self, event: JobEvent) -> None:
        try:
            if event.kind == JobEventKind.JOB_STARTED and event.result is not None:
                self._history.start(self._record(event.result), self._retention)
                self._saved_id = event.scan_id
            elif (
                event.check is not None
                and self._saved_id is not None
                and not self._checkpoint_failed
            ):
                self._history.checkpoint(
                    self._saved_id, event.completed_checks - 1, event.check
                )
        except StorageError:
            # Still evaluate the remaining checks. Retry the full write at completion.
            self._checkpoint_failed = True
