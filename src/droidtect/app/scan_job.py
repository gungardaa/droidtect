from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from PySide6.QtCore import QObject, QThread, Signal

from droidtect.app.apk_service import copy_snapshot
from droidtect.domain.apk import (
    ApkErrorCode,
    ApkInspection,
    ApkInspectionError,
    ApkLimits,
)
from droidtect.domain.history import ApkIdentity, Retention, ScanRecord
from droidtect.domain.scan import (
    CheckResult,
    CheckStatus,
    JobEvent,
    JobEventKind,
    RuleMetadata,
    ScanContext,
    ScanProfile,
    ScanRequest,
    ScanResult,
    SourceAnalysis,
)
from droidtect.engine.adapters.jadx import ADAPTER_VERSION, decompile
from droidtect.engine.rules.contract import Rule
from droidtect.engine.rules.registry import BUILTIN_REGISTRY
from droidtect.engine.static_scan import run_static_scan
from droidtect.storage.history import HistoryStore, StorageError


@dataclass(frozen=True, slots=True)
class ExpandedOptions:
    jadx_jar: Path | None = None
    custom_rules: tuple[Rule, ...] = ()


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
    preparing = Signal(str)

    def __init__(
        self,
        inspection: ApkInspection,
        request: ScanRequest,
        parent: QObject,
        *,
        history: HistoryStore,
        retention: Retention,
        source_path: Path | None = None,
        options: ExpandedOptions = ExpandedOptions(),
    ) -> None:
        super().__init__(parent)
        self._inspection = inspection
        self._request = request
        self._history = history
        self._retention = retention
        self._source_path = source_path
        self._options = options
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
        pending: list[tuple[int, CheckResult]] = []
        expanded = self._request.profile_id == "expanded"
        scan_id = None
        with ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="droidtect-history"
        ) as writer:

            def on_event(event: JobEvent) -> None:
                nonlocal scan_id
                self.scan_event.emit(event)
                if event.kind == JobEventKind.JOB_STARTED:
                    scan_id = event.scan_id
                    writes.append(writer.submit(self._persist_event, event))
                elif event.check is not None:
                    if not expanded or event.completed_checks == 1:
                        writes.append(writer.submit(self._persist_event, event))
                    else:
                        pending.append((event.completed_checks - 1, event.check))
                        if len(pending) == 4:
                            writes.append(
                                writer.submit(
                                    self._persist_batch, event.scan_id, tuple(pending)
                                )
                            )
                            pending.clear()

            self._evaluate(on_event)
            if pending and scan_id is not None:
                writes.append(
                    writer.submit(self._persist_batch, scan_id, tuple(pending))
                )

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
            context = ScanContext.from_inspection(self._inspection)
            registry_options = {}
            if self._request.profile_id == "expanded":
                source = self._prepare_source()
                versions = context.tool_versions
                if self._options.jadx_jar is not None:
                    versions += (("droidtect-jadx-adapter", ADAPTER_VERSION),)
                if source.tool_version is not None:
                    versions += (("jadx", source.tool_version),)
                context = replace(context, source=source, tool_versions=versions)
                if self._options.custom_rules:
                    registry_options["registry"] = BUILTIN_REGISTRY.with_custom(
                        self._options.custom_rules
                    )
            self.result = run_static_scan(
                context,
                self._request,
                cancellation=self._cancellation,
                on_event=on_event,
                **registry_options,
            )
        except Exception:
            self.error = (
                "Droidtect could not start or finish the static scan. Try again."
            )

    def _prepare_source(self) -> SourceAnalysis:
        jar = self._options.jadx_jar
        if jar is None:
            return SourceAnalysis(
                reason="No trusted JADX CLI JAR was selected for this scan."
            )
        if self._source_path is None:
            return SourceAnalysis(
                reason="Reimport the APK to prepare optional source evidence."
            )
        if not any(
            entry.path.startswith("classes")
            and entry.path.endswith(".dex")
            and "/" not in entry.path
            for entry in self._inspection.entries
        ):
            return SourceAnalysis(
                reason="The APK has no supported top-level DEX members."
            )
        self.preparing.emit("Preparing optional JADX source evidence…")
        try:
            with TemporaryDirectory(prefix="droidtect-jadx-") as directory:
                work = Path(directory)
                snapshot = work / "snapshot.apk"
                with snapshot.open("xb") as output:
                    digest, _ = copy_snapshot(
                        self._source_path,
                        output,
                        ApkLimits().input_bytes,
                        self._check_cancelled,
                    )
                if digest != self._inspection.sha256:
                    return SourceAnalysis(
                        reason="The selected APK changed after import. Reimport it to enable source checks."
                    )
                return decompile(jar, snapshot, work, self._cancellation)
        except ApkInspectionError as error:
            if error.code == ApkErrorCode.CANCELLED:
                return SourceAnalysis(
                    CheckStatus.CANCELLED, "JADX preparation was cancelled."
                )
            return SourceAnalysis(
                reason="The imported file could not be read again for JADX."
            )
        except (OSError, ValueError):
            return SourceAnalysis(
                CheckStatus.FAILED,
                "Droidtect could not complete the temporary JADX workspace.",
            )

    def _check_cancelled(self) -> None:
        if self._cancellation.is_set():
            raise ApkInspectionError(
                ApkErrorCode.CANCELLED, "JADX preparation cancelled."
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

    def _persist_batch(
        self, scan_id: str, checks: tuple[tuple[int, CheckResult], ...]
    ) -> None:
        if self._saved_id != scan_id or self._checkpoint_failed:
            return
        try:
            self._history.checkpoint_many(scan_id, checks)
        except StorageError:
            self._checkpoint_failed = True
