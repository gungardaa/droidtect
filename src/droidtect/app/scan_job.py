from threading import Event

from PySide6.QtCore import QObject, QThread, Signal

from droidtect.domain.scan import (
    RuleMetadata,
    ScanContext,
    ScanProfile,
    ScanRequest,
    ScanResult,
)
from droidtect.engine.rules.registry import BUILTIN_REGISTRY
from droidtect.engine.static_scan import run_static_scan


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
        self, context: ScanContext, request: ScanRequest, parent: QObject
    ) -> None:
        super().__init__(parent)
        self._context = context
        self._request = request
        self._cancellation = Event()
        self.result: ScanResult | None = None
        self.error: str | None = None

    def cancel(self) -> None:
        self._cancellation.set()

    def run(self) -> None:
        try:
            self.result = run_static_scan(
                self._context,
                self._request,
                cancellation=self._cancellation,
                on_event=self.scan_event.emit,
            )
        except Exception:
            self.error = (
                "Droidtect could not start or finish the static scan. Try again."
            )
