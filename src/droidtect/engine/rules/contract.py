from collections.abc import Callable
from dataclasses import dataclass
from threading import Event
from time import monotonic

from droidtect.domain.scan import (
    CheckStatus,
    Confidence,
    Evidence,
    RuleMetadata,
    ScanContext,
)


class ScanCancelled(Exception):
    """The caller requested a cooperative stop."""


class ScanDeadlineExceeded(Exception):
    """The scan reached its deadline."""


@dataclass(frozen=True, slots=True)
class ScanControl:
    cancellation: Event
    deadline: float
    max_observations: int

    def checkpoint(self) -> None:
        if self.cancellation.is_set():
            raise ScanCancelled
        if monotonic() >= self.deadline:
            raise ScanDeadlineExceeded


@dataclass(frozen=True, slots=True)
class RuleMatch:
    observation_type: str
    confidence: Confidence
    evidence: Evidence


@dataclass(frozen=True, slots=True)
class RuleOutcome:
    status: CheckStatus
    reason: str
    matches: tuple[RuleMatch, ...] = ()
    observations: tuple[Evidence, ...] = ()
    coverage_complete: bool = True


@dataclass(frozen=True, slots=True)
class Rule:
    metadata: RuleMetadata
    evaluate: Callable[[ScanContext, ScanControl], RuleOutcome]
