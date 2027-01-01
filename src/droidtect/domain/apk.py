from dataclasses import dataclass
from enum import StrEnum

MIB = 1024 * 1024
COMPONENT_KINDS = frozenset(
    {"activity", "activity-alias", "service", "receiver", "provider"}
)


class ApkErrorCode(StrEnum):
    INVALID_INPUT = "invalid_input"
    UNSUPPORTED_INPUT = "unsupported_input"
    RESOURCE_LIMIT = "resource_limit"
    MISSING_TOOL = "missing_tool"
    CANCELLED = "cancelled"
    TOOL_TIMEOUT = "tool_timeout"
    WORKER_FAILED = "worker_failed"


class ApkInspectionError(Exception):
    def __init__(self, code: ApkErrorCode, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class ApkLimits:
    input_bytes: int = 128 * MIB
    expanded_bytes: int = 512 * MIB
    directory_bytes: int = 4 * MIB
    manifest_bytes: int = 2 * MIB
    signing_bytes: int = 4 * MIB
    entries: int = 10_000


@dataclass(frozen=True, slots=True)
class ApkEntry:
    path: str
    size_bytes: int
    compressed_bytes: int


class BooleanDeclaration(StrEnum):
    ABSENT = "absent"
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ApkComponent:
    kind: str
    name: str | None
    exported: BooleanDeclaration = BooleanDeclaration.UNKNOWN
    permission_declared: bool | None = None


@dataclass(frozen=True, slots=True)
class ApplicationPolicy:
    debuggable: BooleanDeclaration
    allow_backup: BooleanDeclaration
    cleartext: BooleanDeclaration
    network_config_declared: bool
    permission_declared: bool | None = None


@dataclass(frozen=True, slots=True)
class PermissionDeclaration:
    name: str | None
    sdk_23: bool
    max_sdk: int | None
    max_sdk_declared: bool


@dataclass(frozen=True, slots=True)
class ManifestPolicy:
    application: ApplicationPolicy | None
    permissions: tuple[PermissionDeclaration, ...]


@dataclass(frozen=True, slots=True)
class ApkManifest:
    package_name: str
    label: str | None
    version_name: str | None
    version_code: int | None
    min_sdk: int | None
    target_sdk: int | None
    components: tuple[ApkComponent, ...]
    policy: ManifestPolicy | None = None


@dataclass(frozen=True, slots=True)
class ApkCertificate:
    scheme: str
    sha256: str


@dataclass(frozen=True, slots=True)
class ApkSigning:
    schemes: tuple[str, ...]
    certificates: tuple[ApkCertificate, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ApkInspection:
    filename: str
    size_bytes: int
    sha256: str
    manifest: ApkManifest
    signing: ApkSigning
    entries: tuple[ApkEntry, ...]
    tool_versions: tuple[tuple[str, str], ...] = ()
