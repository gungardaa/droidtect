"""Read-only operations against an explicitly selected local Android emulator."""

import os
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

from droidtect.domain.runtime import Emulator, EmulatorIdentity, RuntimeApk
from droidtect.engine.adapters.adb_process import AdbError, AdbProcess, CommandBudget

ADAPTER_VERSION = "1.0.0"
MINIMUM_API = 29
_SERIAL = re.compile(r"emulator-([0-9]{4})\Z")
_PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_BASE_APK = re.compile(r"/data/app/(?:[A-Za-z0-9_.=~+-]+/){1,8}base\.apk\Z")
_BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
_DECIMAL = re.compile(r"[0-9]{1,10}\Z")


class DeviceDisconnected(AdbError):
    pass


def default_adb() -> Path | None:
    executable = "adb.exe" if os.name == "nt" else "adb"
    roots = [
        Path(value)
        for name in ("ANDROID_HOME", "ANDROID_SDK_ROOT")
        if (value := os.getenv(name))
    ]
    roots.append(
        Path.home()
        / ("AppData/Local/Android/Sdk" if os.name == "nt" else "Android/Sdk")
    )
    for root in roots:
        candidate = root / "platform-tools" / executable
        if candidate.is_absolute() and candidate.is_file():
            return candidate
    candidate = shutil.which(executable)
    return Path(candidate).absolute() if candidate else None


def valid_emulator(device: Emulator) -> bool:
    match = _SERIAL.fullmatch(device.serial)
    return bool(
        match
        and 5554 <= int(match[1]) <= 5682
        and int(match[1]) % 2 == 0
        and type(device.transport_id) is int
        and 0 < device.transport_id <= 2**32 - 1
    )


def valid_apk(apk: RuntimeApk) -> bool:
    return (
        len(apk.package) <= 255
        and bool(_PACKAGE.fullmatch(apk.package))
        and bool(_HASH.fullmatch(apk.sha256))
    )


def _number(value: str) -> int | None:
    return int(value) if _DECIMAL.fullmatch(value) else None


class AdbAdapter:
    def __init__(self, executable: Path) -> None:
        self._process = AdbProcess(executable)

    @property
    def clean(self) -> bool:
        return self._process.cleanup_complete

    def version(self, budget: CommandBudget) -> str:
        result = self._process.run(("version",), budget, max_bytes=4096)
        if result.code or not re.search(
            r"^Android Debug Bridge version 1\.0\.41\s*$", result.output, re.MULTILINE
        ):
            raise AdbError(
                "A compatible Android SDK Platform-Tools ADB client is required."
            )
        release = re.search(
            r"^Version ([0-9.]{3,24}(?:-[0-9]{1,12})?)\s*$", result.output, re.MULTILINE
        )
        return f"1.0.41 / {release[1]}" if release else "1.0.41"

    def discover(self, budget: CommandBudget) -> tuple[Emulator, ...]:
        result = self._process.run(
            ("devices", "-l"), budget, max_bytes=32_768, timeout=5
        )
        if result.code or "List of devices attached" not in result.output:
            raise AdbError("Droidtect could not enumerate the local ADB transports.")
        devices = []
        for line in result.output.splitlines():
            fields = line.split()
            if (
                len(fields) < 3
                or fields[1] != "device"
                or not _SERIAL.fullmatch(fields[0])
            ):
                continue
            attributes = dict(
                field.split(":", 1) for field in fields[2:] if ":" in field
            )
            transport = _number(attributes.get("transport_id", ""))
            model = attributes.get("model", "Android emulator")
            device = Emulator(
                fields[0],
                transport or 0,
                model
                if re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", model)
                else "Android emulator",
            )
            if valid_emulator(device):
                devices.append(device)
        return tuple(devices)

    def _shell(
        self,
        device: Emulator,
        arguments: tuple[str, ...],
        budget: CommandBudget,
        *,
        max_bytes: int = 16_384,
        timeout: float = 3.0,
    ):
        if not valid_emulator(device):
            raise AdbError("Select one explicit local emulator transport.")
        return self._process.run(
            ("-t", str(device.transport_id), "shell", "-n", *arguments),
            budget,
            max_bytes=max_bytes,
            timeout=timeout,
        )

    def _value(
        self, device: Emulator, arguments: tuple[str, ...], budget: CommandBudget
    ) -> str:
        result = self._shell(device, arguments, budget, max_bytes=4096)
        if result.code:
            self._check_transport(device, budget)
            raise AdbError("The emulator did not provide the required scoped metadata.")
        return result.output.strip()

    def _check_transport(self, device: Emulator, budget: CommandBudget) -> None:
        if not any(
            item.serial == device.serial and item.transport_id == device.transport_id
            for item in self.discover(budget)
        ):
            raise DeviceDisconnected(
                "The selected emulator transport is unavailable. Select it again after reconnecting."
            )

    def identity(self, device: Emulator, budget: CommandBudget) -> EmulatorIdentity:
        self._check_transport(device, budget)
        qemu = self._value(device, ("getprop", "ro.kernel.qemu"), budget)
        if (
            qemu != "1"
            and self._value(device, ("getprop", "ro.boot.qemu"), budget) != "1"
        ):
            raise AdbError(
                "ADB did not confirm that the selected transport is an Android emulator."
            )
        if self._value(device, ("getprop", "sys.boot_completed"), budget) != "1":
            raise AdbError("Wait for the selected emulator to finish booting.")
        api = _number(self._value(device, ("getprop", "ro.build.version.sdk"), budget))
        if api is None or api < MINIMUM_API:
            raise AdbError(
                f"Runtime preflight requires Android API {MINIMUM_API} or later."
            )
        boot = self._boot(device, budget)
        if not _BOOT.fullmatch(boot):
            raise AdbError("The emulator did not expose a supported boot identity.")
        if self._value(device, ("am", "get-current-user"), budget) != "0":
            raise AdbError("Use user 0 on a dedicated test emulator.")
        return EmulatorIdentity(device, api, boot)

    def verify_identity(
        self, expected: EmulatorIdentity, budget: CommandBudget
    ) -> None:
        self._check_transport(expected.emulator, budget)
        if self._boot(expected.emulator, budget) != expected.boot_id:
            raise DeviceDisconnected(
                "The selected emulator boot identity changed. Run preflight again."
            )

    def _boot(self, device: Emulator, budget: CommandBudget) -> str:
        return self._value(device, ("cat", "/proc/sys/kernel/random/boot_id"), budget)

    def verified_app(
        self, device: Emulator, apk: RuntimeApk, budget: CommandBudget
    ) -> tuple[int, int]:
        if not valid_apk(apk):
            raise AdbError("Import an APK with a supported Android package identity.")
        paths = self._value(device, ("pm", "path", "--user", "0", apk.package), budget)
        lines = paths.splitlines()
        if len(lines) != 1 or not lines[0].startswith("package:"):
            raise AdbError(
                "Manually install the exact standalone APK on the selected emulator."
            )
        path = lines[0].removeprefix("package:")
        if not _BASE_APK.fullmatch(path) or any(
            part in (".", "..") for part in path.split("/")
        ):
            raise AdbError("The emulator did not return a supported base APK path.")
        result = self._shell(
            device, ("sha256sum", path), budget, max_bytes=4096, timeout=6
        )
        if result.code:
            self._check_transport(device, budget)
            raise AdbError("ADB cannot read the installed APK digest on this emulator.")
        parts = result.output.split()
        if len(parts) != 2 or parts[0] != apk.sha256 or parts[1] != path:
            raise AdbError("The installed APK digest differs from the imported APK.")

        info = self._value(
            device,
            ("cmd", "package", "list", "packages", "-U", "--user", "0", apk.package),
            budget,
        )
        uid = None
        for line in info.splitlines():
            if line.startswith(f"package:{apk.package} uid:"):
                uid = _number(line.split(" uid:", 1)[1])
                break
        if uid is None or not 10_000 <= uid <= 99_999:
            raise AdbError(
                "The selected app did not expose a dedicated app UID for Android user 0."
            )
        pid = self.pid(device, apk.package, budget)
        if pid is None:
            raise AdbError(
                "Open the approved app in the emulator before running preflight."
            )
        return uid, pid

    def pid(self, device: Emulator, package: str, budget: CommandBudget) -> int | None:
        if not _PACKAGE.fullmatch(package) or len(package) > 255:
            raise AdbError("The imported package identity is not supported.")
        result = self._shell(device, ("pidof", package), budget, max_bytes=4096)
        if result.code:
            self._check_transport(device, budget)
            return None
        token = result.output.strip()
        pid = _number(token)
        if pid is None or not 1 <= pid <= 4_194_304:
            raise AdbError("The app must expose one identifiable main process.")
        return pid

    def logcat_supports_scope(self, device: Emulator, budget: CommandBudget) -> bool:
        result = self._shell(device, ("logcat", "--help"), budget, max_bytes=65_536)
        if result.code:
            self._check_transport(device, budget)
        return "--pid" in result.output and "--uid" in result.output

    def log_window(
        self, device: Emulator, buffer: str, uid: int, pid: int, budget: CommandBudget
    ) -> str:
        if buffer not in ("main", "crash") or not (
            10_000 <= uid <= 99_999 and 1 <= pid <= 4_194_304
        ):
            raise AdbError("The selected log scope is not supported.")
        result = self._shell(
            device,
            (
                "logcat",
                "-b",
                buffer,
                "-v",
                "epoch",
                "-v",
                "printable",
                f"--pid={pid}",
                f"--uid={uid}",
                "-t",
                "128",
            ),
            budget,
            max_bytes=131_072,
        )
        if result.code:
            self._check_transport(device, budget)
            raise AdbError(
                "The emulator could not provide the app-filtered log buffer."
            )
        return result.output

    def device_time(self, device: Emulator, budget: CommandBudget) -> datetime:
        token = self._value(device, ("date", "+%s.%N"), budget)
        if not re.fullmatch(r"[0-9]{10}\.[0-9]{9}", token):
            raise AdbError(
                "The emulator did not provide a supported session timestamp."
            )
        return datetime.fromtimestamp(float(token), UTC)

    def uid_is_unique(
        self, device: Emulator, uid: int, package: str, budget: CommandBudget
    ) -> bool:
        if not 10_000 <= uid <= 99_999 or not _PACKAGE.fullmatch(package):
            return False
        result = self._shell(
            device,
            ("cmd", "package", "list", "packages", "--uid", str(uid), "-U"),
            budget,
            max_bytes=4096,
        )
        if result.code:
            self._check_transport(device, budget)
            return False
        return result.output.strip() == f"package:{package} uid:{uid}"

    def tcp_counters(
        self, device: Emulator, uid: int, budget: CommandBudget
    ) -> tuple[int, int] | None:
        if not 10_000 <= uid <= 99_999:
            return None
        result = self._shell(
            device,
            ("cat", f"/proc/uid_stat/{uid}/tcp_snd", f"/proc/uid_stat/{uid}/tcp_rcv"),
            budget,
            max_bytes=256,
        )
        if result.code:
            self._check_transport(device, budget)
            return None
        tokens = result.output.split()
        if len(tokens) != 2 or any(
            not re.fullmatch(r"[0-9]{1,19}", token) for token in tokens
        ):
            return None
        return int(tokens[0]), int(tokens[1])
