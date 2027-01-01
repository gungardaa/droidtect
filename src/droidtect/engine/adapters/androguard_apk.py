"""Read normalized metadata with Androguard 4.1.4 and cryptography."""

import re
from hashlib import sha256
from io import BytesIO
from zipfile import ZipFile

from androguard.core.apk import APK
from androguard.core.axml import (
    END_DOCUMENT,
    END_TAG,
    START_TAG,
    AXMLParser,
    AXMLPrinter,
)
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509 import load_der_x509_certificate

from droidtect.domain.apk import (
    COMPONENT_KINDS,
    ApkCertificate,
    ApkComponent,
    ApkErrorCode,
    ApkInspectionError,
    ApkManifest,
    ApkSigning,
    ApplicationPolicy,
    BooleanDeclaration,
    ManifestPolicy,
    PermissionDeclaration,
)

ANDROID = "{http://schemas.android.com/apk/res/android}"
NUMBER = re.compile(r"(?:[0-9]{1,10}|0x[0-9a-fA-F]{1,8})\Z")
MAX_CERTIFICATES = 64
MAX_MANIFEST_DEPTH = 128


def _literal(value: str | None) -> str | None:
    if value and len(value) <= 1024 and not value.startswith(("@", "?")):
        return value
    return None


def _unsigned_int(value: str | None) -> int | None:
    if not value or not NUMBER.fullmatch(value):
        return None
    number = int(value, 16 if value.startswith("0x") else 10)
    return number if number <= 0xFFFFFFFF else None


def _boolean(value: str | None) -> BooleanDeclaration:
    if value is None:
        return BooleanDeclaration.ABSENT
    if value == "true":
        return BooleanDeclaration.TRUE
    if value == "false":
        return BooleanDeclaration.FALSE
    return BooleanDeclaration.UNKNOWN


def _component_name(name: str | None, package: str) -> str | None:
    name = _literal(name)
    if name is None:
        return None
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def _is_split(manifest, application) -> bool:
    flag_names = ("isFeatureSplit", "isSplitRequired", "requiredSplitTypes")
    for element in (manifest, application):
        if element is None:
            continue
        if any(
            element.get(key)
            for key in ("split", "configForSplit", ANDROID + "configForSplit")
        ):
            return True
        if any(
            element.get(prefix + name) not in (None, "", "false", "0")
            for prefix in ("", ANDROID)
            for name in flag_names
        ):
            return True
    if manifest.find("uses-split") is not None:
        return True
    return application is not None and any(
        item.get(ANDROID + "name") == "com.android.vending.splits.required"
        and item.get(ANDROID + "value") not in (None, "", "false", "0")
        for item in application.iterchildren("meta-data")
    )


def _check_manifest_structure(payload: bytes) -> None:
    # Androguard's printer can recover mismatched or absent end tags. Enforce
    # one complete document before accepting normalized APK metadata.
    reader = AXMLParser(payload)
    stack: list[tuple[str, str]] = []
    root_seen = False
    while reader.is_valid():
        event = next(reader)
        if event == START_TAG:
            if not reader.name or (not stack and root_seen):
                break
            if len(stack) == MAX_MANIFEST_DEPTH:
                raise ApkInspectionError(
                    ApkErrorCode.RESOURCE_LIMIT,
                    "The Android manifest exceeds the nesting limit.",
                )
            stack.append((reader.namespace, reader.name))
            root_seen = True
        elif event == END_TAG:
            if not stack or stack.pop() != (reader.namespace, reader.name):
                break
        elif event == END_DOCUMENT:
            if reader.is_valid() and root_seen and not stack:
                return
            break
    raise ValueError("Unbalanced binary XML")


def read_manifest(payload: bytes, component_limit: int) -> ApkManifest:
    try:
        _check_manifest_structure(payload)
        parser = AXMLPrinter(payload)
        manifest = parser.get_xml_obj()
        if (
            not parser.is_valid()
            or parser.is_packed()
            or manifest is None
            or manifest.tag != "manifest"
        ):
            raise ValueError("Invalid binary manifest")
        package = _literal(manifest.get("package"))
        if not package:
            raise ValueError("Missing package name")
        applications = manifest.findall("application")
        sdk_declarations = manifest.findall("uses-sdk")
        if len(applications) > 1 or len(sdk_declarations) > 1:
            raise ValueError("Duplicate manifest declarations")
    except ApkInspectionError:
        raise
    except Exception:
        raise ApkInspectionError(
            ApkErrorCode.INVALID_INPUT,
            "Droidtect could not read a valid compiled Android manifest.",
        ) from None

    application = manifest.find("application")
    if _is_split(manifest, application):
        raise ApkInspectionError(
            ApkErrorCode.UNSUPPORTED_INPUT,
            "This APK requires splits. Select one standalone APK.",
        )
    sdk = manifest.find("uses-sdk")
    components = []
    application_policy = None
    if application is not None:
        application_policy = ApplicationPolicy(
            debuggable=_boolean(application.get(ANDROID + "debuggable")),
            allow_backup=_boolean(application.get(ANDROID + "allowBackup")),
            cleartext=_boolean(application.get(ANDROID + "usesCleartextTraffic")),
            network_config_declared=ANDROID + "networkSecurityConfig"
            in application.attrib,
            permission_declared=ANDROID + "permission" in application.attrib,
        )
        for child in application:
            if child.tag in COMPONENT_KINDS:
                if len(components) >= component_limit:
                    raise ApkInspectionError(
                        ApkErrorCode.RESOURCE_LIMIT,
                        "The APK component inventory exceeds the import limit.",
                    )
                components.append(
                    ApkComponent(
                        child.tag,
                        _component_name(child.get(ANDROID + "name"), package),
                        _boolean(child.get(ANDROID + "exported")),
                        any(
                            child.get(ANDROID + name) is not None
                            for name in (
                                "permission",
                                "readPermission",
                                "writePermission",
                            )
                        ),
                    )
                )
    permissions = []
    for child in manifest.iterchildren("uses-permission", "uses-permission-sdk-23"):
        if len(permissions) >= component_limit:
            raise ApkInspectionError(
                ApkErrorCode.RESOURCE_LIMIT,
                "The APK permission inventory exceeds the import limit.",
            )
        maximum = child.get(ANDROID + "maxSdkVersion")
        permissions.append(
            PermissionDeclaration(
                _literal(child.get(ANDROID + "name")),
                child.tag == "uses-permission-sdk-23",
                _unsigned_int(maximum),
                maximum is not None,
            )
        )

    version_code = _unsigned_int(manifest.get(ANDROID + "versionCode"))
    major_declaration = manifest.get(ANDROID + "versionCodeMajor", "0")
    major_version_code = _unsigned_int(major_declaration)
    if version_code is not None and major_version_code is not None:
        version_code |= major_version_code << 32
    else:
        version_code = None
    return ApkManifest(
        package_name=package,
        label=_literal(application.get(ANDROID + "label"))
        if application is not None
        else None,
        version_name=_literal(manifest.get(ANDROID + "versionName")),
        version_code=version_code,
        min_sdk=_unsigned_int(sdk.get(ANDROID + "minSdkVersion"))
        if sdk is not None
        else None,
        target_sdk=_unsigned_int(sdk.get(ANDROID + "targetSdkVersion"))
        if sdk is not None
        else None,
        components=tuple(components),
        policy=ManifestPolicy(application_policy, tuple(permissions)),
    )


def _v1_certificates(
    archive: ZipFile, byte_limit: int
) -> tuple[bool, list[bytes], bool]:
    artifacts = {item.filename.upper(): item for item in archive.infolist()}
    blocks = [
        item
        for name, item in artifacts.items()
        if name.startswith("META-INF/")
        and name.count("/") == 1
        and name.endswith((".RSA", ".DSA", ".EC"))
        and name.rsplit(".", 1)[0] + ".SF" in artifacts
    ]
    if not blocks:
        return False, [], False
    if (
        len(blocks) > MAX_CERTIFICATES
        or sum(block.file_size for block in blocks) > byte_limit
    ):
        return True, [], True

    certificates = []
    limited = False
    for block in blocks:
        try:
            parsed = pkcs7.load_der_pkcs7_certificates(archive.read(block))
            limited |= not parsed or len(parsed) + len(certificates) > MAX_CERTIFICATES
            remaining = MAX_CERTIFICATES - len(certificates)
            certificates.extend(
                cert.public_bytes(Encoding.DER) for cert in parsed[:remaining]
            )
        except Exception:
            limited = True
    return True, certificates, limited


def read_signing(
    snapshot: BytesIO, archive: ZipFile, directory_offset: int, byte_limit: int
) -> ApkSigning:
    schemes = []
    certificates = []
    limitations = []
    has_v1, v1_certs, v1_limited = _v1_certificates(archive, byte_limit)
    if has_v1:
        schemes.append("v1")
        certificates.extend(
            ApkCertificate("v1", sha256(cert).hexdigest()) for cert in v1_certs
        )
    if v1_limited:
        limitations.append("Some v1 certificate metadata is unavailable.")

    if directory_offset >= 24:
        snapshot.seek(directory_offset - 24)
        footer = snapshot.read(24)
        if footer[8:] == b"APK Sig Block 42":
            block_size = int.from_bytes(footer[:8], "little")
            if 24 <= block_size <= min(byte_limit, directory_offset - 8):
                _read_signing_block(snapshot, schemes, certificates, limitations)
            else:
                limitations.append(
                    "The APK signing block is unreadable or exceeds the import limit."
                )

    return ApkSigning(
        tuple(schemes), tuple(dict.fromkeys(certificates)), tuple(limitations)
    )


def _read_signing_block(
    snapshot: BytesIO,
    schemes: list[str],
    certificates: list[ApkCertificate],
    limitations: list[str],
) -> None:
    try:
        apk = APK(snapshot.getvalue(), raw=True, skip_analysis=True)
        apk.parse_v2_v3_signature()
    except Exception:
        limitations.append("APK signing-block metadata is unavailable.")
        return

    for name, suffix in (("v2", "v2"), ("v3", "v3"), ("v3.1", "v31")):
        try:
            if not getattr(apk, f"is_signed_{suffix}")():
                continue
            schemes.append(name)
            encoded = getattr(apk, f"get_certificates_der_{suffix}")()
            if not encoded or len(encoded) > MAX_CERTIFICATES:
                raise ValueError("Certificate count outside supported bounds")
            for cert in encoded:
                load_der_x509_certificate(cert)
                certificates.append(ApkCertificate(name, sha256(cert).hexdigest()))
        except Exception:
            limitations.append(f"Some {name} certificate metadata is unavailable.")
