"""JSON messages shared by the desktop process and the local APK worker."""

import json
from dataclasses import asdict

from droidtect.domain.apk import (
    MIB,
    ApkCertificate,
    ApkComponent,
    ApkEntry,
    ApkErrorCode,
    ApkInspection,
    ApkInspectionError,
    ApkManifest,
    ApkSigning,
    ApplicationPolicy,
    BooleanDeclaration,
    ManifestPolicy,
    PermissionDeclaration,
)

MAX_REQUEST_BYTES = 512 * 1024
MAX_REPLY_BYTES = 16 * MIB


def encode_reply(inspection: ApkInspection | ApkInspectionError) -> bytes:
    if isinstance(inspection, ApkInspectionError):
        data = {"error": {"code": inspection.code, "message": str(inspection)}}
    else:
        data = {"inspection": asdict(inspection)}
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _decode_policy(data: dict | None) -> ManifestPolicy | None:
    if data is None:
        return None
    application = data["application"]
    return ManifestPolicy(
        application=ApplicationPolicy(
            debuggable=BooleanDeclaration(application["debuggable"]),
            allow_backup=BooleanDeclaration(application["allow_backup"]),
            cleartext=BooleanDeclaration(application["cleartext"]),
            network_config_declared=application["network_config_declared"],
            permission_declared=application.get("permission_declared"),
        )
        if application is not None
        else None,
        permissions=tuple(
            PermissionDeclaration(**entry) for entry in data["permissions"]
        ),
    )


def decode_reply(reply: bytes) -> ApkInspection:
    data = json.loads(reply)
    if "error" in data:
        error = data["error"]
        raise ApkInspectionError(ApkErrorCode(error["code"]), error["message"])

    result = data["inspection"]
    manifest = result["manifest"]
    signing = result["signing"]
    return ApkInspection(
        filename=result["filename"],
        size_bytes=result["size_bytes"],
        sha256=result["sha256"],
        manifest=ApkManifest(
            **{
                **manifest,
                "components": tuple(
                    ApkComponent(
                        item["kind"],
                        item["name"],
                        BooleanDeclaration(
                            item.get("exported", BooleanDeclaration.UNKNOWN)
                        ),
                        item.get("permission_declared"),
                    )
                    for item in manifest["components"]
                ),
                "policy": _decode_policy(manifest.get("policy")),
            }
        ),
        signing=ApkSigning(
            schemes=tuple(signing["schemes"]),
            certificates=tuple(
                ApkCertificate(**item) for item in signing["certificates"]
            ),
            limitations=tuple(signing["limitations"]),
        ),
        entries=tuple(ApkEntry(**item) for item in result["entries"]),
        tool_versions=tuple(
            (name, version) for name, version in result.get("tool_versions", ())
        ),
    )
