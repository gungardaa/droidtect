import os
import stat
import sys
from dataclasses import replace
from hashlib import sha256
from threading import Event
from zipfile import ZipInfo

import pytest
from apk_fixture import add_certificate_block, manifest_bytes, write_apk
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

from droidtect.app.apk_service import inspect_apk
from droidtect.domain.apk import ApkErrorCode, ApkInspectionError, ApkLimits
from droidtect.engine.apk_archive import CHUNK_BYTES


def test_valid_binary_apk_has_stable_metadata(synthetic_apk):
    inspection = inspect_apk(synthetic_apk)
    manifest = inspection.manifest
    assert inspection.filename == synthetic_apk.name
    assert inspection.size_bytes == synthetic_apk.stat().st_size
    assert inspection.sha256 == sha256(synthetic_apk.read_bytes()).hexdigest()
    assert (
        inspection.sha256
        == "06c548f55adedd278018d433f28e184bf2eed767422ac0985da77a6d9b068ace"
    )
    assert manifest.package_name == "com.example.droidtectfixture"
    assert manifest.label == "Droidtect Test App"
    assert (manifest.version_name, manifest.version_code) == ("1.2.3", 42)
    assert (manifest.min_sdk, manifest.target_sdk) == (23, 35)
    assert [(component.kind, component.name) for component in manifest.components] == [
        ("activity", "com.example.droidtectfixture.MainActivity"),
        ("activity-alias", "com.example.droidtectfixture.Launcher"),
        ("service", "com.example.droidtectfixture.UpdateService"),
        ("receiver", "com.example.events.UpdateReceiver"),
        ("provider", "com.example.droidtectfixture.FixtureProvider"),
    ]
    assert [entry.path for entry in inspection.entries] == [
        "AndroidManifest.xml",
        "assets/readme.txt",
    ]
    assert inspection.entries[1].size_bytes == len(b"Synthetic metadata fixture\n")
    assert (
        inspection.signing.schemes
        == inspection.signing.certificates
        == inspection.signing.limitations
        == ()
    )
    assert list(synthetic_apk.parent.iterdir()) == [synthetic_apk]


def test_hash_and_file_inventory_cover_multiple_read_chunks(tmp_path):
    content = b"x" * (CHUNK_BYTES + 41)
    path = write_apk(
        tmp_path / "chunked.apk",
        manifest_bytes(),
        entries=[("assets/chunked.txt", content)],
    )
    result = inspect_apk(path)
    assert result.size_bytes > CHUNK_BYTES
    assert result.sha256 == sha256(path.read_bytes()).hexdigest()
    assert result.entries[-1].size_bytes == len(content)


def test_undeclared_fields_and_resource_references_are_unknown(tmp_path):
    apk = write_apk(
        tmp_path / "minimal.APK", manifest_bytes(sparse=True, label="@7F010001")
    )
    manifest = inspect_apk(apk).manifest
    assert (
        manifest.label,
        manifest.version_name,
        manifest.version_code,
        manifest.min_sdk,
        manifest.target_sdk,
    ) == (None,) * 5
    assert manifest.components == ()


def test_v1_certificate_container_metadata(tmp_path, public_fixture_certificate):
    container = pkcs7.serialize_certificates([public_fixture_certificate], Encoding.DER)
    apk = write_apk(
        tmp_path / "signing.apk",
        manifest_bytes(),
        entries=[
            ("META-INF/FIXTURE.SF", b"Synthetic certificate container"),
            ("META-INF/FIXTURE.EC", container),
        ],
    )
    signing = inspect_apk(apk).signing
    assert signing.schemes == ("v1",)
    assert signing.limitations == ()
    assert (
        signing.certificates[0].sha256
        == public_fixture_certificate.fingerprint(hashes.SHA256()).hex()
    )

    limited = inspect_apk(apk, replace(ApkLimits(), signing_bytes=1)).signing
    assert limited.schemes == ("v1",)
    assert limited.certificates == ()
    assert limited.limitations


@pytest.mark.parametrize("schemes", [("v2",), ("v3",), ("v3", "v3.1")])
def test_apk_signing_block_certificate_metadata(
    tmp_path, public_fixture_certificate, schemes
):
    apk = write_apk(tmp_path / "signing-block.apk", manifest_bytes())
    add_certificate_block(
        apk, public_fixture_certificate.public_bytes(Encoding.DER), schemes
    )

    signing = inspect_apk(apk).signing
    assert signing.schemes == schemes
    assert signing.limitations == ()
    assert [certificate.scheme for certificate in signing.certificates] == list(schemes)
    assert {certificate.sha256 for certificate in signing.certificates} == {
        public_fixture_certificate.fingerprint(hashes.SHA256()).hex()
    }


def test_invalid_signing_block_certificate_does_not_block_metadata(tmp_path):
    apk = write_apk(tmp_path / "signing-block.apk", manifest_bytes())
    add_certificate_block(apk, b"invalid certificate")
    signing = inspect_apk(apk).signing
    assert signing.schemes == ("v2",)
    assert signing.certificates == ()
    assert signing.limitations == ("Some v2 certificate metadata is unavailable.",)


def test_unreadable_signing_records_leave_manifest_available(tmp_path):
    path = write_apk(
        tmp_path / "signing.apk",
        manifest_bytes(),
        entries=[
            ("META-INF/FIXTURE.SF", b"Synthetic"),
            ("META-INF/FIXTURE.RSA", b"Invalid certificate container"),
        ],
    )
    inspection = inspect_apk(path)
    assert inspection.manifest.package_name == "com.example.droidtectfixture"
    assert inspection.signing.schemes == ("v1",)
    assert inspection.signing.certificates == ()
    assert inspection.signing.limitations == (
        "Some v1 certificate metadata is unavailable.",
    )


@pytest.mark.parametrize(
    ("filename", "message", "code"),
    [
        ("missing.apk", "could not be found", ApkErrorCode.INVALID_INPUT),
        ("bundle.aab", "Select one .apk", ApkErrorCode.UNSUPPORTED_INPUT),
        ("directory.apk", "regular local APK", ApkErrorCode.INVALID_INPUT),
        ("text.apk", "not an APK archive", ApkErrorCode.INVALID_INPUT),
    ],
)
def test_invalid_input_paths(tmp_path, filename, message, code):
    path = tmp_path / filename
    if filename == "directory.apk":
        path.mkdir()
    if filename == "text.apk":
        path.write_text("Synthetic text", encoding="utf-8")
    with pytest.raises(ApkInspectionError, match=message) as error:
        inspect_apk(path)
    assert error.value.code == code
    assert str(tmp_path) not in str(error.value)


def test_unreadable_path_does_not_include_private_errors(synthetic_apk, monkeypatch):
    def deny_open(path, flags):
        raise PermissionError("private system diagnostic")

    monkeypatch.setattr(os, "open", deny_open)
    with pytest.raises(
        ApkInspectionError, match="could not read the selected APK"
    ) as error:
        inspect_apk(synthetic_apk)
    assert "private system diagnostic" not in str(error.value)


@pytest.mark.parametrize(
    ("manifest", "message", "code"),
    [
        (None, "AndroidManifest.xml at its root", ApkErrorCode.UNSUPPORTED_INPUT),
        (b"<manifest/>", "valid compiled Android manifest", ApkErrorCode.INVALID_INPUT),
        (manifest_bytes(split=True), "requires splits", ApkErrorCode.UNSUPPORTED_INPUT),
    ],
)
def test_unsupported_and_malformed_manifests(tmp_path, manifest, message, code):
    path = write_apk(
        tmp_path / "input.apk", manifest, entries=[("assets/test.txt", b"test")]
    )
    with pytest.raises(ApkInspectionError, match=message) as error:
        inspect_apk(path)
    assert error.value.code == code


def test_incomplete_binary_manifest_root_is_rejected(tmp_path):
    original = manifest_bytes()
    incomplete = original[8:-48] + original[-24:]
    manifest = original[:4] + (len(incomplete) + 8).to_bytes(4, "little") + incomplete
    path = write_apk(tmp_path / "incomplete-manifest.apk", manifest)
    with pytest.raises(ApkInspectionError, match="valid compiled Android manifest"):
        inspect_apk(path)


@pytest.mark.parametrize(
    "name",
    [
        "../outside.txt",
        "assets/../other.txt",
        "/outside.txt",
        "C:/outside.txt",
        "assets\\outside.txt",
    ],
)
def test_unsafe_archive_names_never_extract(tmp_path, name):
    folder = tmp_path / "import"
    folder.mkdir()
    path = write_apk(
        folder / "unsafe.apk", manifest_bytes(), entries=[(name, b"synthetic member")]
    )
    with pytest.raises(ApkInspectionError, match="unsafe archive path"):
        inspect_apk(path)
    assert list(tmp_path.rglob("*")) == [folder, path]


def test_zip_symlink_never_extracts(tmp_path):
    entry = ZipInfo("assets/link")
    entry.create_system = 3
    entry.external_attr = (stat.S_IFLNK | 0o777) << 16
    path = write_apk(
        tmp_path / "link.apk", manifest_bytes(), entries=[(entry, b"../outside.txt")]
    )
    with pytest.raises(ApkInspectionError, match="link or a special archive entry"):
        inspect_apk(path)
    assert list(tmp_path.iterdir()) == [path]


def test_duplicate_archive_members_are_rejected(tmp_path):
    with pytest.warns(UserWarning, match="Duplicate name"):
        path = write_apk(
            tmp_path / "duplicate.apk",
            manifest_bytes(),
            entries=[
                ("assets/duplicate.txt", b"first"),
                ("assets/duplicate.txt", b"second"),
            ],
        )
    with pytest.raises(ApkInspectionError, match="duplicate archive paths"):
        inspect_apk(path)


@pytest.mark.parametrize(
    ("limit", "bound"),
    [
        ("input_bytes", 24),
        ("directory_bytes", 24),
        ("entries", 1),
        ("manifest_bytes", 50),
        ("expanded_bytes", 50),
    ],
)
def test_intake_enforces_resource_limits(synthetic_apk, limit, bound):
    with pytest.raises(ApkInspectionError) as error:
        inspect_apk(synthetic_apk, replace(ApkLimits(), **{limit: bound}))
    assert error.value.code == ApkErrorCode.RESOURCE_LIMIT


def test_expanded_limit_precedes_inflate(tmp_path):
    path = write_apk(
        tmp_path / "compressed.apk",
        manifest_bytes(),
        entries=[("assets/repeated.txt", b"x" * 4096)],
        compress_assets=True,
    )
    with pytest.raises(ApkInspectionError, match="expands beyond"):
        inspect_apk(path, replace(ApkLimits(), expanded_bytes=4096))


@pytest.mark.parametrize("damage", ["truncated", "wrong_crc"])
def test_archive_corruption_is_rejected(synthetic_apk, damage):
    original = synthetic_apk.read_bytes()
    if damage == "truncated":
        altered = original[:-10]
    else:
        altered = original.replace(
            b"Synthetic metadata fixture", b"synthetic metadata fixture"
        )
    synthetic_apk.write_bytes(altered)
    with pytest.raises(ApkInspectionError, match="damaged or incomplete"):
        inspect_apk(synthetic_apk)


def test_missing_parser_has_actionable_error(synthetic_apk, monkeypatch):
    monkeypatch.setitem(sys.modules, "droidtect.engine.adapters.androguard_apk", None)
    with pytest.raises(ApkInspectionError, match="uv sync --locked") as error:
        inspect_apk(synthetic_apk)
    assert error.value.code == ApkErrorCode.MISSING_TOOL


def test_cancel_before_opening_file(synthetic_apk):
    cancelled = Event()
    cancelled.set()
    with pytest.raises(ApkInspectionError) as error:
        inspect_apk(synthetic_apk, cancellation=cancelled)
    assert error.value.code == ApkErrorCode.CANCELLED
