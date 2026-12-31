from datetime import UTC, datetime, timedelta

import pytest
from apk_fixture import (
    add_certificate_block,
    manifest_bytes,
    review_manifest,
    write_apk,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from PySide6.QtWidgets import QApplication

from droidtect import APP_NAME
from droidtect.ui.theme import apply_light_theme


@pytest.fixture(scope="session")
def qt_app() -> QApplication:
    application = QApplication([])
    application.setApplicationName(APP_NAME)
    apply_light_theme(application)
    return application


@pytest.fixture
def synthetic_apk(tmp_path):
    return write_apk(
        tmp_path / "droidtect-fixture.apk",
        manifest_bytes(),
        entries=[("assets/readme.txt", b"Synthetic metadata fixture\n")],
    )


@pytest.fixture
def public_fixture_certificate():
    # Only the public certificate is included in synthetic signing records.
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Droidtect fixture")]
    )
    valid_from = datetime(2025, 1, 1, tzinfo=UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(valid_from)
        .not_valid_after(valid_from + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )


@pytest.fixture
def review_apk(tmp_path, public_fixture_certificate):
    apk = write_apk(tmp_path / "review-fixture.apk", review_manifest())
    add_certificate_block(apk, public_fixture_certificate.public_bytes(Encoding.DER))
    return apk
