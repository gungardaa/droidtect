"""Synthetic Android binary XML and deterministic APK test fixtures."""

from struct import pack
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

NS = "http://schemas.android.com/apk/res/android"
NO_INDEX = 0xFFFFFFFF


def _chunk(kind: int, header: bytes, contents: bytes) -> bytes:
    return (
        pack("<HHI", kind, 8 + len(header), 8 + len(header) + len(contents))
        + header
        + contents
    )


def _length(value: int) -> bytes:
    if value < 128:
        return bytes([value])
    return bytes([0x80 | (value >> 8), value & 0xFF])


def manifest_bytes(
    *,
    sparse: bool = False,
    split: bool = False,
    label: str = "Droidtect Test App",
    target_sdk: int | None = 35,
    application: tuple[tuple[str, str | int], ...] | None = (),
    components: dict[str, tuple[tuple[str, str | int], ...]] | None = None,
    permissions: tuple[tuple[str, bool, str | int | None], ...] = (),
) -> bytes:
    strings: dict[str, int] = {}

    def index(value: str | None) -> int:
        return NO_INDEX if value is None else strings.setdefault(value, len(strings))

    def node(kind: int, contents: bytes) -> bytes:
        return _chunk(kind, pack("<II", 1, NO_INDEX), contents)

    def start(tag: str, attributes: list[tuple[str | None, str, str | int]]) -> bytes:
        extension = pack(
            "<II6H", NO_INDEX, index(tag), 20, 20, len(attributes), 0, 0, 0
        )
        for namespace, name, value in attributes:
            raw_index = index(value) if isinstance(value, str) else NO_INDEX
            value_type = (
                0x03
                if isinstance(value, str)
                else 0x12
                if isinstance(value, bool)
                else 0x10
            )
            data = raw_index if isinstance(value, str) else value
            extension += pack(
                "<IIIHBBI",
                index(namespace),
                index(name),
                raw_index,
                8,
                0,
                value_type,
                data,
            )
        return node(0x0102, extension)

    def end(tag: str) -> bytes:
        return node(0x0103, pack("<II", NO_INDEX, index(tag)))

    namespace = pack("<II", index("android"), index(NS))
    manifest_attrs = [(None, "package", "com.example.droidtectfixture")]
    if not sparse:
        manifest_attrs += [(NS, "versionCode", 42), (NS, "versionName", "1.2.3")]
    if split:
        manifest_attrs.append((None, "split", "config.test"))
    xml = node(0x0100, namespace) + start("manifest", manifest_attrs)
    if not sparse:
        sdk = [(NS, "minSdkVersion", 23)]
        if target_sdk is not None:
            sdk.append((NS, "targetSdkVersion", target_sdk))
        xml += start("uses-sdk", sdk) + end("uses-sdk")
    for permission, sdk_23, max_sdk in permissions:
        tag = "uses-permission-sdk-23" if sdk_23 else "uses-permission"
        attributes = [(NS, "name", permission)]
        if max_sdk is not None:
            attributes.append((NS, "maxSdkVersion", max_sdk))
        xml += start(tag, attributes) + end(tag)
    if application is not None:
        xml += start(
            "application",
            [(NS, "label", label), *((NS, key, value) for key, value in application)],
        )
        if not sparse:
            component_names = (
                ("activity", ".MainActivity"),
                ("activity-alias", ".Launcher"),
                ("service", "UpdateService"),
                ("receiver", "com.example.events.UpdateReceiver"),
                ("provider", ".FixtureProvider"),
            )
            for kind, name in component_names:
                attributes = [(NS, "name", name)]
                if components is not None:
                    attributes.extend(
                        (NS, key, value) for key, value in components.get(kind, ())
                    )
                xml += start(kind, attributes) + end(kind)
        xml += end("application")
    xml += end("manifest") + node(0x0101, namespace)

    offsets = bytearray()
    pool = bytearray()
    for string in strings:
        encoded = string.encode("utf-8")
        offsets.extend(pack("<I", len(pool)))
        pool.extend(
            _length(len(string.encode("utf-16-le")) // 2)
            + _length(len(encoded))
            + encoded
            + b"\x00"
        )
    pool.extend(b"\x00" * (-len(pool) % 4))
    header = pack("<IIIII", len(strings), 0, 0x100, 28 + len(offsets), 0)
    return _chunk(0x0003, b"", _chunk(0x0001, header, offsets + pool) + xml)


def review_manifest() -> bytes:
    return manifest_bytes(
        application=(
            ("debuggable", True),
            ("allowBackup", True),
            ("usesCleartextTraffic", True),
        ),
        components={
            "activity": (
                ("exported", True),
                ("permission", "com.example.fixture.PRIVATE_SCOPE"),
            )
        },
        permissions=(
            ("android.permission.CAMERA", True, 34),
            ("android.permission.RECORD_AUDIO", False, None),
        ),
    )


def write_apk(
    path, manifest: bytes | None, *, entries=(), compress_assets: bool = False
):
    members = [] if manifest is None else [("AndroidManifest.xml", manifest)]
    members.extend(entries)
    with ZipFile(path, "w") as archive:
        for name, content in members:
            info = (
                name
                if isinstance(name, ZipInfo)
                else ZipInfo(name, (2025, 1, 1, 0, 0, 0))
            )
            if isinstance(name, str):
                # Keep literal names for cross-platform negative fixtures.
                info.filename = name
                info.create_system = 3
            info.compress_type = (
                ZIP_DEFLATED
                if compress_assets and info.filename.startswith("assets/")
                else ZIP_STORED
            )
            archive.writestr(info, content)
    return path


def add_certificate_block(
    path, certificate: bytes, schemes: tuple[str, ...] = ("v2",)
) -> None:
    """Add synthetic certificate records with empty signature fields."""
    raw = path.read_bytes()
    end = len(raw) - 22  # The fixture has neither ZIP64 nor a ZIP comment.
    assert raw[end : end + 4] == b"PK\x05\x06"
    offset = int.from_bytes(raw[end + 16 : end + 20], "little")

    def prefixed(data: bytes) -> bytes:
        return pack("<I", len(data)) + data

    pairs = bytearray()
    for scheme in schemes:
        sdk = b"" if scheme == "v2" else pack("<II", 28, 35)
        signed_data = (
            prefixed(b"") + prefixed(prefixed(certificate)) + sdk + prefixed(b"")
        )
        signer = prefixed(signed_data) + sdk + prefixed(b"") + prefixed(b"")
        content = prefixed(prefixed(signer))
        identifier = {"v2": 0x7109871A, "v3": 0xF05368C0, "v3.1": 0x1B93AD61}[scheme]
        pairs.extend(pack("<QI", len(content) + 4, identifier) + content)
    size = pack("<Q", len(pairs) + 24)
    block = size + pairs + size + b"APK Sig Block 42"
    path.write_bytes(
        raw[:offset]
        + block
        + raw[offset : end + 16]
        + pack("<I", offset + len(block))
        + raw[end + 20 :]
    )
