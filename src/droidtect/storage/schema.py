from sqlite3 import Connection

_MIGRATIONS = (
    (
        """CREATE TABLE scans (
            scan_id TEXT PRIMARY KEY, identity TEXT NOT NULL, metadata TEXT NOT NULL,
            profile TEXT NOT NULL, mode TEXT NOT NULL, status TEXT NOT NULL,
            started_at TEXT NOT NULL, ended_at TEXT, recovered INTEGER NOT NULL DEFAULT 0
        )""",
        """CREATE TABLE checks (
            id INTEGER PRIMARY KEY, scan_id TEXT NOT NULL REFERENCES scans ON DELETE CASCADE,
            position INTEGER NOT NULL, rule TEXT NOT NULL, status TEXT NOT NULL,
            reason TEXT NOT NULL, UNIQUE (scan_id, position)
        )""",
        """CREATE TABLE findings (
            finding_id TEXT PRIMARY KEY, check_id INTEGER NOT NULL REFERENCES checks ON DELETE CASCADE,
            position INTEGER NOT NULL, detail TEXT NOT NULL, UNIQUE (check_id, position)
        )""",
        """CREATE TABLE reviews (
            finding_id TEXT PRIMARY KEY REFERENCES findings ON DELETE CASCADE,
            status TEXT NOT NULL
        )""",
        """CREATE TABLE evidence (
            id INTEGER PRIMARY KEY, check_id INTEGER NOT NULL REFERENCES checks ON DELETE CASCADE,
            finding_id TEXT REFERENCES findings ON DELETE CASCADE, detail TEXT NOT NULL
        )""",
        "CREATE INDEX evidence_by_check ON evidence(check_id)",
        "CREATE INDEX evidence_by_finding ON evidence(finding_id)",
        "CREATE INDEX scans_by_start ON scans(started_at DESC, scan_id DESC)",
    ),
    (
        "ALTER TABLE scans ADD COLUMN expires_at TEXT",
        "CREATE INDEX scans_by_expiry ON scans(expires_at) WHERE expires_at IS NOT NULL",
    ),
)

SCHEMA_VERSION = len(_MIGRATIONS)


class SchemaError(Exception):
    pass


def migrate(db: Connection) -> None:
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if not 0 <= version <= SCHEMA_VERSION:
        raise SchemaError("This scan history needs a newer version of Droidtect.")
    if (
        version == 0
        and db.execute(
            "SELECT 1 FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' LIMIT 1"
        ).fetchone()
    ):
        raise SchemaError("This database is not a recognized Droidtect history.")
    for next_version, statements in enumerate(_MIGRATIONS[version:], start=version + 1):
        for statement in statements:
            db.execute(statement)
        db.execute(f"PRAGMA user_version = {next_version}")
