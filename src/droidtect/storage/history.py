"""Transactional scan history and a local store for redacted evidence records."""

import json
import sqlite3
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

from droidtect.domain.history import ApkIdentity, HistoryEntry, Retention, ScanRecord
from droidtect.domain.redaction import redact_text
from droidtect.domain.scan import (
    CheckResult,
    CheckStatus,
    ScanProfile,
    ScanRequest,
    ScanResult,
    ScanStatus,
)
from droidtect.storage.codec import (
    finding_payload,
    pack,
    read_evidence,
    read_finding,
    read_rule,
    utc_text,
)
from droidtect.storage.schema import SchemaError, migrate

PAGE_SIZE = 50
_INTERRUPTED = "Droidtect closed before the final scan state was saved. Only saved checks are available."


class StorageError(Exception):
    pass


class HistoryStore:
    def __init__(self, database: Path) -> None:
        self.database = database

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            self.database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            db = sqlite3.connect(self.database, timeout=1.5, isolation_level=None)
            try:
                db.row_factory = sqlite3.Row
                db.create_function("casefold", 1, str.casefold, deterministic=True)
                db.execute("PRAGMA foreign_keys = ON")
                db.execute("PRAGMA secure_delete = ON")
                db.execute("PRAGMA trusted_schema = OFF")
                # Migrate and run each operation under a single rollback boundary.
                db.execute("BEGIN IMMEDIATE")
                migrate(db)
                yield db
                db.execute("COMMIT")
            finally:
                db.close()
        except SchemaError as error:
            raise StorageError(str(error)) from None
        except (sqlite3.Error, OSError, ValueError, TypeError, KeyError) as error:
            if isinstance(error, sqlite3.OperationalError) and getattr(
                error, "sqlite_errorcode", None
            ) in (
                sqlite3.SQLITE_BUSY,
                sqlite3.SQLITE_LOCKED,
            ):
                raise StorageError(
                    "Local history is busy. Try again in a moment."
                ) from None
            raise StorageError(
                "Droidtect could not read or update local history. Check the data folder and try again."
            ) from None

    def start(self, record: ScanRecord, retention: Retention) -> None:
        if retention == Retention.SESSION:
            return
        result = record.result
        identity = pack(asdict(record.apk))
        expires = (
            result.started_at + timedelta(days=30)
            if retention == Retention.THIRTY_DAYS
            else None
        )
        with self._transaction() as db:
            self._cleanup(db, datetime.now(UTC))
            db.execute(
                """INSERT INTO scans
                    (scan_id, identity, metadata, profile, mode, status, started_at, ended_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.scan_id,
                    identity,
                    self._metadata(result),
                    redact_text(result.profile.title),
                    result.mode,
                    result.status,
                    utc_text(result.started_at),
                    None
                    if result.status == ScanStatus.RUNNING
                    else utc_text(result.ended_at),
                    utc_text(expires) if expires is not None else None,
                ),
            )
            for position, check in enumerate(result.checks):
                self._write_check(db, result.scan_id, position, check)

    def checkpoint(self, scan_id: str, position: int, check: CheckResult) -> None:
        with self._transaction() as db:
            db.execute(
                "DELETE FROM checks WHERE scan_id = ? AND position = ?",
                (scan_id, position),
            )
            self._write_check(db, scan_id, position, check)

    def finish(self, record: ScanRecord) -> None:
        result = record.result
        with self._transaction() as db:
            cursor = db.execute(
                "UPDATE scans SET metadata = ?, status = ?, ended_at = ?, recovered = 0 WHERE scan_id = ?",
                (
                    self._metadata(result),
                    result.status,
                    utc_text(result.ended_at),
                    result.scan_id,
                ),
            )
            if not cursor.rowcount:
                raise StorageError("This scan is no longer in local history.")
            db.execute("DELETE FROM checks WHERE scan_id = ?", (result.scan_id,))
            for position, check in enumerate(result.checks):
                self._write_check(db, result.scan_id, position, check)

    def interrupt(self, scan_id: str) -> None:
        with self._transaction() as db:
            self._recover(db, utc_text(datetime.now(UTC)), scan_id=scan_id)

    def list(
        self, search: str = "", status: ScanStatus | None = None, page: int = 0
    ) -> tuple[tuple[HistoryEntry, ...], bool]:
        with self._transaction() as db:
            self._cleanup(db, datetime.now(UTC))
            rows = db.execute(
                """SELECT scans.*, (SELECT count(*) FROM findings JOIN checks ON findings.check_id = checks.id
                    WHERE checks.scan_id = scans.scan_id) AS finding_count
                    FROM scans WHERE (:status IS NULL OR status = :status) AND (
                        instr(casefold(json_extract(identity, '$.filename')), :search) > 0 OR
                        instr(casefold(coalesce(json_extract(identity, '$.package_name'), '')), :search) > 0 OR
                        instr(casefold(coalesce(json_extract(identity, '$.version_name'), '')), :search) > 0 OR
                        instr(casefold(json_extract(identity, '$.sha256')), :search) > 0
                    ) ORDER BY started_at DESC, scan_id DESC LIMIT :limit OFFSET :offset""",
                {
                    "status": status,
                    "search": search.strip().casefold(),
                    "limit": PAGE_SIZE + 1,
                    "offset": page * PAGE_SIZE,
                },
            ).fetchall()
            return tuple(self._entry(row) for row in rows[:PAGE_SIZE]), len(
                rows
            ) > PAGE_SIZE

    def open(self, scan_id: str) -> ScanRecord:
        with self._transaction() as db:
            self._cleanup(db, datetime.now(UTC))
            row = db.execute(
                "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            if row is None or row["ended_at"] is None:
                raise StorageError(
                    "This scan is unavailable. Refresh history and select a finished scan."
                )
            metadata = json.loads(row["metadata"])
            if metadata.pop("version") != 1:
                raise StorageError(
                    "This saved scan uses an unsupported result version."
                )
            profile = metadata.pop("profile")
            profile["rule_ids"] = tuple(profile["rule_ids"])
            limitations = tuple(metadata.pop("limitations")) + (
                (_INTERRUPTED,) if row["recovered"] else ()
            )
            result = ScanResult(
                scan_id=scan_id,
                apk_sha256=metadata["apk_sha256"],
                package_name=metadata["package_name"],
                request=ScanRequest(**metadata["request"]),
                profile=ScanProfile(**profile),
                rule_set_version=metadata["rule_set_version"],
                tool_versions=tuple(map(tuple, metadata["tool_versions"])),
                status=ScanStatus(row["status"]),
                started_at=datetime.fromisoformat(row["started_at"]),
                ended_at=datetime.fromisoformat(row["ended_at"]),
                checks=self._read_checks(db, scan_id),
                limitations=limitations,
                mode=row["mode"],
            )
            return ScanRecord(ApkIdentity(**json.loads(row["identity"])), result)

    def delete(self, scan_id: str) -> bool:
        with self._transaction() as db:
            cursor = db.execute(
                "DELETE FROM scans WHERE scan_id = ? AND status <> ?",
                (scan_id, ScanStatus.RUNNING),
            )
            return bool(cursor.rowcount)

    @staticmethod
    def _metadata(result: ScanResult) -> str:
        return pack(
            {
                "version": 1,
                "apk_sha256": result.apk_sha256,
                "package_name": result.package_name,
                "request": asdict(result.request),
                "profile": asdict(result.profile),
                "rule_set_version": result.rule_set_version,
                "tool_versions": result.tool_versions,
                "limitations": result.limitations,
            }
        )

    @staticmethod
    def _write_check(
        db: sqlite3.Connection, scan_id: str, position: int, check: CheckResult
    ) -> None:
        check_id = db.execute(
            "INSERT INTO checks (scan_id, position, rule, status, reason) VALUES (?, ?, ?, ?, ?)",
            (
                scan_id,
                position,
                pack(asdict(check.rule)),
                check.status,
                redact_text(check.reason),
            ),
        ).lastrowid
        for index, finding in enumerate(check.findings):
            db.execute(
                "INSERT INTO findings (finding_id, check_id, position, detail) VALUES (?, ?, ?, ?)",
                (finding.finding_id, check_id, index, finding_payload(finding)),
            )
            db.execute(
                "INSERT INTO reviews VALUES (?, ?)",
                (finding.finding_id, finding.review_status),
            )
        evidence = [(check_id, None, pack(asdict(item))) for item in check.observations]
        evidence.extend(
            (check_id, finding.finding_id, pack(asdict(item)))
            for finding in check.findings
            for item in finding.evidence
        )
        db.executemany(
            "INSERT INTO evidence (check_id, finding_id, detail) VALUES (?, ?, ?)",
            evidence,
        )

    @staticmethod
    def _read_checks(db: sqlite3.Connection, scan_id: str) -> tuple[CheckResult, ...]:
        evidence = defaultdict(list)
        observations = defaultdict(list)
        for row in db.execute(
            "SELECT evidence.* FROM evidence JOIN checks ON check_id = checks.id WHERE scan_id = ? ORDER BY evidence.id",
            (scan_id,),
        ):
            destination, key = (
                (observations, row["check_id"])
                if row["finding_id"] is None
                else (evidence, row["finding_id"])
            )
            destination[key].append(read_evidence(row["detail"]))
        findings = defaultdict(list)
        for row in db.execute(
            """SELECT findings.*, reviews.status AS review_state FROM findings
                JOIN checks ON check_id = checks.id JOIN reviews USING (finding_id)
                WHERE scan_id = ? ORDER BY findings.position""",
            (scan_id,),
        ):
            findings[row["check_id"]].append(
                read_finding(row, scan_id, evidence[row["finding_id"]])
            )
        return tuple(
            CheckResult(
                read_rule(row["rule"]),
                CheckStatus(row["status"]),
                row["reason"],
                tuple(findings[row["id"]]),
                tuple(observations[row["id"]]),
            )
            for row in db.execute(
                "SELECT * FROM checks WHERE scan_id = ? ORDER BY position", (scan_id,)
            )
        )

    @staticmethod
    def _entry(row: sqlite3.Row) -> HistoryEntry:
        return HistoryEntry(
            row["scan_id"],
            ApkIdentity(**json.loads(row["identity"])),
            row["profile"],
            row["mode"],
            ScanStatus(row["status"]),
            datetime.fromisoformat(row["started_at"]),
            row["finding_count"],
            datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
        )

    def _cleanup(self, db: sqlite3.Connection, now: datetime) -> None:
        self._recover(
            db, utc_text(now), stale_before=utc_text(now - timedelta(minutes=2))
        )
        db.execute("DELETE FROM scans WHERE expires_at <= ?", (utc_text(now),))

    @staticmethod
    def _recover(
        db: sqlite3.Connection,
        ended: str,
        *,
        scan_id: str | None = None,
        stale_before: str | None = None,
    ) -> None:
        db.execute(
            """UPDATE scans SET status = CASE WHEN EXISTS (
                    SELECT 1 FROM checks WHERE checks.scan_id = scans.scan_id AND (
                        checks.status IN (?, ?, ?) OR EXISTS (SELECT 1 FROM evidence WHERE check_id = checks.id)
                    )
                ) THEN ? ELSE ? END, ended_at = ?, recovered = 1
                WHERE status = ? AND (scan_id = ? OR started_at <= ?)""",
            (
                CheckStatus.PASSED,
                CheckStatus.FINDING_REPORTED,
                CheckStatus.NOT_APPLICABLE,
                ScanStatus.PARTIAL,
                ScanStatus.FAILED,
                ended,
                ScanStatus.RUNNING,
                scan_id,
                stale_before,
            ),
        )
