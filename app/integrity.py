"""Chunk-based SHA-256 hashing and file integrity state updates."""

import hashlib
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from app.database import get_db, utc_now
from app.events import record_classified_event

logger = logging.getLogger(__name__)


def calculate_sha256(file_path, chunk_size=64 * 1024):
    """Return a file's SHA-256 digest without loading it all into memory."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")

    digest = hashlib.sha256()
    with open(file_path, "rb") as file_handle:
        while True:
            chunk = file_handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _file_metadata(file_path):
    """Return file size and modification time formatted in UTC."""
    file_stat = Path(file_path).stat()
    modified_at = datetime.fromtimestamp(
        file_stat.st_mtime, tz=timezone.utc
    ).isoformat(timespec="seconds")
    return file_stat.st_size, modified_at


def _insert_security_event(db, app, event_type, path, created_at, **values):
    return record_classified_event(
        db,
        app_config=app.config,
        event_type=event_type,
        path=path,
        created_at=created_at,
        old_path=values.get("old_path"),
        old_sha256=values.get("old_sha256"),
        new_sha256=values.get("new_sha256"),
        details=values.get("details"),
    )


def process_file_event(app, file_path, relative_path, event_type, old_path=None):
    """Hash, record, and update database state for one file event.

    Hashing and stat failures do not stop Watchdog. The filesystem event is
    still recorded with an explanatory detail, allowing a later modification
    event to establish or refresh the file's baseline.
    """
    if event_type not in {"created", "modified", "deleted", "renamed"}:
        raise ValueError(f"Unsupported file event type: {event_type}")

    try:
        with app.app_context():
            db = get_db()
            timestamp = utc_now()
            old_record = db.execute(
                "SELECT sha256, is_present FROM monitored_files WHERE path = ?",
                (relative_path,),
            ).fetchone()
            old_sha256 = old_record["sha256"] if old_record else None
            new_sha256 = None
            details = f"File {event_type}: {relative_path}"

            if event_type in {"created", "modified"}:
                try:
                    new_sha256 = calculate_sha256(file_path)
                    size_bytes, modified_at = _file_metadata(file_path)
                except OSError as error:
                    new_sha256 = None
                    size_bytes = None
                    modified_at = None
                    details = (
                        f"File {event_type}: {relative_path}; "
                        f"SHA-256 unavailable ({type(error).__name__})"
                    )

                if new_sha256 is not None:
                    if event_type == "modified" and old_sha256 is not None:
                        if old_sha256 == new_sha256:
                            details = (
                                f"File modified: {relative_path}; "
                                "SHA-256 content unchanged"
                            )
                        else:
                            details = (
                                f"File modified: {relative_path}; "
                                "SHA-256 integrity changed"
                            )
                    elif event_type == "modified":
                        details = (
                            f"File modified: {relative_path}; "
                            "initial SHA-256 baseline established"
                        )
                    else:
                        details = f"File created: {relative_path}; SHA-256 baseline stored"

                    db.execute(
                        """INSERT INTO monitored_files
                           (path, sha256, size_bytes, modified_at, last_scanned_at, is_present)
                           VALUES (?, ?, ?, ?, ?, 1)
                           ON CONFLICT(path) DO UPDATE SET
                               sha256 = excluded.sha256,
                               size_bytes = excluded.size_bytes,
                               modified_at = excluded.modified_at,
                               last_scanned_at = excluded.last_scanned_at,
                               is_present = 1""",
                        (
                            relative_path,
                            new_sha256,
                            size_bytes,
                            modified_at,
                            timestamp,
                        ),
                    )
                else:
                    db.execute(
                        """INSERT INTO monitored_files
                           (path, last_scanned_at, is_present)
                           VALUES (?, ?, 1)
                           ON CONFLICT(path) DO UPDATE SET
                               last_scanned_at = excluded.last_scanned_at,
                               is_present = 1""",
                        (relative_path, timestamp),
                    )

                _insert_security_event(
                    db,
                    app,
                    event_type,
                    relative_path,
                    timestamp,
                    old_sha256=old_sha256,
                    new_sha256=new_sha256,
                    details=details,
                )

            elif event_type == "deleted":
                db.execute(
                    """UPDATE monitored_files
                       SET is_present = 0, last_scanned_at = ?
                       WHERE path = ?""",
                    (timestamp, relative_path),
                )
                _insert_security_event(
                    db,
                    app,
                    event_type,
                    relative_path,
                    timestamp,
                    old_sha256=old_sha256,
                    details=details,
                )

            else:  # renamed
                old_relative_path = old_path
                old_file = db.execute(
                    "SELECT sha256 FROM monitored_files WHERE path = ?",
                    (old_relative_path,),
                ).fetchone()
                previous_hash = old_file["sha256"] if old_file else None
                if old_relative_path:
                    db.execute(
                        """UPDATE monitored_files SET path = ?, last_scanned_at = ?
                           WHERE path = ?""",
                        (relative_path, timestamp, old_relative_path),
                    )
                _insert_security_event(
                    db,
                    app,
                    event_type,
                    relative_path,
                    timestamp,
                    old_path=old_relative_path,
                    old_sha256=previous_hash,
                    details=f"File renamed from {old_relative_path} to {relative_path}",
                )

            db.commit()
        return True
    except (OSError, sqlite3.Error):
        logger.exception("Could not process %s event for %s", event_type, relative_path)
        return False
