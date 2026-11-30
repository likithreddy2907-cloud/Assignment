"""Basic tests for application database setup."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app
from app.database import get_db, utc_now


class DatabaseInitializationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        db_path = Path(self.temp_dir.name) / "test.db"
        self.app = create_app({"TESTING": True, "DATABASE": db_path})
        self.context = self.app.app_context()
        self.context.push()

    def tearDown(self):
        self.context.pop()
        self.temp_dir.cleanup()

    def test_initialization_creates_tables_and_indexes(self):
        db = get_db()
        tables = {
            row["name"]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        indexes = {
            row["name"]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }
        self.assertIn("monitored_files", tables)
        self.assertIn("security_events", tables)
        self.assertTrue(
            {
                "idx_security_events_created_at",
                "idx_security_events_event_type",
                "idx_security_events_path",
                "idx_security_events_classification",
                "idx_security_events_severity",
            }.issubset(indexes)
        )

    def test_database_connection_enables_foreign_keys(self):
        self.assertEqual(get_db().execute("PRAGMA foreign_keys").fetchone()[0], 1)

    def test_utc_timestamp_is_timezone_aware(self):
        timestamp = utc_now()
        self.assertTrue(timestamp.endswith("+00:00"))

    def test_path_is_unique(self):
        db = get_db()
        db.execute("INSERT INTO monitored_files (path) VALUES (?)", ("a.txt",))
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT INTO monitored_files (path) VALUES (?)", ("a.txt",))

    def test_existing_event_rows_survive_classification_migration(self):
        legacy_path = Path(self.temp_dir.name) / "legacy.db"
        connection = sqlite3.connect(legacy_path)
        connection.execute(
            """CREATE TABLE security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                path TEXT NOT NULL,
                old_path TEXT,
                old_sha256 TEXT,
                new_sha256 TEXT,
                details TEXT,
                created_at TEXT NOT NULL
            )"""
        )
        connection.execute(
            """INSERT INTO security_events (event_type, path, details, created_at)
               VALUES ('created', 'old.txt', 'legacy event', '2026-01-01T00:00:00+00:00')"""
        )
        connection.commit()
        connection.close()

        migrated_app = create_app({"TESTING": True, "DATABASE": legacy_path})
        with migrated_app.app_context():
            row = get_db().execute(
                """SELECT event_type, path, details, classification, severity,
                          description, suspicious, metadata
                   FROM security_events WHERE path = 'old.txt'"""
            ).fetchone()

        self.assertEqual(row["event_type"], "created")
        self.assertEqual(row["details"], "legacy event")
        self.assertIsNone(row["classification"])
        self.assertIsNone(row["severity"])
        self.assertIsNone(row["description"])
        self.assertEqual(row["suspicious"], 0)
        self.assertIsNone(row["metadata"])


if __name__ == "__main__":
    unittest.main()
