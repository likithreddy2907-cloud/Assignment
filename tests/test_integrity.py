"""Tests for SHA-256 hashing and monitored-file integrity tracking."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import create_app
from app.database import get_db
from app.integrity import calculate_sha256
from app.monitoring import MonitoringService


class IntegrityServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "watched"
        self.root.mkdir()
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": Path(self.temp_dir.name) / "test.db",
            }
        )
        self.context = self.app.app_context()
        self.context.push()
        self.service = MonitoringService(self.app, self.root, debounce_seconds=0)

    def tearDown(self):
        if self.service.is_running:
            self.service.stop()
        self.context.pop()
        self.temp_dir.cleanup()

    def file_event(self, event_type, name):
        event = type("FileEvent", (), {"is_directory": False})()
        event.src_path = str(self.root / name)
        callback = {
            "created": self.service.handler.on_created,
            "modified": self.service.handler.on_modified,
            "deleted": self.service.handler.on_deleted,
        }[event_type]
        callback(event)

    def test_hash_uses_sha256_and_supports_chunks(self):
        contents = b"integrity data" * 20_000
        file_path = self.root / "large.bin"
        file_path.write_bytes(contents)

        self.assertEqual(
            calculate_sha256(file_path, chunk_size=4096),
            hashlib.sha256(contents).hexdigest(),
        )

    def test_hash_rejects_non_positive_chunk_size(self):
        with self.assertRaises(ValueError):
            calculate_sha256(self.root / "unused", chunk_size=0)

    def test_creation_stores_sha256_baseline(self):
        file_path = self.root / "report.txt"
        file_path.write_text("original contents", encoding="utf-8")
        self.file_event("created", "report.txt")

        row = get_db().execute(
            "SELECT sha256, size_bytes, modified_at, last_scanned_at, is_present "
            "FROM monitored_files WHERE path = ?",
            ("report.txt",),
        ).fetchone()
        self.assertEqual(row["sha256"], hashlib.sha256(b"original contents").hexdigest())
        self.assertEqual(row["size_bytes"], len(b"original contents"))
        self.assertTrue(row["modified_at"].endswith("+00:00"))
        self.assertTrue(row["last_scanned_at"].endswith("+00:00"))
        self.assertEqual(row["is_present"], 1)

        event = get_db().execute(
            "SELECT event_type, new_sha256, classification, severity, description, "
            "suspicious, metadata FROM security_events WHERE path = ?",
            ("report.txt",),
        ).fetchone()
        self.assertEqual(event["event_type"], "created")
        self.assertEqual(event["new_sha256"], row["sha256"])
        self.assertEqual(event["classification"], "file_created")
        self.assertEqual(event["severity"], "LOW")
        self.assertIn("new file", event["description"])
        self.assertEqual(event["suspicious"], 0)
        self.assertEqual(json.loads(event["metadata"])["event_type"], "created")

    def test_modification_compares_and_updates_hash(self):
        file_path = self.root / "report.txt"
        file_path.write_text("before", encoding="utf-8")
        self.file_event("created", "report.txt")
        file_path.write_text("after", encoding="utf-8")
        self.file_event("modified", "report.txt")

        events = get_db().execute(
            "SELECT event_type, old_sha256, new_sha256, details, classification, severity "
            "FROM security_events WHERE path = ? ORDER BY id",
            ("report.txt",),
        ).fetchall()
        current = get_db().execute(
            "SELECT sha256 FROM monitored_files WHERE path = ?", ("report.txt",)
        ).fetchone()
        before_hash = hashlib.sha256(b"before").hexdigest()
        after_hash = hashlib.sha256(b"after").hexdigest()
        self.assertEqual(events[1]["event_type"], "modified")
        self.assertEqual(events[1]["old_sha256"], before_hash)
        self.assertEqual(events[1]["new_sha256"], after_hash)
        self.assertIn("integrity changed", events[1]["details"])
        self.assertEqual(events[1]["classification"], "integrity_changed")
        self.assertEqual(events[1]["severity"], "MEDIUM")
        self.assertEqual(current["sha256"], after_hash)

    def test_same_content_modification_is_recorded_without_integrity_change(self):
        file_path = self.root / "same.txt"
        file_path.write_text("same", encoding="utf-8")
        self.file_event("created", "same.txt")
        self.file_event("modified", "same.txt")

        event = get_db().execute(
            "SELECT old_sha256, new_sha256, details FROM security_events "
            "WHERE event_type = 'modified' AND path = ?",
            ("same.txt",),
        ).fetchone()
        self.assertEqual(event["old_sha256"], event["new_sha256"])
        self.assertIn("content unchanged", event["details"])

    def test_repeated_modifications_are_stored_with_review_flag(self):
        self.app.config["EVENT_CLASSIFICATION_RULES"] = {
            "modification_window_seconds": 60,
            "high_modification_threshold": 2,
            "critical_modification_threshold": 3,
        }
        file_path = self.root / "frequent.txt"
        file_path.write_text("version 0", encoding="utf-8")
        self.file_event("created", "frequent.txt")
        for version in range(1, 4):
            file_path.write_text(f"version {version}", encoding="utf-8")
            self.file_event("modified", "frequent.txt")

        events = get_db().execute(
            """SELECT classification, severity, suspicious, description, metadata
               FROM security_events
               WHERE event_type = 'modified' AND path = ? ORDER BY id""",
            ("frequent.txt",),
        ).fetchall()
        self.assertEqual(events[0]["severity"], "MEDIUM")
        self.assertEqual(events[1]["severity"], "HIGH")
        self.assertEqual(events[2]["severity"], "CRITICAL")
        self.assertEqual(events[2]["suspicious"], 1)
        self.assertIn("review is suggested", events[2]["description"])
        self.assertEqual(json.loads(events[2]["metadata"])["rule_triggered"],
                         "repeated_modifications")

    def test_deletion_marks_file_absent_and_keeps_last_hash(self):
        file_path = self.root / "gone.txt"
        file_path.write_text("remember me", encoding="utf-8")
        self.file_event("created", "gone.txt")
        file_path.unlink()
        self.file_event("deleted", "gone.txt")

        row = get_db().execute(
            "SELECT sha256, is_present FROM monitored_files WHERE path = ?",
            ("gone.txt",),
        ).fetchone()
        event = get_db().execute(
            "SELECT event_type, old_sha256, created_at FROM security_events "
            "WHERE event_type = 'deleted' AND path = ?",
            ("gone.txt",),
        ).fetchone()
        self.assertEqual(row["sha256"], hashlib.sha256(b"remember me").hexdigest())
        self.assertEqual(row["is_present"], 0)
        self.assertEqual(event["old_sha256"], row["sha256"])
        self.assertTrue(event["created_at"].endswith("+00:00"))

    def test_permission_error_is_logged_without_stopping_monitoring(self):
        file_path = self.root / "restricted.txt"
        file_path.write_text("not readable", encoding="utf-8")
        with patch("builtins.open", side_effect=PermissionError("access denied")):
            self.file_event("created", "restricted.txt")

        file_row = get_db().execute(
            "SELECT sha256, is_present FROM monitored_files WHERE path = ?",
            ("restricted.txt",),
        ).fetchone()
        event = get_db().execute(
            "SELECT details FROM security_events WHERE path = ?",
            ("restricted.txt",),
        ).fetchone()
        self.assertIsNone(file_row["sha256"])
        self.assertEqual(file_row["is_present"], 1)
        self.assertIn("PermissionError", event["details"])

    def test_file_disappearing_during_hash_is_handled(self):
        file_path = self.root / "vanishing.txt"
        file_path.write_text("temporary", encoding="utf-8")
        with patch(
            "app.integrity.calculate_sha256",
            side_effect=FileNotFoundError("file disappeared"),
        ):
            self.file_event("created", "vanishing.txt")

        event = get_db().execute(
            "SELECT details FROM security_events WHERE path = ?",
            ("vanishing.txt",),
        ).fetchone()
        self.assertIn("FileNotFoundError", event["details"])


if __name__ == "__main__":
    unittest.main()
