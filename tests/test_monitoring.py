"""Tests for Watchdog event handling and monitoring controls."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from app import create_app
from app.database import get_db
from app.monitoring import MonitoringService, start_monitoring, stop_monitoring


class MonitoringServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "watched"
        self.root.mkdir()
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": Path(self.temp_dir.name) / "test.db",
                "MONITOR_EXCLUDED_DIRS": {".git", ".venv", "venv", "__pycache__"},
                "MONITOR_EXCLUDED_FILES": {"private.txt"},
                "MONITOR_EXCLUDED_PATTERNS": {"*.pyc"},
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

    def send(self, event_type, path, old_path=None):
        event = SimpleNamespace(
            is_directory=False,
            src_path=str(self.root / path),
            dest_path=str(self.root / old_path) if old_path else None,
        )
        callback = {
            "created": self.service.handler.on_created,
            "modified": self.service.handler.on_modified,
            "deleted": self.service.handler.on_deleted,
            "renamed": self.service.handler.on_moved,
        }[event_type]
        if event_type == "renamed":
            event.src_path = str(self.root / old_path)
            event.dest_path = str(self.root / path)
        callback(event)

    def test_records_creation_modification_deletion_and_rename(self):
        self.send("created", "new.txt")
        self.send("modified", "changed.txt")
        self.send("deleted", "removed.txt")
        self.send("renamed", "new-name.txt", old_path="old-name.txt")

        rows = get_db().execute(
            "SELECT event_type, path, old_path, created_at "
            "FROM security_events ORDER BY id"
        ).fetchall()
        self.assertEqual([row["event_type"] for row in rows], [
            "created", "modified", "deleted", "renamed"
        ])
        self.assertEqual(rows[0]["path"], "new.txt")
        self.assertEqual(rows[3]["path"], "new-name.txt")
        self.assertEqual(rows[3]["old_path"], "old-name.txt")
        self.assertTrue(all(row["created_at"].endswith("+00:00") for row in rows))

    def test_excluded_directories_and_files_are_ignored(self):
        self.send("created", ".venv/lib/python.py")
        self.send("created", "__pycache__/module.pyc")
        self.send("created", "private.txt")
        self.send("created", "module.pyc")
        self.assertEqual(
            get_db().execute("SELECT COUNT(*) FROM security_events").fetchone()[0], 0
        )

    def test_duplicate_events_are_debounced(self):
        self.service.debounce_seconds = 1
        path = str(self.root / "same.txt")
        self.assertTrue(self.service.record("modified", path))
        self.assertFalse(self.service.record("modified", path))
        self.assertEqual(
            get_db().execute("SELECT COUNT(*) FROM security_events").fetchone()[0], 1
        )

    def test_unexpected_callback_errors_are_logged_and_returned_safely(self):
        with patch(
            "app.monitoring.process_file_event",
            side_effect=RuntimeError("simulated background failure"),
        ):
            with self.assertLogs("app.monitoring", level="ERROR"):
                result = self.service.record("created", self.root / "new.txt")
        self.assertFalse(result)

    def test_invalid_monitoring_path_is_rejected(self):
        with self.assertRaises(ValueError):
            MonitoringService(self.app, self.root / "missing")
        with self.assertRaises(ValueError):
            MonitoringService(self.app, self.root / "not-a-directory.txt")

    def test_start_and_stop_monitoring(self):
        service = start_monitoring(self.app, self.root)
        self.assertTrue(service.is_running)
        stop_monitoring(self.app)
        self.assertFalse(service.is_running)
        self.assertNotIn("file_security_monitor", self.app.extensions)


if __name__ == "__main__":
    unittest.main()
