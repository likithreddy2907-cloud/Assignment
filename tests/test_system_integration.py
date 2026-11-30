"""End-to-end tests using a real Watchdog observer and Flask API."""

import hashlib
import tempfile
import time
import unittest
from pathlib import Path

from app import create_app
from app.database import get_db


class FilesystemApiIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "watched"
        self.root.mkdir()
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": Path(self.temp_dir.name) / "integration.db",
                "MONITOR_BLOCKED_PATHS": set(),
                "MONITOR_BLOCKED_EXACT_PATHS": {"/"},
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.client.post("/api/monitoring/stop")
        self.temp_dir.cleanup()

    def wait_for(self, predicate, description, timeout=8):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.05)
        self.fail(f"Timed out waiting for real filesystem event: {description}")

    def database_event(self, event_type, path):
        with self.app.app_context():
            return get_db().execute(
                """SELECT * FROM security_events
                   WHERE event_type = ? AND path = ? ORDER BY id DESC LIMIT 1""",
                (event_type, path),
            ).fetchone()

    def test_real_create_modify_rename_delete_events_reach_database_and_api(self):
        # The API passes current_app (a LocalProxy). The observer thread must
        # retain the actual Flask app object after the request context ends.
        started = self.client.post(
            "/api/monitoring/start", json={"directory": str(self.root)}
        )
        self.assertEqual(started.status_code, 200, started.get_json())
        self.assertTrue(started.get_json()["data"]["is_running"])

        file_path = self.root / "sample.txt"
        file_path.touch()
        self.wait_for(
            lambda: self.database_event("created", "sample.txt") is not None,
            "creation and initial SHA-256 baseline",
        )
        created = self.database_event("created", "sample.txt")
        empty_hash = hashlib.sha256(b"").hexdigest()
        self.assertEqual(created["new_sha256"], empty_hash)
        self.assertEqual(created["classification"], "file_created")

        contents = b"updated content for integrity integration"
        file_path.write_bytes(contents)
        expected_hash = hashlib.sha256(contents).hexdigest()
        self.wait_for(
            lambda: (
                (row := self.database_event("modified", "sample.txt")) is not None
                and row["new_sha256"] == expected_hash
            ),
            "modified event with changed SHA-256",
        )
        modified = self.database_event("modified", "sample.txt")
        self.assertEqual(modified["old_sha256"], empty_hash)
        self.assertEqual(modified["new_sha256"], expected_hash)
        self.assertEqual(modified["classification"], "integrity_changed")
        self.assertEqual(modified["severity"], "MEDIUM")

        renamed_path = self.root / "renamed.txt"
        file_path.rename(renamed_path)
        self.wait_for(
            lambda: self.database_event("renamed", "renamed.txt") is not None,
            "rename event",
        )
        renamed = self.database_event("renamed", "renamed.txt")
        self.assertEqual(renamed["old_path"], "sample.txt")
        self.assertEqual(renamed["old_sha256"], expected_hash)
        self.wait_for(
            lambda: bool(
                self.client.get("/api/files?search=renamed.txt")
                .get_json()["data"]["items"]
            ),
            "renamed file inventory API record",
        )

        renamed_path.unlink()
        self.wait_for(
            lambda: self.database_event("deleted", "renamed.txt") is not None,
            "deletion event",
        )
        with self.app.app_context():
            file_record = get_db().execute(
                "SELECT is_present, sha256 FROM monitored_files WHERE path = ?",
                ("renamed.txt",),
            ).fetchone()
        self.assertEqual(file_record["is_present"], 0)
        self.assertEqual(file_record["sha256"], expected_hash)

        events_response = self.client.get("/api/events?per_page=100")
        self.assertEqual(events_response.status_code, 200)
        api_events = events_response.get_json()["data"]["items"]
        self.assertTrue(any(
            event["event_type"] == "created" and event["path"] == "sample.txt"
            for event in api_events
        ))
        self.assertTrue(any(
            event["classification"] == "integrity_changed"
            and event["new_sha256"] == expected_hash
            for event in api_events
        ))
        self.assertTrue(any(
            event["event_type"] == "renamed" and event["old_path"] == "sample.txt"
            for event in api_events
        ))
        self.assertTrue(any(
            event["event_type"] == "deleted" and event["path"] == "renamed.txt"
            for event in api_events
        ))

        stats = self.client.get("/api/dashboard/stats").get_json()["data"]
        analytics = self.client.get("/api/dashboard/analytics").get_json()["data"]
        self.assertGreaterEqual(stats["total_security_events"], 4)
        self.assertEqual(analytics["integrity_changes"]["total"], 1)

        csv_response = self.client.get("/api/events/export.csv")
        self.assertEqual(csv_response.status_code, 200)
        csv_body = csv_response.get_data(as_text=True)
        self.assertIn("old_sha256", csv_body.splitlines()[0])
        self.assertIn(expected_hash, csv_body)

        stopped = self.client.post("/api/monitoring/stop")
        self.assertEqual(stopped.status_code, 200)
        self.assertFalse(stopped.get_json()["data"]["is_running"])


if __name__ == "__main__":
    unittest.main()
