"""Flask API tests for statistics, event/file queries, and monitor controls."""

import tempfile
import unittest
import csv
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import create_app
from app.database import get_db, utc_now


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "watch-this"
        self.root.mkdir()
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": Path(self.temp_dir.name) / "test.db",
            }
        )
        self.client = self.app.test_client()
        self.seed_records()

    def tearDown(self):
        service = self.app.extensions.get("file_security_monitor")
        if service is not None and service.is_running:
            service.stop()
        self.temp_dir.cleanup()

    def seed_records(self):
        now = utc_now()
        old_time = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat(
            timespec="seconds"
        )
        with self.app.app_context():
            db = get_db()
            db.execute(
                """INSERT INTO monitored_files
                   (path, sha256, size_bytes, modified_at, last_scanned_at, is_present)
                   VALUES (?, ?, ?, ?, ?, 1)""",
                ("reports/current.txt", "hash-current", 42, now, now),
            )
            db.execute(
                "INSERT INTO monitored_files (path, sha256, is_present) VALUES (?, ?, 0)",
                ("reports/removed.txt", "hash-removed"),
            )
            records = [
                ("created", "file_created", "LOW", "reports/current.txt", 0, now, None, "current-hash"),
                ("modified", "integrity_changed", "MEDIUM", "reports/data.txt", 0, now, "old-hash", "new-hash"),
                ("modified", "integrity_changed", "HIGH", "logs/secret.log", 1, now, "secret-old", "secret-new"),
                ("deleted", "file_deleted", "MEDIUM", "reports/old.txt", 0, old_time, "deleted-hash", None),
            ]
            for event_type, classification, severity, path, suspicious, timestamp, old_hash, new_hash in records:
                db.execute(
                    """INSERT INTO security_events
                       (event_type, classification, severity, path, suspicious, old_sha256, new_sha256,
                        description, details, created_at, metadata)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        event_type,
                        classification,
                        severity,
                        path,
                        suspicious,
                        old_hash,
                        new_hash,
                        f"Description for {path}",
                        f"Details for {path}",
                        timestamp,
                        "{}",
                    ),
                )
            db.commit()

    def test_dashboard_stats_include_counts_and_monitor_status(self):
        response = self.client.get("/api/dashboard/stats")
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertTrue(body["success"])
        stats = body["data"]
        self.assertEqual(stats["total_monitored_files"], 1)
        self.assertEqual(stats["total_tracked_files"], 2)
        self.assertEqual(stats["total_security_events"], 4)
        self.assertEqual(stats["counts_by_severity"]["LOW"], 1)
        self.assertEqual(stats["counts_by_severity"]["MEDIUM"], 2)
        self.assertEqual(stats["counts_by_severity"]["HIGH"], 1)
        self.assertEqual(stats["counts_by_severity"]["CRITICAL"], 0)
        self.assertEqual(stats["recent_activity"]["total"], 3)
        self.assertEqual(stats["monitoring"]["status"], "stopped")

    def test_analytics_are_aggregated_from_recorded_events(self):
        response = self.client.get("/api/dashboard/analytics")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()["data"]
        severity = {item["label"]: item["count"] for item in data["severity_distribution"]}
        event_types = {item["label"]: item["count"] for item in data["event_type_distribution"]}
        self.assertEqual(data["total_events"], 4)
        self.assertEqual(severity["LOW"], 1)
        self.assertEqual(severity["MEDIUM"], 2)
        self.assertEqual(severity["HIGH"], 1)
        self.assertEqual(event_types["created"], 1)
        self.assertEqual(event_types["modified"], 2)
        self.assertEqual(len(data["activity_trend"]), 7)
        self.assertEqual(sum(day["count"] for day in data["activity_trend"]), 4)
        self.assertEqual(data["suspicious_activity"]["total"], 1)
        self.assertEqual(data["suspicious_activity"]["recent_events"][0]["path"], "logs/secret.log")
        self.assertEqual(data["integrity_changes"]["total"], 2)
        self.assertEqual(data["security_summary"]["status"], "review")

    def test_integrity_analytics_include_legacy_hash_differences(self):
        with self.app.app_context():
            db = get_db()
            db.execute(
                """INSERT INTO security_events
                   (event_type, path, old_sha256, new_sha256, created_at, suspicious)
                   VALUES ('modified', 'legacy/hash.txt', 'before', 'after', ?, 0)""",
                (utc_now(),),
            )
            db.commit()
        data = self.client.get("/api/dashboard/analytics").get_json()["data"]
        self.assertEqual(data["integrity_changes"]["total"], 3)

    def test_empty_analytics_contains_no_recorded_activity(self):
        empty_app = create_app(
            {"TESTING": True, "DATABASE": Path(self.temp_dir.name) / "empty.db"}
        )
        data = empty_app.test_client().get("/api/dashboard/analytics").get_json()["data"]
        self.assertEqual(data["total_events"], 0)
        self.assertEqual(data["security_summary"]["status"], "no_data")
        self.assertEqual(data["suspicious_activity"]["recent_events"], [])
        self.assertEqual(sum(item["count"] for item in data["severity_distribution"]), 0)
        self.assertEqual(sum(item["count"] for item in data["event_type_distribution"]), 0)
        self.assertEqual(sum(day["count"] for day in data["activity_trend"]), 0)

    def test_csv_export_contains_real_event_and_integrity_fields(self):
        response = self.client.get("/api/events/export.csv")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/csv")
        self.assertIn("attachment;", response.headers["Content-Disposition"])
        rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
        self.assertEqual(len(rows), 4)
        changed = next(row for row in rows if row["file_path"] == "reports/data.txt")
        self.assertEqual(changed["old_sha256"], "old-hash")
        self.assertEqual(changed["new_sha256"], "new-hash")
        self.assertEqual(changed["integrity_changed"], "true")
        self.assertEqual(changed["suspicious"], "false")

        filtered = self.client.get("/api/events/export.csv?severity=high&suspicious=true")
        filtered_rows = list(csv.DictReader(io.StringIO(filtered.get_data(as_text=True))))
        self.assertEqual(len(filtered_rows), 1)
        self.assertEqual(filtered_rows[0]["file_path"], "logs/secret.log")

        invalid_filter = self.client.get("/api/events/export.csv?severity=unknown")
        self.assertEqual(invalid_filter.status_code, 400)
        self.assertEqual(invalid_filter.get_json()["error"]["code"], "invalid_severity")

    def test_csv_export_neutralizes_spreadsheet_formulas_in_paths(self):
        with self.app.app_context():
            db = get_db()
            db.execute(
                """INSERT INTO security_events
                   (event_type, path, created_at, suspicious)
                   VALUES ('created', '=HYPERLINK("https://example.invalid")', ?, 0)""",
                (utc_now(),),
            )
            db.commit()
        response = self.client.get("/api/events/export.csv")
        rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
        formula_row = next(row for row in rows if "HYPERLINK" in row["file_path"])
        self.assertTrue(formula_row["file_path"].startswith("'=HYPERLINK"))

    def test_event_history_pagination_and_filters(self):
        first = self.client.get("/api/events?page=1&per_page=2")
        self.assertEqual(first.status_code, 200)
        first_data = first.get_json()["data"]
        self.assertEqual(len(first_data["items"]), 2)
        self.assertEqual(first_data["pagination"]["total_items"], 4)
        self.assertEqual(first_data["pagination"]["total_pages"], 2)

        filtered = self.client.get(
            "/api/events?event_type=modified&severity=high&"
            "suspicious=true&search=secret"
        )
        filtered_data = filtered.get_json()["data"]
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered_data["pagination"]["total_items"], 1)
        item = filtered_data["items"][0]
        self.assertEqual(item["path"], "logs/secret.log")
        self.assertEqual(item["classification"], "integrity_changed")
        self.assertTrue(item["suspicious"])
        self.assertIsInstance(item["metadata"], dict)

    def test_event_query_validation_returns_json_400(self):
        for url in (
            "/api/events?page=0",
            "/api/events?per_page=101",
            "/api/events?event_type=unknown",
            "/api/events?severity=urgent",
            "/api/events?suspicious=maybe",
        ):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(response.status_code, 400)
                self.assertFalse(response.get_json()["success"])

    def test_file_inventory_search_status_and_pagination(self):
        response = self.client.get("/api/files?status=present&search=current")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()["data"]
        self.assertEqual(data["pagination"]["total_items"], 1)
        self.assertEqual(data["items"][0]["path"], "reports/current.txt")
        self.assertEqual(data["items"][0]["sha256"], "hash-current")
        self.assertEqual(data["items"][0]["status"], "present")
        self.assertTrue(data["items"][0]["is_present"])

        deleted = self.client.get("/api/files?status=deleted")
        self.assertEqual(deleted.get_json()["data"]["items"][0]["status"], "deleted")

        invalid = self.client.get("/api/files?status=unknown")
        self.assertEqual(invalid.status_code, 400)
        self.assertFalse(invalid.get_json()["success"])

    def test_monitoring_start_status_and_stop(self):
        started = self.client.post(
            "/api/monitoring/start", json={"directory": str(self.root)}
        )
        self.assertEqual(started.status_code, 200)
        self.assertTrue(started.get_json()["data"]["is_running"])
        self.assertEqual(started.get_json()["data"]["directory"], str(self.root.resolve()))

        status = self.client.get("/api/monitoring/status")
        self.assertEqual(status.get_json()["data"]["status"], "running")
        self.assertEqual(status.get_json()["data"]["directory"], str(self.root.resolve()))

        stopped = self.client.post("/api/monitoring/stop")
        self.assertEqual(stopped.status_code, 200)
        self.assertEqual(stopped.get_json()["data"]["status"], "stopped")
        self.assertEqual(
            self.client.get("/api/monitoring/status").get_json()["data"]["status"],
            "stopped",
        )

    def test_monitoring_rejects_bad_and_system_directories(self):
        missing_body = self.client.post("/api/monitoring/start", data="not json")
        self.assertEqual(missing_body.status_code, 400)
        self.assertFalse(missing_body.get_json()["success"])

        missing_path = self.client.post(
            "/api/monitoring/start", json={"directory": "/path/that/does/not/exist"}
        )
        self.assertEqual(missing_path.status_code, 400)

        system_path = self.client.post(
            "/api/monitoring/start", json={"directory": "/etc"}
        )
        self.assertEqual(system_path.status_code, 400)
        self.assertNotIn("/etc", system_path.get_json()["error"]["message"])

    def test_starting_a_second_directory_requires_stopping_first(self):
        self.client.post("/api/monitoring/start", json={"directory": str(self.root)})
        second = Path(self.temp_dir.name) / "second"
        second.mkdir()
        response = self.client.post(
            "/api/monitoring/start", json={"directory": str(second)}
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.get_json()["error"]["code"], "monitor_already_running")


if __name__ == "__main__":
    unittest.main()
