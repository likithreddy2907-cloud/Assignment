"""Smoke tests for the dashboard page and its API-driven frontend assets."""

import tempfile
import unittest
from pathlib import Path

from app import create_app


class FrontendTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE": Path(self.temp_dir.name) / "test.db",
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_dashboard_route_renders_without_fake_values(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.content_type)
        page = response.get_data(as_text=True)
        self.assertIn("Security overview", page)
        self.assertIn('id="stat-files"', page)
        self.assertIn('id="events-body"', page)
        self.assertIn('id="files-body"', page)
        self.assertIn('id="security-summary-card"', page)
        self.assertIn('id="severity-chart"', page)
        self.assertIn('id="event-type-chart"', page)
        self.assertIn('id="activity-trend-chart"', page)
        self.assertIn('id="suspicious-list"', page)
        self.assertIn('id="integrity-total"', page)
        self.assertIn('id="export-events"', page)
        self.assertNotIn("Dashboard features will be added", page)
        self.assertIn("/static/css/style.css", page)
        self.assertIn("/static/js/dashboard.js", page)

    def test_dashboard_assets_load_and_script_uses_real_api_fields(self):
        css = self.client.get("/static/css/style.css")
        js = self.client.get("/static/js/dashboard.js")
        css_content = css.get_data(as_text=True)
        script = js.get_data(as_text=True)
        css.close()
        js.close()
        self.assertEqual(css.status_code, 200)
        self.assertIn("text/css", css.content_type)
        self.assertIn(".stats-grid", css_content)
        self.assertIn("@media (max-width", css_content)
        self.assertIn("@media (max-width: 850px)", css_content)
        self.assertIn("@media (max-width: 560px)", css_content)
        self.assertEqual(js.status_code, 200)
        self.assertIn("javascript", js.content_type)

        for api_path in (
            "/api/dashboard/stats",
            "/api/dashboard/analytics",
            "/api/monitoring/status",
            "/api/events?",
            "/api/files?",
            "/api/monitoring/start",
            "/api/monitoring/stop",
            "/api/events/export.csv",
        ):
            self.assertIn(api_path, script)
        for response_field in (
            "data.total_monitored_files",
            "data.total_security_events",
            "severityCounts.HIGH",
            "severityCounts.CRITICAL",
            "data.is_running",
            "data.directory",
            "result.items",
            "result.pagination",
            "event.created_at",
            "event.suspicious",
            "file.sha256",
            "file.last_scanned_at",
            "data.severity_distribution",
            "data.event_type_distribution",
            "data.activity_trend",
            "data.suspicious_activity",
            "data.integrity_changes",
            "data.security_summary",
            "item.date",
            "item.count",
        ):
            self.assertIn(response_field, script)

    def test_empty_database_is_displayed_from_live_api_responses(self):
        stats = self.client.get("/api/dashboard/stats").get_json()["data"]
        events = self.client.get("/api/events").get_json()["data"]
        files = self.client.get("/api/files").get_json()["data"]
        analytics = self.client.get("/api/dashboard/analytics").get_json()["data"]
        self.assertEqual(stats["total_monitored_files"], 0)
        self.assertEqual(stats["total_security_events"], 0)
        self.assertEqual(events["items"], [])
        self.assertEqual(files["items"], [])
        self.assertEqual(analytics["security_summary"]["status"], "no_data")
        self.assertEqual(analytics["suspicious_activity"]["total"], 0)
        self.assertEqual(analytics["integrity_changes"]["total"], 0)


if __name__ == "__main__":
    unittest.main()
