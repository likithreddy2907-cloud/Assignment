"""Tests for event labels, severity levels, and review rules."""

import unittest

from app.events import classify_event


class EventClassificationTests(unittest.TestCase):
    def test_classifies_each_event_type(self):
        cases = [
            ("created", {}, "file_created", "LOW"),
            ("modified", {}, "file_modified", "LOW"),
            ("deleted", {}, "file_deleted", "MEDIUM"),
            (
                "renamed",
                {"old_path": "before.txt"},
                "file_renamed",
                "MEDIUM",
            ),
            (
                "modified",
                {"old_sha256": "old", "new_sha256": "new"},
                "integrity_changed",
                "MEDIUM",
            ),
        ]
        for event_type, extra, classification, severity in cases:
            with self.subTest(event_type=event_type, extra=extra):
                result = classify_event(event_type, "sample.txt", **extra)
                self.assertEqual(result["classification"], classification)
                self.assertEqual(result["severity"], severity)
                self.assertFalse(result["suspicious"])

    def test_descriptions_are_clear_and_do_not_claim_maliciousness(self):
        result = classify_event(
            "renamed", "new.txt", old_path="old.txt"
        )
        self.assertIn("old.txt", result["description"])
        self.assertIn("new.txt", result["description"])
        self.assertNotIn("malicious", result["description"].lower())

        changed = classify_event(
            "modified", "sample.txt", old_sha256="a", new_sha256="b"
        )
        self.assertIn("SHA-256", changed["description"])
        self.assertTrue(changed["metadata"]["hash_changed"])

    def test_repeated_modifications_are_flagged_by_configurable_threshold(self):
        rules = {
            "modification_window_seconds": 30,
            "high_modification_threshold": 3,
            "critical_modification_threshold": 5,
        }
        ordinary = classify_event(
            "modified", "sample.txt", recent_modification_count=2, rules=rules
        )
        high = classify_event(
            "modified", "sample.txt", recent_modification_count=3, rules=rules
        )
        critical = classify_event(
            "modified", "sample.txt", recent_modification_count=5, rules=rules
        )

        self.assertFalse(ordinary["suspicious"])
        self.assertEqual(ordinary["severity"], "LOW")
        self.assertTrue(high["suspicious"])
        self.assertEqual(high["severity"], "HIGH")
        self.assertEqual(high["metadata"]["rule_triggered"], "repeated_modifications")
        self.assertIn("review is suggested", high["description"])
        self.assertTrue(critical["suspicious"])
        self.assertEqual(critical["severity"], "CRITICAL")

    def test_invalid_event_or_missing_path_is_rejected(self):
        with self.assertRaises(ValueError):
            classify_event("unknown", "sample.txt")
        with self.assertRaises(ValueError):
            classify_event("created", "")


if __name__ == "__main__":
    unittest.main()
