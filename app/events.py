"""Transparent rule-based classification and storage of security events."""

import json
from datetime import datetime, timedelta, timezone


DEFAULT_RULES = {
    "modification_window_seconds": 60,
    "high_modification_threshold": 5,
    "critical_modification_threshold": 10,
}


def _normalized_rules(rules=None):
    """Combine caller settings with defaults and validate numeric thresholds."""
    settings = dict(DEFAULT_RULES)
    if rules:
        settings.update(rules)
    settings["modification_window_seconds"] = max(
        1, int(settings["modification_window_seconds"])
    )
    settings["high_modification_threshold"] = max(
        1, int(settings["high_modification_threshold"])
    )
    settings["critical_modification_threshold"] = max(
        settings["high_modification_threshold"],
        int(settings["critical_modification_threshold"]),
    )
    return settings


def classify_event(
    event_type,
    path,
    *,
    old_path=None,
    old_sha256=None,
    new_sha256=None,
    recent_modification_count=0,
    rules=None,
):
    """Return a classification, severity, description, and rule metadata.

    The rules describe observed activity only. A flagged event means it is
    worth reviewing; it is not a conclusion that the activity is malicious.
    """
    if not path:
        raise ValueError("An event path is required for classification.")

    settings = _normalized_rules(rules)
    hash_changed = bool(old_sha256 and new_sha256 and old_sha256 != new_sha256)
    if event_type == "created":
        classification = "file_created"
        severity = "LOW"
        description = f"A new file was detected at {path}."
    elif event_type == "modified":
        if hash_changed:
            classification = "integrity_changed"
            severity = "MEDIUM"
            description = f"The SHA-256 content hash changed for {path}."
        else:
            classification = "file_modified"
            severity = "LOW"
            if old_sha256 and new_sha256:
                description = (
                    f"A modification was observed for {path}, but its content "
                    "hash is unchanged."
                )
            else:
                description = f"A modification was observed for {path}."
    elif event_type == "deleted":
        classification = "file_deleted"
        severity = "MEDIUM"
        description = f"A monitored file was deleted: {path}."
    elif event_type == "renamed":
        classification = "file_renamed"
        severity = "MEDIUM"
        description = f"A file was renamed from {old_path or 'an unknown path'} to {path}."
    else:
        raise ValueError(f"Unsupported event type: {event_type}")

    recent_count = max(0, int(recent_modification_count))
    suspicious = False
    rule_triggered = None
    if event_type == "modified" and recent_count >= settings[
        "high_modification_threshold"
    ]:
        suspicious = True
        rule_triggered = "repeated_modifications"
        if recent_count >= settings["critical_modification_threshold"]:
            severity = "CRITICAL"
        else:
            severity = "HIGH"
        description += (
            f" {recent_count} modifications were observed within "
            f"{settings['modification_window_seconds']} seconds; review is suggested."
        )

    metadata = {
        "rule_triggered": rule_triggered,
        "recent_modification_count": recent_count,
        "modification_window_seconds": settings["modification_window_seconds"],
        "hash_changed": hash_changed,
    }
    return {
        "classification": classification,
        "severity": severity,
        "description": description,
        "suspicious": suspicious,
        "metadata": metadata,
    }


def record_classified_event(
    db,
    *,
    app_config,
    event_type,
    path,
    created_at,
    old_path=None,
    old_sha256=None,
    new_sha256=None,
    details=None,
):
    """Classify and insert an event using the caller's active DB transaction."""
    rules = _normalized_rules(app_config.get("EVENT_CLASSIFICATION_RULES"))
    recent_count = 0
    if event_type == "modified":
        event_time = datetime.fromisoformat(created_at)
        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)
        cutoff = (event_time - timedelta(
            seconds=rules["modification_window_seconds"]
        )).isoformat(timespec="seconds")
        recent_count = db.execute(
            """SELECT COUNT(*) FROM security_events
               WHERE event_type = 'modified' AND path = ? AND created_at >= ?""",
            (path, cutoff),
        ).fetchone()[0]
        recent_count += 1  # Include the event being classified.

    result = classify_event(
        event_type,
        path,
        old_path=old_path,
        old_sha256=old_sha256,
        new_sha256=new_sha256,
        recent_modification_count=recent_count,
        rules=rules,
    )
    result["metadata"]["event_type"] = event_type
    result["metadata"]["path"] = path
    if old_path:
        result["metadata"]["old_path"] = old_path

    db.execute(
        """INSERT INTO security_events
           (event_type, path, old_path, old_sha256, new_sha256, details,
            created_at, classification, severity, description, suspicious, metadata)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            event_type,
            path,
            old_path,
            old_sha256,
            new_sha256,
            details,
            created_at,
            result["classification"],
            result["severity"],
            result["description"],
            int(result["suspicious"]),
            json.dumps(result["metadata"], sort_keys=True),
        ),
    )
    return result
