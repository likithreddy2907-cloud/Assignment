"""JSON API endpoints for events, files, statistics, and monitoring control."""

import csv
import io
import json
import sqlite3
from datetime import datetime, timedelta, timezone

from flask import Blueprint, Response, current_app, jsonify, request
from werkzeug.exceptions import HTTPException

from app.database import get_db
from app.monitoring import start_monitoring, stop_monitoring

api_bp = Blueprint("api", __name__, url_prefix="/api")

EVENT_TYPES = {"created", "modified", "deleted", "renamed"}
SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
MAX_PAGE_SIZE = 100
INTEGRITY_CHANGE_SQL = """(
    classification = 'integrity_changed'
    OR (event_type = 'modified' AND old_sha256 IS NOT NULL
        AND new_sha256 IS NOT NULL AND old_sha256 <> new_sha256)
)"""


class InvalidApiFilter(ValueError):
    """A filter value that cannot be applied to an API query."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


@api_bp.errorhandler(Exception)
def handle_api_error(error):
    """Keep unexpected errors and HTTP exceptions in the JSON response format."""
    if isinstance(error, HTTPException):
        return _error("http_error", error.description, error.code or 500)
    current_app.logger.exception("Unexpected API request failure")
    return _error("internal_error", "The API request could not be completed.", 500)


def _success(data, status=200):
    return jsonify({"success": True, "data": data}), status


def _error(code, message, status):
    return jsonify({"success": False, "error": {"code": code, "message": message}}), status


def _pagination():
    """Read and validate standard page and per_page query parameters."""
    try:
        page = int(request.args.get("page", "1"))
        per_page = int(request.args.get("per_page", "20"))
    except (TypeError, ValueError):
        raise ValueError("page and per_page must be whole numbers") from None
    if page < 1:
        raise ValueError("page must be at least 1")
    if not 1 <= per_page <= MAX_PAGE_SIZE:
        raise ValueError(f"per_page must be between 1 and {MAX_PAGE_SIZE}")
    return page, per_page, (page - 1) * per_page


def _search_pattern(search):
    """Escape SQL LIKE wildcards so search text is treated literally."""
    escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _event_filters(args):
    """Build shared, parameterized filters for event lists and CSV exports."""
    filters = []
    parameters = []
    event_type = args.get("event_type")
    if event_type:
        if event_type not in EVENT_TYPES:
            raise InvalidApiFilter("invalid_event_type", "Unsupported event_type filter.")
        filters.append("event_type = ?")
        parameters.append(event_type)

    severity = args.get("severity")
    if severity:
        severity = severity.upper()
        if severity not in SEVERITIES:
            raise InvalidApiFilter("invalid_severity", "Unsupported severity filter.")
        filters.append("severity = ?")
        parameters.append(severity)

    suspicious = args.get("suspicious")
    if suspicious is not None:
        normalized = suspicious.lower()
        if normalized not in {"true", "false", "1", "0"}:
            raise InvalidApiFilter(
                "invalid_suspicious_filter",
                "suspicious must be true, false, 1, or 0.",
            )
        filters.append("suspicious = ?")
        parameters.append(1 if normalized in {"true", "1"} else 0)

    search = args.get("search", "")
    if len(search) > 255:
        raise InvalidApiFilter("search_too_long", "search must be at most 255 characters.")
    if search:
        filters.append("path LIKE ? ESCAPE '\\'")
        parameters.append(_search_pattern(search))
    return filters, parameters


def _monitoring_status():
    service = current_app.extensions.get("file_security_monitor")
    active = service is not None and service.is_running
    return {
        "status": "running" if active else "stopped",
        "is_running": active,
        "directory": str(service.directory) if active else None,
    }


@api_bp.get("/dashboard/stats")
def dashboard_stats():
    """Return overview counts and the current monitoring status."""
    db = get_db()
    total_files = db.execute(
        "SELECT COUNT(*) FROM monitored_files WHERE is_present = 1"
    ).fetchone()[0]
    total_tracked_files = db.execute(
        "SELECT COUNT(*) FROM monitored_files"
    ).fetchone()[0]
    total_events = db.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]

    severity_rows = db.execute(
        "SELECT severity, COUNT(*) AS amount FROM security_events GROUP BY severity"
    ).fetchall()
    severity_counts = {severity: 0 for severity in sorted(SEVERITIES)}
    unclassified_events = 0
    for row in severity_rows:
        if row["severity"] in severity_counts:
            severity_counts[row["severity"]] = row["amount"]
        else:
            unclassified_events += row["amount"]

    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(
        timespec="seconds"
    )
    recent_rows = db.execute(
        """SELECT event_type, COUNT(*) AS amount FROM security_events
           WHERE created_at >= ? GROUP BY event_type""",
        (cutoff,),
    ).fetchall()
    recent_counts = {event_type: 0 for event_type in sorted(EVENT_TYPES)}
    for row in recent_rows:
        if row["event_type"] in recent_counts:
            recent_counts[row["event_type"]] = row["amount"]
    return _success(
        {
            "total_monitored_files": total_files,
            "total_tracked_files": total_tracked_files,
            "total_security_events": total_events,
            "counts_by_severity": severity_counts,
            "unclassified_events": unclassified_events,
            "recent_activity": {
                "window_hours": 24,
                "total": sum(recent_counts.values()),
                "by_event_type": recent_counts,
            },
            "monitoring": _monitoring_status(),
        }
    )


@api_bp.get("/dashboard/analytics")
def dashboard_analytics():
    """Return event distributions and trends aggregated from stored records."""
    db = get_db()
    total_events = db.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]

    severity_counts = {severity: 0 for severity in sorted(SEVERITIES)}
    severity_counts["Unclassified"] = 0
    for row in db.execute(
        "SELECT severity, COUNT(*) AS amount FROM security_events GROUP BY severity"
    ):
        severity = row["severity"]
        if severity in SEVERITIES:
            severity_counts[severity] = row["amount"]
        else:
            severity_counts["Unclassified"] += row["amount"]
    severity_distribution = [
        {"label": severity, "count": count}
        for severity, count in severity_counts.items()
    ]

    event_type_counts = {event_type: 0 for event_type in sorted(EVENT_TYPES)}
    for row in db.execute(
        "SELECT event_type, COUNT(*) AS amount FROM security_events GROUP BY event_type"
    ):
        if row["event_type"] in event_type_counts:
            event_type_counts[row["event_type"]] = row["amount"]
        else:
            event_type_counts[row["event_type"]] = row["amount"]
    event_type_distribution = [
        {"label": event_type, "count": count}
        for event_type, count in event_type_counts.items()
    ]

    today = datetime.now(timezone.utc).date()
    first_day = today - timedelta(days=6)
    trend_start = f"{first_day.isoformat()}T00:00:00+00:00"
    trend_counts = {
        (first_day + timedelta(days=day_offset)).isoformat(): 0
        for day_offset in range(7)
    }
    for row in db.execute(
        """SELECT date(created_at) AS event_day, COUNT(*) AS amount
           FROM security_events WHERE created_at >= ?
           GROUP BY date(created_at)""",
        (trend_start,),
    ):
        if row["event_day"] in trend_counts:
            trend_counts[row["event_day"]] = row["amount"]
    activity_trend = [
        {"date": day, "count": count} for day, count in trend_counts.items()
    ]

    now = datetime.now(timezone.utc)
    last_day = (now - timedelta(hours=24)).isoformat(timespec="seconds")
    suspicious_total = db.execute(
        "SELECT COUNT(*) FROM security_events WHERE suspicious = 1"
    ).fetchone()[0]
    suspicious_last_24_hours = db.execute(
        """SELECT COUNT(*) FROM security_events
           WHERE suspicious = 1 AND created_at >= ?""",
        (last_day,),
    ).fetchone()[0]
    suspicious_events = [
        dict(row)
        for row in db.execute(
            """SELECT id, event_type, classification, severity, path,
                      description, created_at
               FROM security_events WHERE suspicious = 1
               ORDER BY created_at DESC, id DESC LIMIT 8"""
        )
    ]

    integrity_total = db.execute(
        f"SELECT COUNT(*) FROM security_events WHERE {INTEGRITY_CHANGE_SQL}"
    ).fetchone()[0]
    integrity_last_24_hours = db.execute(
        f"""SELECT COUNT(*) FROM security_events
            WHERE {INTEGRITY_CHANGE_SQL} AND created_at >= ?""",
        (last_day,),
    ).fetchone()[0]

    high_count = severity_counts["HIGH"]
    critical_count = severity_counts["CRITICAL"]
    if total_events == 0:
        summary = {
            "status": "no_data",
            "headline": "No security events recorded yet",
            "description": "Start monitoring a directory to build an activity history.",
        }
    elif critical_count:
        summary = {
            "status": "critical",
            "headline": "Critical severity events are recorded",
            "description": (
                f"{critical_count} critical event(s) appear in the recorded history. "
                "Review the event details."
            ),
        }
    elif high_count or suspicious_total:
        summary = {
            "status": "review",
            "headline": "Recorded activity may need review",
            "description": (
                f"{high_count} high-severity and {suspicious_total} flagged event(s) "
                "appear in the recorded history."
            ),
        }
    elif integrity_total:
        summary = {
            "status": "integrity",
            "headline": "File integrity changes are recorded",
            "description": (
                f"{integrity_total} content hash change(s) appear in the history. "
                "This describes observed file activity, not its cause."
            ),
        }
    else:
        summary = {
            "status": "clear",
            "headline": "No high-severity or flagged events found",
            "description": "This summary reflects recorded events only.",
        }

    return _success(
        {
            "total_events": total_events,
            "severity_distribution": severity_distribution,
            "event_type_distribution": event_type_distribution,
            "activity_trend": activity_trend,
            "suspicious_activity": {
                "total": suspicious_total,
                "last_24_hours": suspicious_last_24_hours,
                "recent_events": suspicious_events,
            },
            "integrity_changes": {
                "total": integrity_total,
                "last_24_hours": integrity_last_24_hours,
            },
            "security_summary": summary,
        }
    )


@api_bp.get("/events")
def list_events():
    """Return event history with pagination and optional filters."""
    try:
        page, per_page, offset = _pagination()
    except ValueError as error:
        return _error("invalid_pagination", str(error), 400)
    try:
        filters, parameters = _event_filters(request.args)
    except InvalidApiFilter as error:
        return _error(error.code, str(error), 400)

    where_clause = f" WHERE {' AND '.join(filters)}" if filters else ""
    db = get_db()
    total = db.execute(
        "SELECT COUNT(*) FROM security_events" + where_clause, parameters
    ).fetchone()[0]
    rows = db.execute(
        """SELECT id, event_type, classification, severity, path, old_path,
                  old_sha256, new_sha256, details, description, suspicious,
                  metadata, created_at
           FROM security_events"""
        + where_clause
        + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        [*parameters, per_page, offset],
    ).fetchall()

    events = []
    for row in rows:
        item = dict(row)
        try:
            item["metadata"] = json.loads(item["metadata"]) if item["metadata"] else None
        except (TypeError, json.JSONDecodeError):
            item["metadata"] = None
        item["suspicious"] = bool(item["suspicious"])
        events.append(item)
    return _success(
        {
            "items": events,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total_items": total,
                "total_pages": (total + per_page - 1) // per_page,
            },
        }
    )


def _csv_cell(value):
    """Keep user-controlled text from being interpreted as a spreadsheet formula."""
    if value is None:
        return ""
    text = str(value)
    stripped = text.lstrip()
    if stripped.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


@api_bp.get("/events/export.csv")
def export_events_csv():
    """Stream the matching recorded event history as a CSV download."""
    try:
        filters, parameters = _event_filters(request.args)
    except InvalidApiFilter as error:
        return _error(error.code, str(error), 400)

    where_clause = f" WHERE {' AND '.join(filters)}" if filters else ""
    connection = sqlite3.connect(current_app.config["DATABASE"])
    connection.row_factory = sqlite3.Row
    cursor = connection.execute(
        """SELECT event_type, classification, path, old_path, severity,
                  created_at, suspicious, old_sha256, new_sha256, description
           FROM security_events"""
        + where_clause
        + " ORDER BY created_at DESC, id DESC",
        parameters,
    )
    headers = [
        "event_type",
        "classification",
        "file_path",
        "old_path",
        "severity",
        "timestamp_utc",
        "suspicious",
        "old_sha256",
        "new_sha256",
        "integrity_changed",
        "description",
    ]

    def csv_line(values):
        buffer = io.StringIO(newline="")
        csv.writer(buffer).writerow(values)
        return buffer.getvalue()

    def generate_csv():
        yield csv_line(headers)
        try:
            for row in cursor:
                changed = (
                    row["classification"] == "integrity_changed"
                    or (
                        row["old_sha256"] is not None
                        and row["new_sha256"] is not None
                        and row["old_sha256"] != row["new_sha256"]
                    )
                )
                values = [
                    row["event_type"],
                    row["classification"],
                    row["path"],
                    row["old_path"],
                    row["severity"],
                    row["created_at"],
                    "true" if row["suspicious"] else "false",
                    row["old_sha256"],
                    row["new_sha256"],
                    "true" if changed else "false",
                    row["description"],
                ]
                yield csv_line([_csv_cell(value) for value in values])
        finally:
            cursor.close()

    response = Response(
        generate_csv(),
        content_type="text/csv; charset=utf-8",
    )
    response.headers["Content-Disposition"] = (
        'attachment; filename="file_security_events.csv"'
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.cache_control.no_store = True
    response.call_on_close(connection.close)
    return response


@api_bp.get("/files")
def list_files():
    """Return tracked files, with optional path search and status filter."""
    try:
        page, per_page, offset = _pagination()
    except ValueError as error:
        return _error("invalid_pagination", str(error), 400)

    filters = []
    parameters = []
    status = request.args.get("status", "all").lower()
    if status not in {"all", "present", "deleted"}:
        return _error("invalid_status", "status must be all, present, or deleted.", 400)
    if status == "present":
        filters.append("is_present = 1")
    elif status == "deleted":
        filters.append("is_present = 0")

    search = request.args.get("search", "")
    if len(search) > 255:
        return _error("search_too_long", "search must be at most 255 characters.", 400)
    if search:
        filters.append("path LIKE ? ESCAPE '\\'")
        parameters.append(_search_pattern(search))

    where_clause = f" WHERE {' AND '.join(filters)}" if filters else ""
    db = get_db()
    total = db.execute(
        "SELECT COUNT(*) FROM monitored_files" + where_clause, parameters
    ).fetchone()[0]
    rows = db.execute(
        """SELECT path, sha256, size_bytes, modified_at, last_scanned_at, is_present
           FROM monitored_files"""
        + where_clause
        + " ORDER BY path COLLATE NOCASE LIMIT ? OFFSET ?",
        [*parameters, per_page, offset],
    ).fetchall()
    files = []
    for row in rows:
        item = dict(row)
        item["is_present"] = bool(item["is_present"])
        item["status"] = "present" if item["is_present"] else "deleted"
        files.append(item)
    return _success(
        {
            "items": files,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total_items": total,
                "total_pages": (total + per_page - 1) // per_page,
            },
        }
    )


@api_bp.post("/monitoring/start")
def start_monitoring_api():
    """Validate a selected path and start its Watchdog observer."""
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return _error("invalid_json", "Send a JSON object containing directory.", 400)
    directory = body.get("directory")
    if not isinstance(directory, str) or not directory.strip() or len(directory) > 4096:
        return _error(
            "invalid_directory", "directory must be a non-empty path string.", 400
        )
    try:
        service = start_monitoring(current_app, directory.strip())
    except RuntimeError:
        return _error(
            "monitor_already_running",
            "Stop the current monitor before selecting another directory.",
            409,
        )
    except ValueError:
        return _error(
            "invalid_directory",
            "The directory is unavailable or is not allowed for monitoring.",
            400,
        )
    except (OSError, sqlite3.Error):
        current_app.logger.exception("Could not start filesystem monitoring")
        return _error("monitor_start_failed", "Could not start monitoring.", 500)
    return _success(
        {
            "status": "running",
            "is_running": service.is_running,
            "directory": str(service.directory),
        },
        200,
    )


@api_bp.post("/monitoring/stop")
def stop_monitoring_api():
    """Stop the active observer, if one exists."""
    try:
        stop_monitoring(current_app._get_current_object())
    except RuntimeError:
        current_app.logger.exception("Could not stop filesystem monitoring")
        return _error("monitor_stop_failed", "Could not stop monitoring cleanly.", 500)
    return _success({"status": "stopped", "is_running": False, "directory": None})


@api_bp.get("/monitoring/status")
def monitoring_status_api():
    """Return the active observer state without exposing internal errors."""
    return _success(_monitoring_status())


@api_bp.route("/<path:unknown_path>", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def unknown_api_route(unknown_path):
    """Return a JSON 404 for unrecognized API paths."""
    return _error("not_found", "API endpoint not found.", 404)
