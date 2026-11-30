# File Security Monitoring Dashboard

A college project for monitoring a selected directory and displaying file
security events. The project currently provides a Flask application factory,
SQLite event storage, a Watchdog-based file monitoring service, SHA-256
integrity tracking, rule-based event classification, and an API-driven
analytics dashboard.

## Project overview and objectives

This college-level project monitors a user-selected directory and presents its
file activity in a local dashboard. It records file creation, modification,
deletion, and rename events; stores SHA-256 integrity baselines; applies
transparent classification rules; and presents stored event history, analytics,
and CSV reports. It describes observed activity and does not determine whether
an action is malicious.

## System architecture

The Flask application factory configures the application and SQLite database.
The API and dashboard use the same store. A Watchdog observer runs in a
background thread. The monitoring service applies exclusions and duplicate
suppression, then the integrity service opens its own Flask application context
and database connection, hashes files when possible, classifies events, and
commits inventory and event records. The browser fetches statistics, events,
inventory, monitoring status, and analytics from Flask APIs. CSV export streams
matching database records.

## Technology stack

- Python 3.12 and Flask application factory
- Watchdog filesystem notifications
- SQLite, with parameterized queries
- `hashlib` SHA-256 using chunk-based file reads
- HTML, CSS, vanilla JavaScript, and SVG charts
- Python `unittest` for database, service, API, frontend, and integration tests

## Project folder structure

```text
File-Security-Monitor/
├── app/
│   ├── __init__.py       # Flask application factory
│   ├── api.py            # JSON APIs, analytics, and CSV export
│   ├── database.py       # SQLite schema, connections, and UTC timestamps
│   ├── events.py         # Event classification and persistence
│   ├── integrity.py      # SHA-256 and monitored-file state
│   ├── monitoring.py     # Watchdog lifecycle and event routing
│   ├── routes.py         # Dashboard page route
│   ├── services.py       # Shared service helpers
│   ├── static/           # Dashboard CSS and JavaScript
│   └── templates/        # Dashboard HTML templates
├── tests/                # Unit, API, frontend, and observer integration tests
├── config.py             # Database and monitoring defaults
├── requirements.txt      # Flask and Watchdog dependencies
└── README.md
```

## Requirements

- Ubuntu or Ubuntu on WSL2
- Python 3.12
- Git

## Set up the environment

From the project directory, create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the project dependencies:

```bash
python -m pip install -r requirements.txt
```

## Run the application

Initialize (or verify) the database and start Flask on the local machine:

```bash
flask --app app:create_app init-db
flask --app app:create_app run --host 127.0.0.1 --no-reload
```

Open <http://127.0.0.1:5000/> in a browser. The database is created at
`instance/monitor.db` when the application starts. That runtime database is
excluded from Git.

## Use the dashboard

Open <http://127.0.0.1:5000/> after starting Flask. The dashboard reads
statistics, events, inventory, and monitor status from the backend APIs. Enter
an existing directory path and choose **Start monitoring**; use **Stop** to
stop the active observer. New data refreshes every 15 seconds, and the refresh
button requests it immediately. Event type, severity, suspicious status, and
file path filters are available on the page. Severity and event type charts,
the seven-day UTC activity trend, suspicious activity list, integrity-change
counts, and security summary are calculated from recorded SQLite events. Use
**Export CSV** to download the event history matching the selected event
filters. An empty database is shown as an empty state; the frontend does not
supply sample records or fallback totals.

## Start directory monitoring

Phase 2 provides a Python service API. Choose a directory you own or have
permission to monitor; the service watches only that directory (recursively by
default). For a quick development example, run this from the project directory
with the virtual environment activated:

```bash
flask --app app:create_app shell
```

At the Flask shell prompt:

```python
from flask import current_app
from app.monitoring import start_monitoring
monitor = start_monitoring(current_app, "/path/to/directory")
monitor.is_running
```

To stop it in the same shell:

```python
from app.monitoring import stop_monitoring
stop_monitoring(current_app)
```

The directory can also be set in application configuration as
`MONITOR_DIRECTORY`; `start_monitoring(current_app)` then uses that value. The
service records `created`, `modified`, `deleted`, and `renamed` events in the
`security_events` table, using UTC timestamps and paths relative to the watched
directory. Duplicate notifications are briefly debounced. `.git`, `.venv`,
`venv`, `__pycache__`, common OS metadata files, and Python bytecode files are
excluded by default. These exclusions can be customized with the
`MONITOR_EXCLUDED_DIRS`, `MONITOR_EXCLUDED_FILES`, and
`MONITOR_EXCLUDED_PATTERNS` app settings.

Monitoring can be controlled through the dashboard, Python, or the backend
API. Stop the observer before closing the Flask shell when monitoring was
started there. When using the dashboard or API, stop monitoring before shutting
down Flask. The local development server is bound to `127.0.0.1`; do not expose
this unauthenticated college project to an untrusted network. The reloader is
disabled because it can restart the process that owns the in-memory observer.

When a file is created or modified, the service calculates its SHA-256 digest
in 64 KiB chunks. The current digest, file size, modification time, and last
scan time are stored in `monitored_files`. Modification events include the
previous and new digest; their details indicate whether the file contents
changed. Deletions mark the file as absent while retaining its last digest and
event history. If a file cannot be read or disappears during hashing, the
filesystem event is still recorded with a short explanation, and a later event
can establish or refresh its baseline.

## Event classification rules

Each new security event keeps its original `event_type` and hashes, and also
stores a classification, severity, human-readable description, suspicious flag,
and JSON metadata. The classification is one of `file_created`,
`file_modified`, `file_deleted`, `file_renamed`, or `integrity_changed`.

Default severity rules are intentionally conservative:

| Observation | Classification | Default severity |
| --- | --- | --- |
| File created | `file_created` | LOW |
| Modification with unchanged or unavailable hashes | `file_modified` | LOW |
| Modification with a different SHA-256 hash | `integrity_changed` | MEDIUM |
| File deleted | `file_deleted` | MEDIUM |
| File renamed | `file_renamed` | MEDIUM |
| At least 5 modifications to the same path within 60 seconds | Existing modification classification, flagged for review | HIGH |
| At least 10 modifications to the same path within 60 seconds | Existing modification classification, flagged for review | CRITICAL |

The repeated-modification thresholds and time window are configurable through
`EVENT_CLASSIFICATION_RULES` in `config.py`. A flagged event means the activity
matched a documented rule and may merit review; it does not establish that the
activity was malicious. Classification columns are added with a non-destructive
database migration, so earlier event records remain available with their new
classification fields left empty.

## Backend API

The JSON API runs on the same Flask server. Successful responses use
`{"success": true, "data": ...}`; errors use `{"success": false, "error": ...}`.
Pagination defaults to 20 items and permits up to 100 per page. Invalid filters
and pagination values return HTTP 400. A request to start a second directory
while another observer is running returns HTTP 409. System directories,
filesystem roots, and whole mounted filesystems are rejected for monitoring.

| Method and endpoint | Purpose |
| --- | --- |
| `GET /api/dashboard/stats` | Current file/event totals, severity counts, last-24-hour activity, and monitoring status |
| `GET /api/dashboard/analytics` | Event distributions, seven-day UTC trend, suspicious activity, integrity changes, and an evidence-based summary |
| `GET /api/events` | Paginated event history; supports `page`, `per_page`, `event_type`, `severity`, `suspicious`, and `search` |
| `GET /api/events/export.csv` | CSV download of event history; accepts event type, severity, suspicious, and path search filters; exports all matching records without pagination |
| `GET /api/files` | Paginated file inventory; supports `page`, `per_page`, `search`, and `status=all\|present\|deleted` |
| `POST /api/monitoring/start` | Start monitoring with JSON body `{"directory": "/path/to/directory"}` |
| `POST /api/monitoring/stop` | Stop the active observer |
| `GET /api/monitoring/status` | Return running/stopped state and the active directory |

Example requests (with Flask running on the default local address):

```bash
curl http://127.0.0.1:5000/api/dashboard/stats
curl http://127.0.0.1:5000/api/dashboard/analytics
curl 'http://127.0.0.1:5000/api/events?page=1&per_page=10&severity=HIGH'
curl -OJ 'http://127.0.0.1:5000/api/events/export.csv?severity=HIGH&suspicious=true'
curl 'http://127.0.0.1:5000/api/files?status=present&search=report'
curl -X POST http://127.0.0.1:5000/api/monitoring/start \
  -H 'Content-Type: application/json' \
  -d '{"directory":"/path/to/directory"}'
curl http://127.0.0.1:5000/api/monitoring/status
curl -X POST http://127.0.0.1:5000/api/monitoring/stop
```

Event search matches paths literally and uses parameterized SQLite queries.
CSV export streams database rows, includes old/new SHA-256 values where
available, and protects spreadsheet applications from interpreting file paths
as formulas. Monitoring controls are process-local: start and stop requests
must reach the same Flask process that owns the Watchdog observer.

## Run the tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

The integration suite starts a real Watchdog observer on a temporary test
directory, performs file operations, and checks the SQLite records and Flask
API responses. Tests use temporary databases rather than project data.

## Known limitations

- Monitoring state belongs to the running Flask process and stops when that
  process exits. It is not a daemon or a multi-process service.
- Monitoring records changes observed after it starts; it does not scan an
  existing directory to create baselines for every file.
- Watchdog delivery depends on filesystem support. WSL shared Windows mounts
  and some network filesystems can report events differently; a directory in
  the WSL Linux filesystem is the most reliable choice for a demonstration.
- A file can change or disappear during hashing. Such events are retained with
  unavailable hash details when possible, and later events can refresh a
  baseline.
- The dashboard has no user authentication. Keep the development server bound
  to localhost and use it as a local project demonstration.
