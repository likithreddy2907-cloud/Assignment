"""SQLite connection handling and schema initialization."""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import click
from flask import current_app, g


def utc_now():
    """Return a timezone-aware UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db():
    """Get the current app-context database connection, opening it if needed."""
    if "db" not in g:
        database_path = Path(current_app.config["DATABASE"])
        database_path.parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(database_path)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_error=None):
    """Close the connection at the end of the current app context."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create the application tables and indexes if they do not exist."""
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS monitored_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL UNIQUE,
            sha256 TEXT,
            size_bytes INTEGER,
            modified_at TEXT,
            last_scanned_at TEXT,
            is_present INTEGER NOT NULL DEFAULT 1
                CHECK (is_present IN (0, 1))
        );

        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            path TEXT NOT NULL,
            old_path TEXT,
            old_sha256 TEXT,
            new_sha256 TEXT,
            details TEXT,
            created_at TEXT NOT NULL
        );
        """
    )

    # Add classification columns in place so existing event rows are retained.
    existing_columns = {
        row["name"] for row in db.execute("PRAGMA table_info(security_events)")
    }
    new_columns = {
        "classification": "TEXT",
        "severity": "TEXT",
        "description": "TEXT",
        "suspicious": "INTEGER NOT NULL DEFAULT 0",
        "metadata": "TEXT",
    }
    for column_name, column_type in new_columns.items():
        if column_name not in existing_columns:
            db.execute(
                f"ALTER TABLE security_events ADD COLUMN {column_name} {column_type}"
            )

    db.executescript(
        """
        CREATE INDEX IF NOT EXISTS idx_security_events_created_at
            ON security_events (created_at);
        CREATE INDEX IF NOT EXISTS idx_security_events_event_type
            ON security_events (event_type);
        CREATE INDEX IF NOT EXISTS idx_security_events_path
            ON security_events (path);
        CREATE INDEX IF NOT EXISTS idx_security_events_classification
            ON security_events (classification);
        CREATE INDEX IF NOT EXISTS idx_security_events_severity
            ON security_events (severity);
        """
    )
    db.commit()


def init_app(app):
    """Register database cleanup and the `init-db` command with Flask."""
    app.teardown_appcontext(close_db)

    @app.cli.command("init-db")
    def init_db_command():
        """Initialize (or verify) the SQLite database schema."""
        init_db()
        click.echo("Database initialized.")
