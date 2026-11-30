"""Watch selected directories and store filesystem activity as events."""

import fnmatch
import logging
import os
import threading
import time
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from app.integrity import process_file_event

logger = logging.getLogger(__name__)


def _unwrap_app(app):
    """Resolve Flask's context-local proxy before handing the app to a thread."""
    get_object = getattr(app, "_get_current_object", None)
    if callable(get_object):
        app = get_object()
    if not callable(getattr(app, "app_context", None)):
        raise TypeError("Monitoring requires a Flask application instance.")
    return app


class MonitoringEventHandler(FileSystemEventHandler):
    """Convert Watchdog notifications into security event rows."""

    def __init__(self, service):
        self.service = service

    def on_created(self, event):
        if not event.is_directory:
            self.service.record("created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.service.record("modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.service.record("deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.service.record("renamed", event.dest_path, old_path=event.src_path)


class MonitoringService:
    """Manage one Watchdog observer for a selected directory."""

    def __init__(
        self,
        app,
        directory,
        recursive=True,
        excluded_dirs=None,
        excluded_files=None,
        excluded_patterns=None,
        debounce_seconds=0.5,
    ):
        self.app = _unwrap_app(app)
        self.directory = self._validate_directory(
            directory,
            blocked_paths=self.app.config.get("MONITOR_BLOCKED_PATHS"),
            blocked_exact_paths=self.app.config.get("MONITOR_BLOCKED_EXACT_PATHS"),
        )
        self.recursive = recursive
        self.excluded_dirs = set(
            self.app.config["MONITOR_EXCLUDED_DIRS"]
            if excluded_dirs is None
            else excluded_dirs
        )
        self.excluded_files = set(
            self.app.config["MONITOR_EXCLUDED_FILES"]
            if excluded_files is None
            else excluded_files
        )
        self.excluded_patterns = set(
            self.app.config["MONITOR_EXCLUDED_PATTERNS"]
            if excluded_patterns is None
            else excluded_patterns
        )
        self.debounce_seconds = debounce_seconds
        self.observer = Observer()
        self.handler = MonitoringEventHandler(self)
        self._lock = threading.Lock()
        self._recent_events = {}

    @staticmethod
    def _validate_directory(directory, blocked_paths=None, blocked_exact_paths=None):
        """Return an accessible directory path or raise a clear ValueError."""
        if not directory:
            raise ValueError("Choose a directory to monitor.")
        try:
            path = Path(directory).expanduser().resolve(strict=True)
            if not path.is_dir():
                raise ValueError(f"Monitoring path is not a directory: {path}")
            if not os.access(path, os.R_OK | os.X_OK):
                raise ValueError(f"Monitoring directory is not accessible: {path}")
            blocked_exact = {Path(item).resolve() for item in (blocked_exact_paths or ())}
            blocked_roots = {Path(item).resolve() for item in (blocked_paths or ())}
            if path in blocked_exact or any(
                path == root or root in path.parents for root in blocked_roots
            ):
                raise ValueError("Monitoring this system directory is not allowed.")
            if path.is_mount() and path != Path.home().resolve():
                raise ValueError("Monitoring an entire mounted filesystem is not allowed.")
        except (OSError, RuntimeError) as error:
            raise ValueError(f"Cannot access monitoring directory: {directory}") from error
        return path

    @property
    def is_running(self):
        """Whether the underlying observer thread is running."""
        return self.observer.is_alive()

    def start(self):
        """Start watching the selected directory."""
        if self.is_running:
            return self
        try:
            self.observer.schedule(
                self.handler, str(self.directory), recursive=self.recursive
            )
            self.observer.start()
        except (OSError, RuntimeError) as error:
            self.stop()
            raise ValueError(f"Could not start monitoring {self.directory}: {error}") from error
        return self

    def stop(self):
        """Stop the observer and wait for its thread to finish."""
        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join(timeout=5)
            if self.observer.is_alive():
                raise RuntimeError("The filesystem observer did not stop cleanly.")

    def _relative_path(self, path):
        """Return a normalized path relative to the watched directory."""
        try:
            resolved = Path(path).resolve(strict=False)
            relative = resolved.relative_to(self.directory)
        except (OSError, RuntimeError, ValueError):
            return None
        if relative == Path("."):
            return None
        return relative.as_posix()

    def _is_excluded(self, relative_path):
        path = Path(relative_path)
        if any(part in self.excluded_dirs for part in path.parts[:-1]):
            return True
        if path.name in self.excluded_dirs or path.name in self.excluded_files:
            return True
        return any(
            fnmatch.fnmatch(path.name, pattern)
            for pattern in self.excluded_patterns
        )

    def _is_duplicate(self, event_type, path, old_path):
        now = time.monotonic()
        key = (event_type, path, old_path)
        with self._lock:
            previous = self._recent_events.get(key)
            self._recent_events[key] = now
            expired = [
                event_key
                for event_key, seen_at in self._recent_events.items()
                if now - seen_at > max(self.debounce_seconds * 4, 2)
            ]
            for event_key in expired:
                del self._recent_events[event_key]
        return previous is not None and now - previous < self.debounce_seconds

    def record(self, event_type, path, old_path=None):
        """Filter an event, then delegate database and hash work."""
        relative_path = self._relative_path(path)
        relative_old_path = self._relative_path(old_path) if old_path else None
        if relative_path is None or self._is_excluded(relative_path):
            return False
        if old_path and (
            relative_old_path is None or self._is_excluded(relative_old_path)
        ):
            return False
        if self._is_duplicate(event_type, relative_path, relative_old_path):
            return False

        try:
            return process_file_event(
                self.app,
                self.directory / relative_path,
                relative_path,
                event_type,
                old_path=relative_old_path,
            )
        except Exception:
            # Keep unexpected callback failures visible without killing event
            # processing in Watchdog's background dispatcher thread.
            logger.exception(
                "Unexpected failure processing filesystem %s event for %s",
                event_type,
                relative_path,
            )
            return False


def start_monitoring(app, directory=None):
    """Start monitoring a directory and store the service on the Flask app."""
    app = _unwrap_app(app)
    selected_directory = directory or app.config.get("MONITOR_DIRECTORY")
    existing = app.extensions.get("file_security_monitor")
    if existing is not None and existing.is_running:
        if existing.directory == MonitoringService._validate_directory(
            selected_directory,
            blocked_paths=app.config.get("MONITOR_BLOCKED_PATHS"),
            blocked_exact_paths=app.config.get("MONITOR_BLOCKED_EXACT_PATHS"),
        ):
            return existing
        raise RuntimeError("Stop the current monitor before selecting another directory.")

    service = MonitoringService(
        app,
        selected_directory,
        recursive=app.config.get("MONITOR_RECURSIVE", True),
    )
    service.start()
    app.extensions["file_security_monitor"] = service
    return service


def stop_monitoring(app):
    """Stop the active monitor, if one exists."""
    app = _unwrap_app(app)
    service = app.extensions.get("file_security_monitor")
    if service is not None:
        service.stop()
        app.extensions.pop("file_security_monitor", None)
