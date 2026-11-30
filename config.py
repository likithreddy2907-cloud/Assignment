"""Configuration for the File Security Monitoring Dashboard."""

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Default application settings; tests can override these values."""

    DATABASE = BASE_DIR / "instance" / "monitor.db"
    MONITOR_DIRECTORY = None
    MONITOR_RECURSIVE = True
    MONITOR_EXCLUDED_DIRS = {".git", ".venv", "venv", "__pycache__"}
    MONITOR_EXCLUDED_FILES = {".DS_Store", "Thumbs.db"}
    MONITOR_EXCLUDED_PATTERNS = {"*.pyc", "*.pyo"}
    MONITOR_BLOCKED_PATHS = {
        "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc",
        "/root", "/run", "/sbin", "/snap", "/srv", "/sys", "/usr", "/var",
    }
    MONITOR_BLOCKED_EXACT_PATHS = {"/", "/home", "/mnt", "/opt", "/tmp"}
    EVENT_CLASSIFICATION_RULES = {
        "modification_window_seconds": 60,
        "high_modification_threshold": 5,
        "critical_modification_threshold": 10,
    }
