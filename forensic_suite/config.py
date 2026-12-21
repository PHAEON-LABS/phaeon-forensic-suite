import os
from pathlib import Path


DEFAULT_BASE_DIR = (
    Path.home()
    / "forensik-redaction-v2"
)

BASE_DIR = Path(
    os.environ.get(
        "FORENSIC_BASE_DIR",
        str(DEFAULT_BASE_DIR),
    )
).expanduser().resolve()

INPUT_DIR = BASE_DIR / "input"
OUTPUT_DIR = BASE_DIR / "output"
REPORT_DIR = BASE_DIR / "reports"
WORK_DIR = OUTPUT_DIR / "work"
LOG_DIR = BASE_DIR / "logs"
PROJECT_DIR = BASE_DIR / "projects"
BENCHMARK_DIR = BASE_DIR / "benchmarks"
BACKUP_DIR = BASE_DIR / "backups"

JOB_DB = PROJECT_DIR / "jobs.sqlite3"
SETTINGS_FILE = BASE_DIR / "settings.json"

SUPPORTED_IMAGES = {
    ".jpg",
    ".jpeg",
    ".png",
    ".tif",
    ".tiff",
    ".bmp",
    ".webp",
    ".heic",
    ".heif",
}

SUPPORTED_PDFS = {".pdf"}

APP_NAME = "Forensic Suite"
VERSION = "2.14-dev"
