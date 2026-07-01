from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from forensic_suite.config import JOB_DB, PROJECT_DIR


def utc_now():
    return datetime.now(timezone.utc).isoformat()


class JobStore:
    def __init__(self, db_path: Path = JOB_DB):
        PROJECT_DIR.mkdir(parents=True, exist_ok=True)
        self.db_path = db_path
        self.initialize()

    def connect(self):
        connection = sqlite3.connect(
            self.db_path,
            timeout=30,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def initialize(self):
        with self.connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    manifest_hash TEXT NOT NULL,
                    config_hash TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_jobs_lookup
                ON jobs(manifest_hash, config_hash, id DESC);

                CREATE TABLE IF NOT EXISTS job_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id INTEGER NOT NULL,
                    ordinal INTEGER NOT NULL,
                    item_key TEXT NOT NULL,
                    item_name TEXT NOT NULL,
                    source_path TEXT NOT NULL,
                    page_number INTEGER,
                    status TEXT NOT NULL DEFAULT 'queued',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    error_text TEXT,
                    result_json TEXT,
                    started_at TEXT,
                    completed_at TEXT,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY(job_id)
                        REFERENCES jobs(id)
                        ON DELETE CASCADE,
                    UNIQUE(job_id, item_key)
                );

                CREATE INDEX IF NOT EXISTS idx_items_job_status
                ON job_items(job_id, status, ordinal);
                """
            )

    def start_or_resume(
        self,
        manifest_hash,
        config_hash,
        profile,
    ):
        now = utc_now()

        with self.connect() as db:
            row = db.execute(
                """
                SELECT id
                FROM jobs
                WHERE manifest_hash = ?
                  AND config_hash = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (manifest_hash, config_hash),
            ).fetchone()

            if row:
                job_id = int(row["id"])

                db.execute(
                    """
                    UPDATE job_items
                    SET status = 'queued',
                        updated_at = ?
                    WHERE job_id = ?
                      AND status = 'running'
                    """,
                    (now, job_id),
                )

                db.execute(
                    """
                    UPDATE jobs
                    SET status = 'running',
                        profile = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (profile, now, job_id),
                )

                return job_id, True

            cursor = db.execute(
                """
                INSERT INTO jobs (
                    manifest_hash,
                    config_hash,
                    profile,
                    status,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, 'running', ?, ?)
                """,
                (
                    manifest_hash,
                    config_hash,
                    profile,
                    now,
                    now,
                ),
            )

            return int(cursor.lastrowid), False

    def sync_items(self, job_id, records):
        now = utc_now()

        with self.connect() as db:
            for record in records:
                db.execute(
                    """
                    INSERT INTO job_items (
                        job_id,
                        ordinal,
                        item_key,
                        item_name,
                        source_path,
                        page_number,
                        status,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 'queued', ?)
                    ON CONFLICT(job_id, item_key)
                    DO UPDATE SET
                        ordinal = excluded.ordinal,
                        item_name = excluded.item_name,
                        source_path = excluded.source_path,
                        page_number = excluded.page_number,
                        updated_at = excluded.updated_at
                    """,
                    (
                        job_id,
                        record["ordinal"],
                        record["item_key"],
                        record["item_name"],
                        record["source_path"],
                        record["page_number"],
                        now,
                    ),
                )

    def statuses(self, job_id):
        with self.connect() as db:
            rows = db.execute(
                """
                SELECT item_key, status
                FROM job_items
                WHERE job_id = ?
                """,
                (job_id,),
            ).fetchall()

        return {
            row["item_key"]: row["status"]
            for row in rows
        }

    def mark_running(self, job_id, item_key):
        now = utc_now()

        with self.connect() as db:
            db.execute(
                """
                UPDATE job_items
                SET status = 'running',
                    attempts = attempts + 1,
                    error_text = NULL,
                    started_at = ?,
                    updated_at = ?
                WHERE job_id = ?
                  AND item_key = ?
                """,
                (now, now, job_id, item_key),
            )

    def mark_done(self, job_id, item_key, result):
        now = utc_now()
        result_json = json.dumps(
            result,
            ensure_ascii=False,
            sort_keys=True,
        )

        with self.connect() as db:
            db.execute(
                """
                UPDATE job_items
                SET status = 'done',
                    error_text = NULL,
                    result_json = ?,
                    completed_at = ?,
                    updated_at = ?
                WHERE job_id = ?
                  AND item_key = ?
                """,
                (
                    result_json,
                    now,
                    now,
                    job_id,
                    item_key,
                ),
            )

    def mark_failed(self, job_id, item_key, error):
        now = utc_now()

        with self.connect() as db:
            db.execute(
                """
                UPDATE job_items
                SET status = 'failed',
                    error_text = ?,
                    updated_at = ?
                WHERE job_id = ?
                  AND item_key = ?
                """,
                (
                    str(error)[:4000],
                    now,
                    job_id,
                    item_key,
                ),
            )

    def set_job_status(self, job_id, status):
        with self.connect() as db:
            db.execute(
                """
                UPDATE jobs
                SET status = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (status, utc_now(), job_id),
            )

    def analysis_records(self, job_id):
        connection = self.connect()

        try:
            rows = connection.execute(
                """
                SELECT
                    ordinal,
                    item_key,
                    item_name,
                    source_path,
                    page_number,
                    status,
                    attempts,
                    error_text,
                    result_json
                FROM job_items
                WHERE job_id = ?
                ORDER BY ordinal
                """,
                (job_id,),
            ).fetchall()
        finally:
            connection.close()

        records = []

        for row in rows:
            result = None
            decode_error = None

            if row["result_json"] is not None:
                try:
                    result = json.loads(
                        row["result_json"]
                    )
                except (
                    TypeError,
                    json.JSONDecodeError,
                ) as error:
                    decode_error = str(error)

            records.append(
                {
                    "ordinal": row["ordinal"],
                    "item_key": row["item_key"],
                    "item_name": row["item_name"],
                    "source_path": row["source_path"],
                    "page_number": row["page_number"],
                    "status": row["status"],
                    "attempts": row["attempts"],
                    "error_text": row["error_text"],
                    "result": result,
                    "result_decode_error": decode_error,
                }
            )

        return records

    def completed_results(self, job_id):
        results = []

        with self.connect() as db:
            rows = db.execute(
                """
                SELECT result_json
                FROM job_items
                WHERE job_id = ?
                  AND status = 'done'
                  AND result_json IS NOT NULL
                ORDER BY ordinal
                """,
                (job_id,),
            ).fetchall()

        for row in rows:
            try:
                results.append(json.loads(row["result_json"]))
            except (TypeError, json.JSONDecodeError):
                continue

        return results

    def failed_count(self, job_id):
        with self.connect() as db:
            row = db.execute(
                """
                SELECT COUNT(*) AS amount
                FROM job_items
                WHERE job_id = ?
                  AND status = 'failed'
                """,
                (job_id,),
            ).fetchone()

        return int(row["amount"])
