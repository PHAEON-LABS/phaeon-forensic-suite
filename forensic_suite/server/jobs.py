from __future__ import annotations

import sqlite3

from forensic_suite.config import JOB_DB
from forensic_suite.core.job_store import JobStore


def connect():
    JobStore()

    connection = sqlite3.connect(
        JOB_DB,
        timeout=30,
    )

    connection.row_factory = sqlite3.Row
    return connection


def list_jobs(limit=25):
    with connect() as database:
        rows = database.execute(
            """
            SELECT
                jobs.id,
                jobs.profile,
                jobs.status,
                jobs.created_at,
                jobs.updated_at,
                COUNT(job_items.id) AS total_items,
                SUM(
                    CASE
                        WHEN job_items.status = 'done'
                        THEN 1 ELSE 0
                    END
                ) AS done_items,
                SUM(
                    CASE
                        WHEN job_items.status = 'failed'
                        THEN 1 ELSE 0
                    END
                ) AS failed_items,
                SUM(
                    CASE
                        WHEN job_items.status = 'queued'
                        THEN 1 ELSE 0
                    END
                ) AS queued_items,
                SUM(
                    CASE
                        WHEN job_items.status = 'running'
                        THEN 1 ELSE 0
                    END
                ) AS running_items
            FROM jobs
            LEFT JOIN job_items
                ON job_items.job_id = jobs.id
            GROUP BY jobs.id
            ORDER BY jobs.id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()

    return [
        {
            key: row[key]
            for key in row.keys()
        }
        for row in rows
    ]


def get_job(job_id):
    with connect() as database:
        job = database.execute(
            """
            SELECT *
            FROM jobs
            WHERE id = ?
            """,
            (int(job_id),),
        ).fetchone()

        if job is None:
            return None

        items = database.execute(
            """
            SELECT
                ordinal,
                item_name,
                page_number,
                status,
                attempts,
                error_text,
                started_at,
                completed_at,
                updated_at
            FROM job_items
            WHERE job_id = ?
            ORDER BY ordinal
            """,
            (int(job_id),),
        ).fetchall()

    return {
        "job": {
            key: job[key]
            for key in job.keys()
        },
        "items": [
            {
                key: row[key]
                for key in row.keys()
            }
            for row in items
        ],
    }
