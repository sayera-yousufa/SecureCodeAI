"""SQLite by default; the same parameterized persistence API supports PostgreSQL."""
from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from app.files import normalize_files


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id() -> str:
    return str(uuid.uuid4())


class ConflictError(ValueError):
    pass


class Store:
    def __init__(self, url: str):
        self.url = url
        self.postgres = url.startswith(("postgresql://", "postgres://"))
        if not self.postgres:
            if not url.startswith("sqlite:///"):
                raise ValueError("DATABASE_URL must start with sqlite:/// or postgresql://.")
            self.path = Path(url[len("sqlite:///"):]).resolve()
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connect(self):
        if self.postgres:
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise RuntimeError("PostgreSQL requires: pip install 'psycopg[binary]'") from exc
            conn = psycopg.connect(self.url, row_factory=dict_row, connect_timeout=8)
        else:
            conn = sqlite3.connect(self.path, timeout=15)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def sql(self, statement):
        return statement.replace("?", "%s") if self.postgres else statement

    def initialize(self):
        with self.connect() as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, name TEXT NOT NULL, language TEXT NOT NULL, files TEXT NOT NULL, revision INTEGER NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS artifacts (id TEXT PRIMARY KEY, kind TEXT NOT NULL, project_id TEXT, payload TEXT NOT NULL, created_at TEXT NOT NULL)")
            conn.execute("CREATE INDEX IF NOT EXISTS artifact_project ON artifacts (project_id,kind,created_at)")
            conn.execute("CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at TEXT NOT NULL)")

    def create_project(self, name, language, files):
        files = normalize_files(files)
        stamp = now()
        project = {"id": new_id(), "name": str(name).strip()[:160] or "Untitled project", "language": language,
                   "files": files, "revision": 1, "created_at": stamp, "updated_at": stamp}
        with self.connect() as conn:
            conn.execute(self.sql("INSERT INTO projects VALUES (?,?,?,?,?,?,?)"),
                         (project["id"], project["name"], language, json.dumps(files), 1, stamp, stamp))
        return project

    def project(self, project_id):
        with self.connect() as conn:
            row = conn.execute(self.sql("SELECT * FROM projects WHERE id=?"), (project_id,)).fetchone()
        if row is None:
            raise KeyError("Project not found.")
        item = dict(row)
        item["files"] = json.loads(item["files"])
        return item

    def projects(self):
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM projects ORDER BY updated_at DESC").fetchall()
        return [{**{k: row[k] for k in ("id", "name", "language", "revision", "created_at", "updated_at")},
                 "file_count": len(json.loads(row["files"]))} for row in rows]

    def update_project(self, project_id, files, expected_revision, name=None):
        files = normalize_files(files)
        current = self.project(project_id)
        name = str(name or current["name"]).strip()[:160]
        with self.connect() as conn:
            cursor = conn.execute(self.sql("UPDATE projects SET files=?,name=?,revision=revision+1,updated_at=? WHERE id=? AND revision=?"),
                                  (json.dumps(files), name, now(), project_id, expected_revision))
            if cursor.rowcount != 1:
                raise ConflictError("Project changed since this action began. Reload the project and scan again.")
        return self.project(project_id)

    def delete_project(self, project_id):
        self.project(project_id)
        with self.connect() as conn:
            conn.execute(self.sql("DELETE FROM artifacts WHERE project_id=?"), (project_id,))
            conn.execute(self.sql("DELETE FROM projects WHERE id=?"), (project_id,))

    def save_artifact(self, kind, data, project_id=None):
        data = {"id": new_id(), "created_at": now(), **data}
        with self.connect() as conn:
            conn.execute(self.sql("INSERT INTO artifacts (id,kind,project_id,payload,created_at) VALUES (?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload"),
                         (data["id"], kind, project_id or data.get("project_id"), json.dumps(data), data["created_at"]))
        return data

    def artifact(self, artifact_id, kind=None):
        with self.connect() as conn:
            row = conn.execute(self.sql("SELECT * FROM artifacts WHERE id=?"), (artifact_id,)).fetchone()
        if row is None or (kind and row["kind"] != kind):
            raise KeyError("Result not found.")
        return json.loads(row["payload"])

    def artifacts(self, kind, project_id=None):
        with self.connect() as conn:
            if project_id:
                rows = conn.execute(self.sql("SELECT payload FROM artifacts WHERE kind=? AND project_id=? ORDER BY created_at DESC"), (kind, project_id)).fetchall()
            else:
                rows = conn.execute(self.sql("SELECT payload FROM artifacts WHERE kind=? ORDER BY created_at DESC"), (kind,)).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def save_job(self, job):
        with self.connect() as conn:
            conn.execute(self.sql("INSERT INTO jobs (id,payload,updated_at) VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,updated_at=excluded.updated_at"),
                         (job["id"], json.dumps(job), now()))

    def job(self, job_id):
        with self.connect() as conn:
            row = conn.execute(self.sql("SELECT payload FROM jobs WHERE id=?"), (job_id,)).fetchone()
        if row is None:
            raise KeyError("Job not found.")
        return json.loads(row["payload"])

    def recover_jobs(self):
        with self.connect() as conn:
            rows = conn.execute("SELECT payload FROM jobs").fetchall()
        for row in rows:
            job = json.loads(row["payload"])
            if job["status"] in {"queued", "running"}:
                job.update(status="failed", error="Server restarted before the job finished. Run the action again.", message="Interrupted by server restart.")
                self.save_job(job)
