"""Durable local beta queue. Pass a DB path in a trusted private directory.

Absolute TTL runs from submission, including time spent running. Expired rows
are tombstones until cleanup deletes them. Abandoned claims are interrupted,
never replayed. Cleanup owns only DB rows, never deletes caller-owned files.
Pass opaque artifact references in payload, not source contents or credentials.
"""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4

from .jobs import Claim, Job, JobsDisabled, JobStatus, LeaseLost


def _identifier(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', value)


class JobStore:
    def __init__(self, db_path, *, enabled=False, ttl_seconds=86400,
                 lease_seconds=60, max_jobs=None, clock=time.time):
        if enabled is not True:
            raise JobsDisabled('beta jobs disabled')
        if not all(math.isfinite(v) and v > 0 for v in (ttl_seconds, lease_seconds)):
            raise ValueError('TTL and lease must be finite positive seconds')
        if max_jobs is not None and (type(max_jobs) is not int or max_jobs < 1):
            raise ValueError('max_jobs must be a positive integer')
        self.path = Path(db_path).absolute()
        self.ttl_seconds = ttl_seconds
        self.lease_seconds = lease_seconds
        self.max_jobs = max_jobs
        self.clock = clock
        self.path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        with self._transaction() as (db, _):
            db.execute('''CREATE TABLE IF NOT EXISTS beta_jobs (
                id TEXT PRIMARY KEY, status TEXT NOT NULL CHECK (status IN
                ('queued','running','succeeded','failed','cancelled','interrupted','expired')),
                project_id TEXT NOT NULL, platform TEXT NOT NULL, input_revision TEXT NOT NULL,
                schema_version INTEGER NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
                expires_at REAL NOT NULL, started_at REAL, finished_at REAL, heartbeat_at REAL,
                lease_until REAL, token TEXT, payload TEXT, result_path TEXT, error_code TEXT)''')
            db.execute('CREATE INDEX IF NOT EXISTS beta_jobs_ready ON beta_jobs(status,created_at)')
            db.execute('CREATE INDEX IF NOT EXISTS beta_jobs_expiry ON beta_jobs(expires_at)')

    @contextmanager
    def _transaction(self):
        with closing(sqlite3.connect(self.path, timeout=10, isolation_level=None)) as db:
            db.row_factory = sqlite3.Row
            db.execute('PRAGMA secure_delete=ON')
            db.execute('BEGIN IMMEDIATE')
            try:
                yield db, self.clock()
                db.commit()
            except BaseException:
                db.rollback()
                raise

    @staticmethod
    def _reap(db, now):
        db.execute("""UPDATE beta_jobs SET status='expired',error_code='ttl_expired',
                   updated_at=?,finished_at=coalesce(finished_at,?),token=NULL,lease_until=NULL,
                   payload=NULL,result_path=NULL WHERE expires_at<=? AND status!='expired'""",
                   (now, now, now))
        db.execute("""UPDATE beta_jobs SET status='interrupted',error_code='lease_expired',
                   updated_at=?,finished_at=?,token=NULL,lease_until=NULL,payload=NULL
                   WHERE status='running' AND lease_until<=?""", (now, now, now))

    @staticmethod
    def _snapshot(db, job_id):
        row = db.execute('SELECT * FROM beta_jobs WHERE id=?', (job_id,)).fetchone()
        if row is None:
            return None
        return Job(id=row['id'], status=JobStatus(row['status']), created_at=row['created_at'],
                   updated_at=row['updated_at'], expires_at=row['expires_at'],
                   heartbeat_at=row['heartbeat_at'], project_id=row['project_id'],
                   platform=row['platform'], input_revision=json.loads(row['input_revision']),
                   schema_version=row['schema_version'], result_path=row['result_path'],
                   error_code=row['error_code'], started_at=row['started_at'], finished_at=row['finished_at'])

    def submit(self, project_id, platform, input_revision, payload=None, *, schema_version=1) -> Job:
        if not all(_identifier(v) for v in (project_id, platform)):
            raise ValueError('expected project and platform identifiers')
        if not (_identifier(input_revision) or (type(input_revision) is int and input_revision >= 0)):
            raise ValueError('invalid input revision')
        if type(schema_version) is not int or not 0 < schema_version <= 2147483647:
            raise ValueError('invalid schema version')
        if payload is not None and not isinstance(payload, dict):
            raise ValueError('expected JSON object payload')
        encoded = json.dumps(payload or {}, ensure_ascii=False, allow_nan=False)
        if len(encoded.encode('utf-8')) > 1024 * 1024:
            raise ValueError('job metadata exceeds 1 MiB')
        job_id = uuid4().hex
        with self._transaction() as (db, now):
            if self.max_jobs is not None:
                self._reap(db, now)
                active = db.execute("SELECT COUNT(*) FROM beta_jobs WHERE status IN ('queued','running')").fetchone()[0]
                if active >= self.max_jobs:
                    raise ValueError('job queue is full')
            db.execute('''INSERT INTO beta_jobs(id,status,project_id,platform,input_revision,
                       schema_version,created_at,updated_at,expires_at,payload)
                       VALUES(?,'queued',?,?,?,?,?,?,?,?)''', (job_id,project_id,platform,
                       json.dumps(input_revision),schema_version,now,now,now+self.ttl_seconds,encoded))
            return self._snapshot(db, job_id)

    def get(self, job_id: str) -> Job | None:
        with self._transaction() as (db, now):
            self._reap(db, now)
            return self._snapshot(db, job_id)

    def claim(self) -> Claim | None:
        with self._transaction() as (db, now):
            self._reap(db, now)
            row = db.execute("""SELECT id,payload FROM beta_jobs WHERE status='queued'
                             ORDER BY created_at,rowid LIMIT 1""").fetchone()
            if row is None:
                return None
            token = uuid4().hex
            db.execute("""UPDATE beta_jobs SET status='running',updated_at=?,started_at=?,
                       heartbeat_at=?,lease_until=?, token=? WHERE id=?""",
                       (now, now, now, now + self.lease_seconds, token, row['id']))
            return Claim(row['id'], token, json.loads(row['payload']), self._snapshot(db, row['id']))

    def _owned_update(self, db, now, claim, assignments, values):
        count = db.execute('UPDATE beta_jobs SET ' + assignments + """ WHERE id=? AND token=?
                           AND status='running' AND lease_until>? AND expires_at>?""",
                           (*values, claim.id, claim.token, now, now)).rowcount
        if not count:
            raise LeaseLost('job no longer active')

    def heartbeat(self, claim: Claim) -> None:
        with self._transaction() as (db, now):
            self._owned_update(db, now, claim, 'heartbeat_at=?, updated_at=?, lease_until=?',
                               (now, now, now + self.lease_seconds))

    def succeed(self, claim: Claim, result_path: str) -> Job:
        if (not isinstance(result_path, str) or len(result_path) > 1024 or
                not all(_identifier(part) for part in result_path.split('/'))):
            raise ValueError('expected a relative result artifact path')
        return self._finish(claim, JobStatus.SUCCEEDED, result_path, None)

    def fail(self, claim: Claim) -> Job:
        # Never persist exception text: parser errors may contain private package data.
        return self._finish(claim, JobStatus.FAILED, None, 'handler_failed')

    def _finish(self, claim, status, result, error):
        with self._transaction() as (db, now):
            self._owned_update(db, now, claim, '''status=?,result_path=?,error_code=?,updated_at=?,
                               finished_at=?,payload=NULL,token=NULL,lease_until=NULL''',
                               (status.value, result, error, now, now))
            return self._snapshot(db, claim.id)

    def cancel(self, job_id: str) -> Job | None:
        with self._transaction() as (db, now):
            self._reap(db, now)
            db.execute("""UPDATE beta_jobs SET status='cancelled',updated_at=?,finished_at=?,
                       token=NULL,lease_until=NULL,payload=NULL WHERE id=?
                       AND status IN ('queued','running')""", (now, now, job_id))
            return self._snapshot(db, job_id)

    def cleanup(self) -> int:
        with self._transaction() as (db, now):
            self._reap(db, now)
            return db.execute('DELETE FROM beta_jobs WHERE expires_at<=?', (now,)).rowcount
