"""Instance-scoped Python API for the local beta job queue.

Pass a DB path in a trusted directory and explicitly set enabled=True to open
it. A disabled instance never opens storage, even for read or worker calls.
Submission queues metadata only; execution happens on the caller's thread when
run_once is invoked. No process, thread or default database is created on import.
"""
from __future__ import annotations

from .jobs import JobsDisabled, JobStatus
from .jobs_worker import JobWorker
from .store import JobStore


class JobService:
    def __init__(self, db_path, *, enabled=False, **store_options):
        self._store = (JobStore(db_path, enabled=True, **store_options)
                       if enabled is True else None)

    def _require_store(self) -> JobStore:
        if self._store is None:
            raise JobsDisabled('beta jobs disabled')
        return self._store

    def submit(self, project_id, platform, input_revision, payload=None, *, schema_version=1) -> dict:
        """Enqueue opaque input references and return the public job snapshot."""
        job = self._require_store().submit(project_id, platform, input_revision, payload,
                                           schema_version=schema_version)
        return job.as_dict()

    def status(self, job_id: str) -> dict | None:
        """Return current public metadata, or None for an unknown job."""
        job = self._require_store().get(job_id)
        return job.as_dict() if job is not None else None

    def result(self, job_id: str) -> str | None:
        """Return the published relative artifact path, never file contents.

        None means no available result; status() distinguishes unknown, pending,
        failed, cancelled, interrupted and expired jobs.
        """
        job = self._require_store().get(job_id)
        return job.result_path if job is not None and job.status == JobStatus.SUCCEEDED else None

    def cancel(self, job_id: str) -> dict | None:
        """Cancel pending work, returning the current snapshot or None if unknown."""
        job = self._require_store().cancel(job_id)
        return job.as_dict() if job is not None else None

    def run_once(self, handler) -> bool:
        """Process at most one job using handler(claim, checkpoint) -> relative path.

        Returns True if a job was claimed (not necessarily successful), False
        if idle. A handler should call checkpoint() between bounded operations.
        """
        store = self._require_store()
        if not callable(handler):
            raise TypeError('expected callable job handler')
        return JobWorker(store, handler).run_once()
