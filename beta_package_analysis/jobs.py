"""Public queue snapshots. Lease tokens are internal; never expose claims over HTTP."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class JobStatus(str, Enum):
    QUEUED = 'queued'
    RUNNING = 'running'
    SUCCEEDED = 'succeeded'
    FAILED = 'failed'
    CANCELLED = 'cancelled'
    INTERRUPTED = 'interrupted'
    EXPIRED = 'expired'


@dataclass(frozen=True)
class Job:
    id: str
    status: JobStatus
    created_at: float
    updated_at: float
    expires_at: float
    heartbeat_at: float | None
    project_id: str
    platform: str
    input_revision: str | int
    schema_version: int
    result_path: str | None
    error_code: str | None
    started_at: float | None
    finished_at: float | None

    def as_dict(self) -> dict:
        return {'id': self.id, 'projectId': self.project_id, 'platform': self.platform,
                'inputRevision': self.input_revision, 'schemaVersion': self.schema_version,
                'status': self.status.value, 'createdAt': self.created_at,
                'updatedAt': self.updated_at, 'expiresAt': self.expires_at,
                'heartbeatAt': self.heartbeat_at, 'startedAt': self.started_at,
                'finishedAt': self.finished_at, 'resultPath': self.result_path,
                'errorCode': self.error_code}


@dataclass(frozen=True)
class Claim:
    id: str
    token: str = field(repr=False)
    payload: dict = field(repr=False)
    job: Job


class JobsDisabled(RuntimeError):
    """The beta feature must be explicitly enabled before touching storage."""


class LeaseLost(RuntimeError):
    """The job was cancelled, expired, or belongs to another worker."""
