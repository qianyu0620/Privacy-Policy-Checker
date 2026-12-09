"""Isolated stdlib job queue regression tests; no real archives or home-directory I/O."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Event
import unittest

from beta_package_analysis.jobs import JobsDisabled, LeaseLost
from beta_package_analysis.jobs_worker import JobWorker
from beta_package_analysis.store import JobStore


class AsyncJobsTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'jobs.db'
        self.now = 100.
        self.store = self.open_store()

    def open_store(self):
        return JobStore(self.path, enabled=True, ttl_seconds=30, lease_seconds=5,
                        clock=lambda: self.now)

    def submit(self):
        return self.store.submit('project-12', 'app', 3, {'artifact': 'opaque'})

    def test_gate_no_side_effects(self):
        path = self.path.parent / 'disabled' / 'jobs.db'
        for flag in (None, False, 'true', 1):
            with self.assertRaises(JobsDisabled):
                JobStore(path, enabled=flag)
        with self.assertRaises(JobsDisabled):
            JobStore(path)
        self.assertFalse(path.parent.exists())

    def test_restart_and_success(self):
        job = self.submit()
        other = self.open_store()
        self.assertEqual(job, other.get(job.id))
        claim = other.claim()
        self.assertEqual(claim.payload, {'artifact': 'opaque'})
        self.assertEqual(claim.job.status, 'running')
        self.assertIsNone(other.claim())
        self.now += 4
        other.heartbeat(claim)
        self.now += 4
        result = self.store.succeed(claim, 'results/item.json').as_dict()
        for key, value in dict(status='succeeded', projectId='project-12', platform='app',
                               inputRevision=3, schemaVersion=1, startedAt=100,
                               finishedAt=108, heartbeatAt=104, resultPath='results/item.json').items():
            self.assertEqual(result[key], value)
        self.assertNotIn('token', result)
        self.assertEqual(other.cancel(job.id).status, 'succeeded')

    def test_cancel_before_and_after_claim(self):
        queued = self.submit()
        self.assertEqual(self.store.cancel(queued.id).status, 'cancelled')
        self.assertIsNone(self.store.claim())
        job = self.submit()
        claim = self.store.claim()
        first = self.store.cancel(job.id)
        self.assertEqual(first.status, 'cancelled')
        self.assertEqual(first, self.store.cancel(job.id))
        with self.assertRaises(LeaseLost):
            self.store.succeed(claim, 'late.json')
        with self.assertRaises(LeaseLost):
            self.store.heartbeat(claim)
        self.assertIsNone(self.store.cancel('unknown'))

    def test_expiry_and_cleanup(self):
        job = self.submit()
        claim = self.store.claim()
        self.now += 30
        second = self.submit()
        self.assertEqual(self.store.get(job.id).status, 'expired')
        with self.assertRaises(LeaseLost):
            self.store.heartbeat(claim)
        self.assertEqual(self.store.cleanup(), 1)
        self.assertIsNone(self.store.get(job.id))
        self.assertEqual(self.store.claim().id, second.id)
        self.assertEqual(self.store.cleanup(), 0)

    def test_stale_or_forged_lease(self):
        job = self.submit()
        claim = self.store.claim()
        with self.assertRaises(LeaseLost):
            self.store.heartbeat(replace(claim, token='wrong'))
        self.now += 5
        with self.assertRaises(LeaseLost):
            self.store.succeed(claim, 'late.json')
        reopened = self.open_store()
        self.assertEqual(reopened.get(job.id).status, 'interrupted')
        self.assertEqual(reopened.get(job.id).error_code, 'lease_expired')
        self.assertIsNone(reopened.claim())

    def test_atomic_competing_claims(self):
        job = self.submit()
        workers = 6
        gate = Barrier(workers)

        def claim_once(_):
            store = self.open_store()
            gate.wait(timeout=10)
            return store.claim()

        with ThreadPoolExecutor(workers) as pool:
            winners = [claim for claim in pool.map(claim_once, range(workers)) if claim]
        self.assertEqual([c.id for c in winners], [job.id])

    def test_worker_failure_is_sanitized(self):
        job = self.submit()

        def boom(claim, checkpoint):
            checkpoint()
            raise RuntimeError('sensitive customer content')

        worker = JobWorker(self.store, boom)
        self.assertTrue(worker.run_once())
        result = self.store.get(job.id)
        self.assertEqual((result.status, result.error_code), ('failed', 'handler_failed'))
        self.assertNotIn('customer', str(result.as_dict()))
        self.assertFalse(worker.run_once())

    def test_live_worker_fences_inflight_result(self):
        job = self.submit()
        started, resume, stop = Event(), Event(), Event()

        def work(claim, checkpoint):
            checkpoint()
            started.set()
            if not resume.wait(5):
                raise TimeoutError()
            stop.set()
            return 'late.json'

        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(JobWorker(self.store, work).run, stop)
            try:
                self.assertTrue(started.wait(5))
                self.store.cancel(job.id)
            finally:
                stop.set()
                resume.set()
            future.result(timeout=5)
        result = self.store.get(job.id)
        self.assertIsNone(result.result_path)
        self.assertEqual(result.status, 'cancelled')

    def test_invalid_result_paths(self):
        self.submit()
        claim = self.store.claim()
        for bad in ('', '../private', '/private', 'private\\file', 'file:name'):
            with self.assertRaises(ValueError):
                self.store.succeed(claim, bad)
        self.assertEqual(self.store.get(claim.id).status, 'running')
