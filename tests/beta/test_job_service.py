"""Public JobService contract, using temporary SQLite databases only."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from beta_package_analysis.jobs import JobsDisabled
from beta_package_analysis.service import JobService


class JobServiceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / 'private' / 'queue.db'
        self.now = 100

    def service(self):
        return JobService(self.db, enabled=True, ttl_seconds=20, clock=lambda: self.now)

    def test_disabled_calls_never_create_storage_or_invoke_handler(self):
        handler = Mock()
        for options in ({}, {'enabled': False}, {'enabled': 1}, {'enabled': 'true'}):
            svc = JobService(self.db, **options)
            for call, args in [(svc.submit, ('p', 'app', 1)), (svc.status, ('id',)),
                               (svc.result, ('id',)), (svc.cancel, ('id',)),
                               (svc.run_once, (handler,))]:
                with self.subTest(options=options, call=call.__name__), self.assertRaises(JobsDisabled):
                    call(*args)
        handler.assert_not_called()
        self.assertFalse(self.db.parent.exists())

    def test_independent_services_share_published_result_until_expiry(self):
        client = self.service()
        job = client.submit('p', 'app', 'r1', {'artifact': 'private-ref'}, schema_version=2)
        job_id = job['id']
        self.assertEqual(job['status'], 'queued')
        self.assertEqual(job['schemaVersion'], 2)
        self.assertNotIn('private-ref', repr(job))
        self.assertIsNone(client.result(job_id))
        observed = []

        def process(claim, checkpoint):
            checkpoint()
            observed.append((claim.payload, client.status(job_id), client.result(job_id)))
            return 'results/report.json'

        worker = self.service()
        self.assertTrue(worker.run_once(process))
        payload, running, result = observed[0]
        self.assertEqual(payload, {'artifact': 'private-ref'})
        self.assertEqual(running['status'], 'running')
        self.assertNotIn('token', running)
        self.assertNotIn('payload', running)
        self.assertIsNone(result)
        self.assertEqual(client.result(job_id), 'results/report.json')
        self.assertEqual(client.cancel(job_id)['status'], 'succeeded')
        self.assertFalse(worker.run_once(process))
        self.now += 20
        self.assertIsNone(client.result(job_id))
        self.assertEqual(client.status(job_id)['status'], 'expired')

    def test_cancellation_fences_a_running_handler(self):
        client = self.service()
        job_id = client.submit('p', 'app', 1)['id']

        def cancelled(claim, checkpoint):
            client.cancel(claim.id)
            return 'late.json'

        self.assertTrue(self.service().run_once(cancelled))
        self.assertEqual(client.status(job_id)['status'], 'cancelled')
        self.assertIsNone(client.result(job_id))

    def test_unknown_job_and_sanitized_failure(self):
        svc = self.service()
        for call in (svc.status, svc.result, svc.cancel):
            self.assertIsNone(call('absent'))
        job_id = svc.submit('p', 'app', 0)['id']
        with self.assertRaises(TypeError):
            svc.run_once(None)
        self.assertEqual(svc.status(job_id)['status'], 'queued')
        svc.run_once(Mock(side_effect=RuntimeError('private detail')))
        failed = svc.status(job_id)
        self.assertEqual((failed['status'], failed['errorCode']), ('failed', 'handler_failed'))
        self.assertNotIn('private detail', repr(failed))
        self.assertIsNone(svc.result(job_id))
