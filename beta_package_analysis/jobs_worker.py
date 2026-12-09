"""Explicit worker entry points; importing this module does not start threads.

A handler receives (claim, checkpoint) and returns a relative artifact path.
Call checkpoint() between bounded operations to observe cancellation and renew
ownership; no individual operation should take longer than the configured lease.
Cancellation fences publication immediately but does not preempt Python code.
"""
from __future__ import annotations

import math

from .jobs import LeaseLost
from .store import JobStore


class JobWorker:
    def __init__(self, store: JobStore, handler):
        self.store = store
        self.handler = handler

    def run_once(self) -> bool:
        claim = self.store.claim()
        if claim is None:
            return False
        try:
            checkpoint = lambda: self.store.heartbeat(claim)
            result = self.handler(claim, checkpoint)
            self.store.succeed(claim, result)
        except LeaseLost:
            pass  # Cancellation, expiry or lost lease already owns the final state.
        except Exception:
            try:
                self.store.fail(claim)
            except LeaseLost:
                pass
        return True

    def run(self, stop_event, *, poll_seconds=0.25):
        """Serve until the caller's Event is set; never create a global worker."""
        if not math.isfinite(poll_seconds) or poll_seconds <= 0:
            raise ValueError('expected positive finite polling interval')
        while not stop_event.is_set():
            if not self.run_once():
                stop_event.wait(poll_seconds)
