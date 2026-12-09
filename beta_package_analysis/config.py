"""Feature gate and resource configuration for beta package analysis."""
from __future__ import annotations
import os
from dataclasses import dataclass


def enabled(value=None) -> bool:
    if value is not None:
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on"}
        return bool(value)
    return os.getenv("BETA_PACKAGE_ANALYSIS_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}

@dataclass(frozen=True)
class BetaConfig:
    enabled: bool = False
    ttl_seconds: int = 24 * 3600
    lease_seconds: int = 120
    max_jobs: int = 100

    @classmethod
    def from_env(cls):
        def integer(name, default):
            try: return max(1, int(os.getenv(name, default)))
            except (TypeError, ValueError): return default
        return cls(enabled=enabled(), ttl_seconds=integer("BETA_PACKAGE_ANALYSIS_TTL", 86400), lease_seconds=integer("BETA_PACKAGE_ANALYSIS_LEASE", 120), max_jobs=integer("BETA_PACKAGE_ANALYSIS_MAX_JOBS", 100))
