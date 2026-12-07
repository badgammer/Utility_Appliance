"""Helpers for tests that look at the real job queue (a SQLite file in the test's temp directory)."""
from uapp.core import jobs


def all_jobs():
    """Every job ever queued in this test, oldest first (dicts from uapp.core.jobs)."""
    return sorted(jobs.list_jobs(limit=1000), key=lambda j: j["id"])


def last_job():
    return all_jobs()[-1]


def clear_queue():
    """Cancel everything still queued, which frees the keys (one active job per key is the rule)."""
    for j in jobs.list_jobs(state="queued", limit=1000):
        jobs.cancel(j["id"])
