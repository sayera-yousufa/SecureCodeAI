from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor

from app.storage import new_id, now

log = logging.getLogger(__name__)


class JobQueue:
    def __init__(self, store, workers=3):
        self.store = store
        self.executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="securecodeai")
        self.slots = threading.BoundedSemaphore(12)

    def submit(self, task, description):
        if not self.slots.acquire(blocking=False):
            raise ValueError("The job queue is full. Wait for a running task to finish.")
        job = {"id": new_id(), "status": "queued", "progress": 0, "message": description,
               "created_at": now(), "result": None, "error": None}
        self.store.save_job(job)

        def update(progress, message):
            job.update(progress=progress, message=message, status="running")
            self.store.save_job(job)

        def execute():
            try:
                update(3, description)
                result = task(update)
                job.update(status="completed", progress=100, message="Completed.", result=result)
            except (ValueError, KeyError) as exc:
                job.update(status="failed", message="Action could not complete.", error=str(exc))
            except Exception as exc:
                # Do not include provider headers, prompts, database URLs or source in logs.
                log.error("Job failed (%s)", type(exc).__name__)
                job.update(status="failed", message="Action could not complete.", error=f"Internal {type(exc).__name__}. Check the server configuration and retry.")
            finally:
                self.store.save_job(job)
                self.slots.release()

        self.executor.submit(execute)
        return job.copy()

    def close(self):
        self.executor.shutdown(wait=True, cancel_futures=False)
