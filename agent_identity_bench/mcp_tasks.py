"""Calls that go on after they were answered (SEP-2663): a task, its ID, and whose it is.

The work is done as soon as the task is made. It takes a while to say so, as work that is worth a task would, and until then it can
be cancelled. Whoever started a task is the only one it exists for, as far as the server can tell them apart: where nothing says who
is calling they are all the same to it.
"""
from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from .clock import Clock

KEPT = 600.0                                        # seconds that a task can be asked about


@dataclass
class Task:
    owner: object
    result: dict
    began: float
    done: float
    cancelled: float | None = None


def _when(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).isoformat().replace("+00:00", "Z")


class Tasks:
    def __init__(self, clock: Clock, takes: float) -> None:
        self.clock, self.takes = clock, takes
        self._known: dict[str, Task] = {}
        self._lock = threading.Lock()

    def start(self, owner: object, result: dict) -> dict:
        """What is known about a new task, with an ID that nobody can guess."""
        now, identifier = self.clock.now(), str(uuid.uuid4())
        with self._lock:
            self._known = {name: task for name, task in self._known.items() if now < task.began + KEPT}
            self._known[identifier] = Task(owner, result, now, now + self.takes)
            return self._about(identifier)

    def get(self, identifier: str, owner: object) -> dict | None:
        """How it stands, and the result once there is one. None for a task there is none of, and for somebody else's."""
        with self._lock:
            return self._about(identifier) if self._theirs(identifier, owner) else None

    def cancel(self, identifier: str, owner: object) -> bool:
        """Whether there is such a task. One that is done stays done."""
        with self._lock:
            if theirs := self._theirs(identifier, owner):
                task = self._known[identifier]
                if task.cancelled is None and self.clock.now() < task.done:
                    task.cancelled = self.clock.now()
            return theirs

    def _theirs(self, identifier: str, owner: object) -> bool:
        task = self._known.get(identifier)
        return task is not None and task.owner == owner and self.clock.now() < task.began + KEPT

    def _about(self, identifier: str) -> dict:
        task, now = self._known[identifier], self.clock.now()
        status = "cancelled" if task.cancelled is not None else "completed" if now >= task.done else "working"
        changed = task.cancelled if task.cancelled is not None else task.done if status == "completed" else task.began
        return {"taskId": identifier, "status": status, "createdAt": _when(task.began), "lastUpdatedAt": _when(changed), "ttlMs": int(KEPT * 1000),
                "pollIntervalMs": max(int(self.takes * 500), 1), **({"result": task.result} if status == "completed" else {})}
