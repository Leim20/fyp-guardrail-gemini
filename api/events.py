"""In-process publish/subscribe for console events, served as Server-Sent Events.

Every check the guard makes (through guardrail/tracing.py) and every step of a playground
agent is published here with an increasing sequence number. A subscriber gets the recent
backlog first, then live events; a slow subscriber loses its oldest events rather than holding
the guard up. One process only: several service instances would need a shared broker.
"""

import asyncio
import itertools
import json
import queue
import threading
import time
from collections import deque
from collections.abc import AsyncIterator, Callable
from typing import Any

from guardrail.tracing import plain

BACKLOG = 2000         # events kept for subscribers that connect later
SUBSCRIBER_QUEUE = 5000
HEARTBEAT = 15.0       # seconds between keep-alive comments on an idle stream


class EventBus:
    def __init__(self, backlog: int = BACKLOG):
        self._seq = itertools.count(1)
        self._lock = threading.Lock()
        self._backlog: deque[dict[str, Any]] = deque(maxlen=backlog)
        self._subscribers: set[queue.Queue] = set()
        self._listeners: list[Callable[[dict[str, Any]], None]] = []

    def listen(self, listener: Callable[[dict[str, Any]], None]) -> None:
        """Call `listener` with every event, in the publishing thread (api/desktop.py counts and
        warns this way). It must be quick and must not raise into the guard: errors are ignored."""
        self._listeners.append(listener)

    def publish(self, event: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            event = {**plain(event), "seq": next(self._seq), "ts": time.time()}
            self._backlog.append(event)
            for q in list(self._subscribers):
                if q.full():
                    try:
                        q.get_nowait()
                    except queue.Empty:
                        pass
                q.put_nowait(event)
        for listener in self._listeners:
            try:
                listener(event)
            except Exception:  # noqa: BLE001 - a display problem must never fail a check
                pass
        return event

    def recent(self, match: Callable[[dict], bool] = lambda e: True) -> list[dict[str, Any]]:
        with self._lock:
            return [e for e in self._backlog if match(e)]

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=SUBSCRIBER_QUEUE)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            self._subscribers.discard(q)

    async def stream(self, match: Callable[[dict], bool], backlog: bool = True, follow: bool = True,
                     after: int = 0, poll: float = 0.05) -> AsyncIterator[str]:
        """SSE frames: the backlog newer than `after` (when asked), then live events until the
        client goes away. `follow=False` ends after the backlog (tests, one-off exports)."""
        q = self.subscribe() if follow else None
        try:
            sent = after
            if backlog:
                for event in self.recent(lambda e: e["seq"] > after and match(e)):
                    sent = event["seq"]
                    yield frame(event)
            if q is None:
                return
            idle = 0.0
            while True:
                try:
                    event = q.get_nowait()
                except queue.Empty:
                    await asyncio.sleep(poll)
                    idle += poll
                    if idle >= HEARTBEAT:
                        idle = 0.0
                        yield ": keep-alive\n\n"
                    continue
                idle = 0.0
                if event["seq"] > sent and match(event):
                    sent = event["seq"]
                    yield frame(event)
        finally:
            if q is not None:
                self.unsubscribe(q)


def frame(event: dict[str, Any]) -> str:
    return f"id: {event['seq']}\ndata: {json.dumps(event, ensure_ascii=False, default=str)}\n\n"
