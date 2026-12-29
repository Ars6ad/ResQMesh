"""In-process per-district SSE fan-out (replaced by Redis pub/sub in multi-instance Roadmap)."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from typing import Any


class DistrictEventBus:
    def __init__(self) -> None:
        self._subscribers: dict[str, set[asyncio.Queue[dict[str, Any]]]] = defaultdict(set)

    def subscribe(self, district_id: str) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=100)
        self._subscribers[district_id].add(queue)
        return queue

    def unsubscribe(self, district_id: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers[district_id].discard(queue)

    def publish(self, district_id: str, event: dict[str, Any]) -> None:
        for queue in list(self._subscribers.get(district_id, ())):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                # Slow client falls back to cursor catch-up on reconnect.
                pass
