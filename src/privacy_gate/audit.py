"""A tamper-evident record of what was asked, decided and opened.

Each entry carries a hash of the one before it, so editing or removing an entry
breaks the chain. Send entries to storage your operators cannot rewrite: the
chain shows that something changed, it does not stop someone rebuilding it all.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any

GENESIS = "0" * 64


def _digest(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class AuditLog:
    def __init__(
        self,
        sink: Callable[[dict[str, Any]], None] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        last_hash: str = GENESIS,
        next_sequence: int = 1,
        keep: bool = True,
    ) -> None:
        """`keep` holds entries in memory as well. Turn it off in a long-running service."""
        self.entries: list[dict[str, Any]] = []
        self._sink, self._clock = sink, clock
        self._last, self._next = last_hash, next_sequence
        self._keep, self._lock = keep, threading.RLock()

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        """Write an entry. If the sink fails this raises, and the caller must stop."""
        with self._lock:
            entry = {
                "sequence": self._next,
                "at": self._clock().isoformat(),
                "event": event,
                **{k: v for k, v in fields.items() if v not in (None, "")},
                "previous": self._last,
            }
            entry["hash"] = _digest(entry)
            if self._sink:
                self._sink(entry)
            if self._keep:
                self.entries.append(entry)
            self._last, self._next = entry["hash"], self._next + 1
        return entry


def first_broken_entry(entries: Iterable[dict[str, Any]], previous: str = GENESIS) -> int | None:
    """Return the sequence number where the chain breaks, or None if it is intact."""
    for entry in entries:
        if entry.get("previous") != previous or entry.get("hash") != _digest(entry):
            return entry.get("sequence", -1)
        previous = entry["hash"]
    return None
