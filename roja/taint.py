"""Taint tracking for content that came from outside the trust boundary.

``mark()`` records where a piece of content came from and its sha256. A marked
source starts *unverified* unless the caller explicitly says otherwise; the
only thing that makes it trusted is an explicit verification decision
(``verify_source`` / ``mark(..., verified=True)``), which is meant to stand for
a human or trusted code having looked at it.

The store is in-memory by default. Pass a path to persist it as JSON so that a
CLI invocation and an MCP server process share the same view. A corrupt store
is treated as empty: unknown sources are unverified, which fails closed.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class TaintRecord:
    source_id: str
    content_sha256: str
    origin: str
    ts: str
    verified: bool = False


class TaintStore:
    """A small, explicit trust registry for external content."""

    def __init__(self, path: str | os.PathLike[str] | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self._items: dict[str, TaintRecord] = {}
        if self.path is not None:
            self._load()

    # -- writes ---------------------------------------------------------
    def mark(
        self,
        source_id: str,
        content_sha256: str,
        origin: str = "external",
        *,
        verified: bool = False,
    ) -> TaintRecord:
        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("source_id must be a non-empty string")
        if not isinstance(content_sha256, str) or not content_sha256.strip():
            raise ValueError("content_sha256 must be a non-empty string")
        if not isinstance(origin, str) or not origin.strip():
            raise ValueError("origin must be a non-empty string")
        record = TaintRecord(
            source_id=source_id,
            content_sha256=content_sha256,
            origin=origin,
            ts=_now(),
            verified=bool(verified),
        )
        self._items[source_id] = record
        self._save()
        return record

    def verify_source(
        self,
        source_id: str,
        content_sha256: str | None = None,
    ) -> TaintRecord:
        """Explicitly trust a marked source (optionally only one content hash)."""
        record = self._items.get(source_id)
        if record is None:
            raise KeyError(f"unknown source {source_id!r}")
        if content_sha256 is not None and content_sha256 != record.content_sha256:
            raise ValueError("content hash does not match the marked source")
        updated = TaintRecord(
            source_id=record.source_id,
            content_sha256=record.content_sha256,
            origin=record.origin,
            ts=record.ts,
            verified=True,
        )
        self._items[source_id] = updated
        self._save()
        return updated

    def unmark(self, source_id: str) -> bool:
        removed = self._items.pop(source_id, None) is not None
        if removed:
            self._save()
        return removed

    # -- reads ----------------------------------------------------------
    def get(self, source_id: str) -> TaintRecord | None:
        return self._items.get(source_id)

    def is_verified(
        self,
        source_id: str,
        content_sha256: str | None = None,
    ) -> bool:
        record = self._items.get(source_id)
        if record is None or not record.verified:
            return False
        if content_sha256 is not None and content_sha256 != record.content_sha256:
            return False
        return True

    def items(self) -> list[TaintRecord]:
        return sorted(self._items.values(), key=lambda item: item.source_id)

    def __len__(self) -> int:  # pragma: no cover - trivial
        return len(self._items)

    # -- persistence ----------------------------------------------------
    def _load(self) -> None:
        assert self.path is not None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        sources = raw.get("sources")
        if not isinstance(sources, dict):
            return
        for source_id, payload in sources.items():
            if not isinstance(payload, dict):
                continue
            try:
                self._items[str(source_id)] = TaintRecord(
                    source_id=str(source_id),
                    content_sha256=str(payload["content_sha256"]),
                    origin=str(payload.get("origin", "external")),
                    ts=str(payload.get("ts", "")),
                    verified=bool(payload.get("verified", False)),
                )
            except KeyError:
                continue

    def _save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "version": 1,
            "sources": {
                record.source_id: asdict(record) for record in self._items.values()
            },
        }
        fd, tmp_name = tempfile.mkstemp(
            prefix=".roja-taint-", dir=str(self.path.parent), text=True
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


_DEFAULT = TaintStore()


def mark(
    source_id: str,
    content_sha256: str,
    origin: str = "external",
    *,
    verified: bool = False,
) -> TaintRecord:
    """Mark content in the process-wide default store."""
    return _DEFAULT.mark(source_id, content_sha256, origin, verified=verified)


def is_verified(source_id: str, content_sha256: str | None = None) -> bool:
    return _DEFAULT.is_verified(source_id, content_sha256)


def default_store() -> TaintStore:
    return _DEFAULT
