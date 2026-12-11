"""Append-only JSONL ledger with a sha256 hash chain.

Each record is one JSON object per line::

    {"seq":1,"ts":"2026-12-11T16:00:00Z","account":"x","action":"y",
     "detail":"...","result":"ok","prev_hash":"","hash":"..."}

``hash = sha256(prev_hash + "\\n" + canonical_json(record without "hash"))``

Appends take an exclusive lock, write one line, flush and fsync. ``verify()``
walks the whole file and returns ``(ok, first_bad_seq)``; any malformed line,
broken link, wrong sequence number, or edited field is a failure.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:  # pragma: no cover - POSIX-only convenience
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

GENESIS = ""
RESERVED_FIELDS = ("seq", "ts", "account", "action", "detail", "result", "prev_hash", "hash")


def canonical_json(value: Any) -> str:
    """Stable serialization for hashing (sorted keys, no extra whitespace)."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_hash(prev_hash: str, record: dict[str, Any]) -> str:
    body = {key: value for key, value in record.items() if key != "hash"}
    payload = prev_hash + "\n" + canonical_json(body)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class LedgerError(ValueError):
    """Raised when the ledger cannot be safely appended to or read."""


class Ledger:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)

    # -- append ---------------------------------------------------------
    def append(
        self,
        *,
        account: str = "",
        action: str = "",
        detail: str = "",
        result: str = "ok",
        extra: dict[str, Any] | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        extra = dict(extra or {})
        clashing = sorted(set(extra) & set(RESERVED_FIELDS))
        if clashing:
            raise LedgerError(f"extra fields may not override: {', '.join(clashing)}")
        self.path.parent.mkdir(parents=True, exist_ok=True)

        with open(self.path, "a+", encoding="utf-8") as handle:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                handle.seek(0)
                content = handle.read()
                last_seq, prev_hash = self._tail_state(content)

                record: dict[str, Any] = {
                    "seq": last_seq + 1,
                    "ts": ts or utc_now(),
                    "account": account,
                    "action": action,
                    "detail": detail,
                    "result": result,
                }
                record.update(extra)
                record["prev_hash"] = prev_hash
                record["hash"] = compute_hash(prev_hash, record)

                handle.write(canonical_json(record) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            finally:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

        return record

    @staticmethod
    def _tail_state(content: str) -> tuple[int, str]:
        lines = [line for line in content.splitlines() if line != ""]
        if not lines:
            return 0, GENESIS
        try:
            last = json.loads(lines[-1])
        except json.JSONDecodeError as exc:
            raise LedgerError("ledger tail is corrupt; refusing to append") from exc
        if not isinstance(last, dict):
            raise LedgerError("ledger tail is corrupt; refusing to append")
        seq = last.get("seq")
        digest = last.get("hash")
        if not isinstance(seq, int) or not isinstance(digest, str):
            raise LedgerError("ledger tail is corrupt; refusing to append")
        return seq, digest

    # -- read / verify --------------------------------------------------
    def records(self, strict: bool = True) -> list[dict[str, Any]]:
        if not self.path.exists():
            if strict:
                raise FileNotFoundError(str(self.path))
            return []
        out: list[dict[str, Any]] = []
        with open(self.path, "r", encoding="utf-8") as handle:
            for number, raw in enumerate(handle, start=1):
                line = raw.rstrip("\n")
                if line == "":
                    if strict:
                        raise LedgerError(f"blank line at seq {number}")
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise LedgerError(f"line {number} is not JSON: {exc}") from exc
                if not isinstance(record, dict):
                    raise LedgerError(f"line {number} is not a JSON object")
                out.append(record)
        return out

    def verify(self) -> tuple[bool, int | None]:
        """Return ``(ok, first_bad_seq)``; ``(True, None)`` for a clean chain."""
        prev_hash = GENESIS
        expected_seq = 1
        with open(self.path, "r", encoding="utf-8") as handle:
            for raw in handle:
                line = raw.rstrip("\n")
                if line == "":
                    return False, expected_seq
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    return False, expected_seq
                if not isinstance(record, dict):
                    return False, expected_seq
                if record.get("seq") != expected_seq:
                    return False, expected_seq
                if record.get("prev_hash") != prev_hash:
                    return False, expected_seq
                stored = record.get("hash")
                if not isinstance(stored, str):
                    return False, expected_seq
                if compute_hash(prev_hash, record) != stored:
                    return False, expected_seq
                prev_hash = stored
                expected_seq += 1
        return True, None


def append(path: str | os.PathLike[str], **kwargs: Any) -> dict[str, Any]:
    return Ledger(path).append(**kwargs)


def verify(path: str | os.PathLike[str]) -> tuple[bool, int | None]:
    return Ledger(path).verify()
