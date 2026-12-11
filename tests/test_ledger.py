"""Ledger append and hash-chain verification."""

from __future__ import annotations

import json

import pytest

from roja import ledger


def make_ledger(tmp_path, count=3):
    path = tmp_path / "audit.jsonl"
    led = ledger.Ledger(path)
    for index in range(count):
        led.append(account="acct", action=f"act-{index}", detail=f"d{index}")
    return path


def test_append_writes_one_record_per_line_with_chain(tmp_path):
    path = make_ledger(tmp_path, count=3)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3

    first = json.loads(lines[0])
    second = json.loads(lines[1])
    assert first["seq"] == 1
    assert first["prev_hash"] == ledger.GENESIS
    assert first["hash"] == ledger.compute_hash("", first)
    assert second["prev_hash"] == first["hash"]
    assert second["hash"] == ledger.compute_hash(first["hash"], second)
    assert path.read_text(encoding="utf-8").endswith("\n")


def test_verify_clean_chain(tmp_path):
    path = make_ledger(tmp_path, count=4)
    assert ledger.verify(path) == (True, None)


def test_verify_empty_file_is_ok(tmp_path):
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    assert ledger.verify(path) == (True, None)


def test_verify_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        ledger.verify(tmp_path / "nope.jsonl")


def test_tampered_detail_detected_at_exact_seq(tmp_path):
    path = make_ledger(tmp_path, count=3)
    lines = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["detail"] = "rewritten after the fact"
    lines[1] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert ledger.verify(path) == (False, 2)


def test_deleted_first_line_detected(tmp_path):
    path = make_ledger(tmp_path, count=3)
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[1:]) + "\n", encoding="utf-8")
    assert ledger.verify(path) == (False, 1)


def test_broken_prev_hash_detected(tmp_path):
    path = make_ledger(tmp_path, count=2)
    lines = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["prev_hash"] = "f" * 64
    lines[0] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert ledger.verify(path) == (False, 1)


def test_corrupt_json_line_detected(tmp_path):
    path = make_ledger(tmp_path, count=2)
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = "{this is not json"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert ledger.verify(path) == (False, 2)


def test_blank_line_detected(tmp_path):
    path = make_ledger(tmp_path, count=2)
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("\n", "\n\n", 1), encoding="utf-8")
    assert ledger.verify(path) == (False, 2)


def test_append_refuses_corrupt_tail(tmp_path):
    path = tmp_path / "broken-tail.jsonl"
    path.write_text("{not json\n", encoding="utf-8")
    with pytest.raises(ledger.LedgerError):
        ledger.Ledger(path).append(action="x")


def test_extra_fields_are_hashed(tmp_path):
    path = tmp_path / "extra.jsonl"
    record = ledger.Ledger(path).append(action="x", extra={"tool": "browser"})
    assert record["tool"] == "browser"
    assert ledger.verify(path) == (True, None)


def test_extra_fields_may_not_override_reserved(tmp_path):
    path = tmp_path / "reserved.jsonl"
    with pytest.raises(ledger.LedgerError):
        ledger.Ledger(path).append(action="x", extra={"seq": 99})


def test_record_fields_and_timestamp(tmp_path):
    path = tmp_path / "fields.jsonl"
    record = ledger.Ledger(path).append(
        account="acct", action="files:read", detail="d", result="allow", ts="2026-12-11T16:00:00Z"
    )
    assert record["ts"] == "2026-12-11T16:00:00Z"
    assert record["result"] == "allow"
    assert set(record) >= {
        "seq",
        "ts",
        "account",
        "action",
        "detail",
        "result",
        "prev_hash",
        "hash",
    }
    assert len(record["hash"]) == 64
