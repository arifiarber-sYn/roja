"""Taint store: marking, verification, persistence."""

from __future__ import annotations

import json

import pytest

from roja import taint

HASH_A = "a" * 64
HASH_B = "b" * 64


def test_marked_source_is_unverified_by_default():
    store = taint.TaintStore()
    store.mark("web-1", HASH_A, origin="web")
    assert store.is_verified("web-1") is False
    record = store.get("web-1")
    assert record.origin == "web"
    assert record.content_sha256 == HASH_A


def test_mark_can_start_verified():
    store = taint.TaintStore()
    store.mark("human-1", HASH_A, origin="human", verified=True)
    assert store.is_verified("human-1") is True


def test_unknown_source_is_not_verified():
    store = taint.TaintStore()
    assert store.is_verified("nobody") is False


def test_content_hash_must_match():
    store = taint.TaintStore()
    store.mark("web-1", HASH_A, origin="web", verified=True)
    assert store.is_verified("web-1", HASH_A) is True
    assert store.is_verified("web-1", HASH_B) is False


def test_verify_source_flips_trust():
    store = taint.TaintStore()
    store.mark("web-1", HASH_A, origin="web")
    store.verify_source("web-1")
    assert store.is_verified("web-1") is True


def test_verify_source_rejects_wrong_hash():
    store = taint.TaintStore()
    store.mark("web-1", HASH_A, origin="web")
    with pytest.raises(ValueError):
        store.verify_source("web-1", HASH_B)


def test_unmark_removes_trust():
    store = taint.TaintStore()
    store.mark("web-1", HASH_A, origin="web", verified=True)
    assert store.unmark("web-1") is True
    assert store.is_verified("web-1") is False
    assert store.unmark("web-1") is False


def test_mark_rejects_empty_values():
    store = taint.TaintStore()
    with pytest.raises(ValueError):
        store.mark("", HASH_A)
    with pytest.raises(ValueError):
        store.mark("web-1", "")


def test_store_persists_across_instances(tmp_path):
    path = tmp_path / "taint.json"
    first = taint.TaintStore(path)
    first.mark("web-1", HASH_A, origin="web", verified=True)

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["version"] == 1
    assert saved["sources"]["web-1"]["content_sha256"] == HASH_A

    second = taint.TaintStore(path)
    assert second.is_verified("web-1") is True


def test_corrupt_store_fails_closed(tmp_path):
    path = tmp_path / "taint.json"
    path.write_text("{broken", encoding="utf-8")
    store = taint.TaintStore(path)
    assert store.is_verified("web-1") is False


def test_module_level_default_store():
    taint.mark("module-source", HASH_B, origin="web", verified=True)
    assert taint.is_verified("module-source") is True
    assert taint.default_store().get("module-source") is not None
