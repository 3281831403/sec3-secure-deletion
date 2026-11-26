"""Public contract tests for secure deletion."""

from datetime import datetime, timezone

from secdelete import check_hold, check_residual, plan, purge, purge_batch

NOW = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


def test_plan_covers_primary_index_and_backup_stores(make_store):
    stores = {
        "primary": make_store(
            "primary",
            records={"doc-1": {"body": "salary"}},
            index={"doc-1": {"terms": ["salary"]}},
            keys={"doc-1": "key-1"},
        ),
        "archive": make_store("archive", backups={"doc-1": {"ref": "primary/doc-1"}}),
    }

    result = plan("doc-1", stores, [])

    assert result["blocked"] is False
    assert set(result["stores"]) == {"primary", "archive"}
    assert {step["store"] for step in result["steps"]} == {"primary", "archive"}


def test_legal_hold_blocks_the_plan(make_store):
    stores = {"primary": make_store("primary", records={"doc-2": {"body": "x"}})}
    holds = [{"target": "doc-2", "reason": "litigation", "active": True, "until": None}]

    assert check_hold("doc-2", holds, NOW) is True

    result = plan("doc-2", stores, holds)
    assert result["blocked"] is True
    assert result["stores"] == []


def test_purge_removes_primary_index_backup_and_key(make_store):
    store = make_store(
        "primary",
        records={"doc-3": {"body": "x"}},
        index={"doc-3": {"terms": ["x"]}},
        backups={"doc-3": {"ref": "snapshot/7"}},
        keys={"doc-3": "key-3"},
    )

    result = purge(store, "doc-3")

    assert result["deleted"] is True
    assert "doc-3" not in store["records"]
    assert "doc-3" not in store["index"]
    assert "doc-3" not in store["backups"]
    assert "doc-3" not in store["keys"]
    assert store["audit"]


def test_residual_check_reports_index_and_backup_copies(make_store):
    stores = {
        "primary": make_store("primary", index={"doc-4": {"terms": ["x"]}}),
        "archive": make_store("archive", backups={"doc-4": {"ref": "snapshot/9"}}),
    }

    residual = check_residual(stores, "doc-4")

    assert residual
    found = {(item["store"], item["section"]) for item in residual}
    assert ("primary", "index") in found
    assert ("archive", "backups") in found


def test_batch_purges_each_request_in_its_own_store(make_store):
    stores = {
        "shard-a": make_store(
            "shard-a",
            records={"doc-5a": {"body": "a"}},
            index={"doc-5a": {"terms": ["a"]}},
            keys={"doc-5a": "key-5a"},
        ),
        "shard-b": make_store(
            "shard-b",
            records={"doc-5b": {"body": "b"}},
            index={"doc-5b": {"terms": ["b"]}},
            keys={"doc-5b": "key-5b"},
        ),
    }

    purge_batch(["doc-5a", "doc-5b"], stores, NOW)

    assert check_residual(stores, "doc-5a") == []
    assert check_residual(stores, "doc-5b") == []