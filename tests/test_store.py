import core.store as store_module
from core.store import AssetStore


def test_store_merges_and_dedupes(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "CACHE_DIR", tmp_path)
    store = AssetStore("example.com")
    store.upsert("hosts", "https://api.example.com", source="dns")
    store.save()

    second = AssetStore("example.com")
    second.upsert("hosts", "api.example.com", source="httpx")
    second.upsert("urls", "https://api.example.com/a", source="katana")
    second.save()

    merged = AssetStore("example.com")
    record = merged.get_record("hosts", "api.example.com")
    assert record is not None
    assert record["sources"] == ["dns", "httpx"]
    assert len(merged.values("hosts")) == 1
    assert len(merged.values("urls")) == 1


def test_snapshot_and_diff(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "CACHE_DIR", tmp_path)
    store = AssetStore("example.com")
    store.start_run("run-1")
    store.upsert("hosts", "a.example.com")
    store.snapshot("run-1")

    store.upsert("hosts", "b.example.com")
    store.start_run("run-2")
    store.snapshot("run-2")

    diff = store.diff("run-1", "run-2")
    assert diff["collections"]["hosts"]["added"] == ["b.example.com"]


def test_atomic_save_keeps_first_seen(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "CACHE_DIR", tmp_path)
    store = AssetStore("example.com")
    store.upsert("hosts", "a.example.com")
    store.save()
    first = store.get_record("hosts", "a.example.com")["first_seen"]

    second = AssetStore("example.com")
    second.upsert("hosts", "a.example.com", source="again")
    second.save()

    record = AssetStore("example.com").get_record("hosts", "a.example.com")
    assert record["first_seen"] == first
    assert "again" in record["sources"]
