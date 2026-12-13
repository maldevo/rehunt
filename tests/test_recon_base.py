import core.store as store_module
from core.store import AssetStore
from roles.recon.base import BaseReconRole
from tools.base import ToolResult


class DummyRole(BaseReconRole):
    name = "Dummy"
    cache_subdir = "dummy"
    memory_key = "dummy"
    store_collection = "urls"

    def run(self, scope, memory, cache_dir=None):
        return []


def test_save_results_is_additive(tmp_path):
    role = DummyRole()
    path = tmp_path / "out.txt"

    role.save_results(path, ["https://b.example.com", "https://a.example.com"])
    assert path.read_text().splitlines() == ["https://a.example.com/", "https://b.example.com/"]

    role.save_results(path, ["https://a.example.com", "https://c.example.com"])
    assert path.read_text().splitlines() == [
        "https://a.example.com/",
        "https://b.example.com/",
        "https://c.example.com/",
    ]
    assert role.new_values == {
        "https://a.example.com/",
        "https://b.example.com/",
        "https://c.example.com/",
    }


def test_empty_result_never_truncates(tmp_path):
    role = DummyRole()
    path = tmp_path / "out.txt"
    role.save_results(path, ["https://a.example.com"])
    role.save_results(path, [])
    assert path.read_text().splitlines() == ["https://a.example.com/"]


def test_finalize_stage_upserts_hosts(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "CACHE_DIR", tmp_path)
    store = AssetStore("example.com")
    store.start_run("run-1")

    role = DummyRole()
    role.new_values = {"https://api.example.com/x"}
    role.last_output = tmp_path / "out.txt"
    role.last_output.write_text("https://api.example.com/x")

    stage = role.finalize_stage(store, "run-1")
    assert stage["new_items"] == 1
    assert "https://api.example.com/x" in store.values("urls")
    assert "api.example.com" in store.values("hosts")


def test_finalize_stage_reconciles_preexisting_results(tmp_path, monkeypatch):
    """A cache that predates the store must not lose assets."""
    monkeypatch.setattr(store_module, "CACHE_DIR", tmp_path)
    store = AssetStore("example.com")
    store.start_run("run-1")

    role = DummyRole()
    role.new_values = set()  # e.g. resumed run found nothing new
    role.last_output = tmp_path / "out.txt"
    role.last_output.write_text(
        "https://a.example.com/\nhttps://b.example.com/\n"
    )

    stage = role.finalize_stage(store, "run-1")
    assert stage["new_items"] == 2
    assert store.values("urls") == ["https://a.example.com/", "https://b.example.com/"]
    assert store.values("hosts") == ["a.example.com", "b.example.com"]


def test_finalize_stage_ignores_reserved_source_metadata(tmp_path, monkeypatch):
    """A role's metadata may carry ``source``; it must not clash with the writer."""
    monkeypatch.setattr(store_module, "CACHE_DIR", tmp_path)
    store = AssetStore("example.com")
    store.start_run("run-1")

    role = DummyRole()
    role.new_values = {"https://api.example.com/x"}
    role.last_output = tmp_path / "out.txt"
    role.last_output.write_text("https://api.example.com/x\n")
    role.store_metadata = {
        "https://api.example.com/x": {"source": "rdap", "asn": "AS1"}
    }

    stage = role.finalize_stage(store, "run-1")
    assert stage["new_items"] == 1
    record = store.get("urls")["https://api.example.com/x"]
    assert record["sources"] == ["Dummy"]
    assert record["asn"] == "AS1"


def test_save_results_writes_trailing_newline(tmp_path):
    role = DummyRole()
    path = tmp_path / "out.txt"
    role.save_results(path, ["https://a.example.com"])
    assert path.read_text().endswith("\n")


def test_url_stage_heals_legacy_markers(tmp_path):
    """Old tool markers must not survive in URL result files."""
    role = DummyRole()
    path = tmp_path / "out.txt"
    path.write_text(
        "https://a.example.com/ [rendered]\n"
        "[href] - https://b.example.com/page\n"
        "https://c.example.com/ -> status=200\n"
    )

    role.save_results(path, ["[form] - https://d.example.com/x"])

    assert path.read_text().splitlines() == [
        "https://a.example.com/",
        "https://b.example.com/page",
        "https://c.example.com/",
        "https://d.example.com/x",
    ]


def test_non_url_stage_keeps_labels(tmp_path):
    """Semantic files (secrets, priority) keep their ``LABEL :: value`` lines."""

    class FindingsRole(DummyRole):
        store_collection = "secrets"

    role = FindingsRole()
    path = tmp_path / "secrets.txt"
    role.save_results(path, ["AWS_KEY :: AKIAEXAMPLE123"])

    assert "AWS_KEY :: AKIAEXAMPLE123" in path.read_text()


def test_skipped_tool_is_not_a_failure():
    role = DummyRole()
    role.tool_results = [
        ToolResult(tool="ffuf", success=False, command="preflight", runtime=0, skipped=True)
    ]
    role.items = 1
    assert role.effective_status() == "ok"

    role.items = 0
    assert role.effective_status() == "empty"


def test_real_tool_failure_still_marks_stage():
    role = DummyRole()
    role.tool_results = [
        ToolResult(tool="ffuf", success=False, command="ffuf", runtime=0.1)
    ]
    role.items = 0
    assert role.effective_status() == "failed"
