import core.fingerprint as fingerprint_module
from core.fingerprint import stage_fingerprint


class DummyRole:
    class_name = "DummyRole"
    input_paths = ["assets/subdomains.txt"]
    tools = []


def test_fingerprint_changes_with_inputs(tmp_path, monkeypatch):
    monkeypatch.setattr(fingerprint_module, "CACHE_DIR", tmp_path)
    path = tmp_path / "example.com" / "assets" / "subdomains.txt"
    path.parent.mkdir(parents=True)
    path.write_text("a.example.com\n")

    role = DummyRole()
    first = stage_fingerprint(role, "example.com")
    assert first == stage_fingerprint(role, "example.com")

    path.write_text("a.example.com\nb.example.com\n")
    second = stage_fingerprint(role, "example.com")
    assert first != second
