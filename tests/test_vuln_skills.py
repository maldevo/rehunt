"""Selective skill loading."""

import pytest

from tools.recon.vuln import skills


def test_all_skills_are_installed():
    available = skills.available()
    assert all(available.values()), available
    for category in skills.CATEGORIES:
        text = skills.load_skill(category, "analysis")
        assert "Output schema" in text
        assert "false" in text.lower()


def test_analysis_and_validation_load_different_documents():
    analysis = skills.load_skill("xss", "analysis")
    validation = skills.load_skill("xss", "validation")

    assert "attribute value" in analysis.lower()
    assert "script block" in analysis.lower()
    assert "confirmation criteria" in validation.lower()
    assert analysis != validation


def test_only_the_requested_category_is_loaded():
    ssrf = skills.load_skill("ssrf", "analysis")
    assert "server-side request" in ssrf.lower()
    assert "client-side template injection" not in ssrf.lower()


def test_unknown_category_is_rejected():
    with pytest.raises(ValueError):
        skills.load_skill("rce", "analysis")


def test_skill_version_is_stable_and_short():
    first = skills.skill_version("xss")
    assert first == skills.skill_version("xss")
    assert len(first) == 12
    assert first != skills.skill_version("ssrf")


def test_max_chars_truncates():
    text = skills.load_skill("xss", "analysis", max_chars=200)
    assert len(text) <= 200


def test_missing_documents_are_tolerated(tmp_path, monkeypatch):
    (tmp_path / "ssrf").mkdir()
    (tmp_path / "ssrf" / "SKILL.md").write_text("# SSRF\nminimal skill")
    monkeypatch.setattr(skills, "SKILLS_DIR", tmp_path)

    text = skills.load_skill("ssrf", "analysis")
    assert "minimal skill" in text
