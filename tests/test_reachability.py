import json
import shutil

import pytest

from argon_crs.models import Advisory, Dependency
from argon_crs.reachability import ReachabilityError, analyze, load_symbols
from argon_crs.scanner import Finding


def finding(name, version, advisory_ids):
    advs = [Advisory(id=i, aliases=(), summary="", severity="HIGH", ranges=(), versions=()) for i in advisory_ids]
    dep = Dependency(name, version, direct=True, dev=False, lock_path=f"node_modules/{name}")
    return Finding(dep, advs, None, [], None, None, False)


SYMBOLS = {
    "GHSA-8j8c-7jfh-h6hx": {"package": "js-yaml", "functions": ["load"], "source": "https://x"},
    "GHSA-p6mc-m468-83gw": {"package": "lodash", "functions": ["zipObjectDeep"], "source": "https://x"},
}


def make_repo(tmp_path, files):
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return tmp_path


def test_load_symbols_file(repo_root):
    symbols = load_symbols(repo_root / "data" / "vulnerable_symbols.json")
    assert symbols["GHSA-8j8c-7jfh-h6hx"]["functions"] == ["load"]
    assert symbols["GHSA-8j8c-7jfh-h6hx"]["package"] == "js-yaml"
    for entry in symbols.values():
        assert entry["source"].startswith("https://")


@pytest.mark.node
def test_acme_levels(tmp_path, repo_root):
    repo = tmp_path / "acme"
    shutil.copytree(repo_root / "acme-checkout-service", repo, ignore=shutil.ignore_patterns("node_modules"))
    result = analyze(
        repo,
        [finding("js-yaml", "3.13.0", ["GHSA-8j8c-7jfh-h6hx"]), finding("lodash", "4.17.15", ["GHSA-p6mc-m468-83gw"])],
        SYMBOLS,
    )
    yaml = result["js-yaml"]
    assert yaml.level == "vulnerable_call"
    assert yaml.complete is True
    assert [(c["file"], c["line"], c["member"]) for c in yaml.vulnerable_calls] == [("checkout.js", 5, "load")]
    assert result["lodash"].level == "not_imported"
    assert result["lodash"].imports == []


@pytest.mark.node
def test_imported_safe_use_with_symbol_data(tmp_path):
    repo = make_repo(tmp_path, {"a.js": "const _ = require('lodash');\nmodule.exports = (o) => _.get(o, 'a');\n"})
    r = analyze(repo, [finding("lodash", "4.17.15", ["GHSA-p6mc-m468-83gw"])], SYMBOLS)["lodash"]
    assert r.level == "imported"
    assert r.has_symbol_data is True
    assert r.call_sites == 1 and r.distinct_members == 1


@pytest.mark.node
def test_called_without_symbol_data_stays_imported(tmp_path):
    repo = make_repo(tmp_path, {"a.js": "const m = require('minimist');\nm(process.argv);\n"})
    r = analyze(repo, [finding("minimist", "1.2.5", ["GHSA-unknown"])], SYMBOLS)["minimist"]
    assert r.level == "imported"
    assert r.has_symbol_data is False


@pytest.mark.node
def test_partial_symbol_data_is_not_full(tmp_path):
    repo = make_repo(tmp_path, {"a.js": "const yaml = require('js-yaml');\nyaml.dump({});\n"})
    r = analyze(repo, [finding("js-yaml", "3.13.0", ["GHSA-8j8c-7jfh-h6hx", "GHSA-other"])], SYMBOLS)["js-yaml"]
    assert r.level == "imported"
    assert r.has_symbol_data is False


@pytest.mark.node
def test_member_reference_counts_as_vulnerable(tmp_path):
    repo = make_repo(tmp_path, {"a.js": "const yaml = require('js-yaml');\nmodule.exports = (xs) => xs.map(yaml.load);\n"})
    r = analyze(repo, [finding("js-yaml", "3.13.0", ["GHSA-8j8c-7jfh-h6hx"])], SYMBOLS)["js-yaml"]
    assert r.level == "vulnerable_call"


@pytest.mark.node
def test_parse_error_marks_incomplete(tmp_path):
    repo = make_repo(tmp_path, {"bad.js": "const = = ;\n", "good.js": "module.exports = 1;\n"})
    r = analyze(repo, [finding("lodash", "4.17.15", ["GHSA-p6mc-m468-83gw"])], SYMBOLS)["lodash"]
    assert r.level == "not_imported"
    assert r.complete is False
    assert r.parse_errors[0]["file"] == "bad.js"


def test_missing_helper_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGON_REACH_DIR", str(tmp_path / "nowhere"))
    with pytest.raises(ReachabilityError, match="npm install"):
        analyze(tmp_path, [finding("lodash", "4.17.15", [])], SYMBOLS)


def test_no_findings_skips_node(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGON_REACH_DIR", str(tmp_path / "nowhere"))
    assert analyze(tmp_path, [], SYMBOLS) == {}
