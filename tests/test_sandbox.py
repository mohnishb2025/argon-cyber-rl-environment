import json
import shutil
import subprocess

import pytest

from argon_crs.actions import Candidate
from argon_crs.models import Dependency
from argon_crs.sandbox import DockerSandbox, SandboxConfig, has_usable_test_script, lock_changed


class FakeRun:
    """Stands in for subprocess.run: records docker commands, answers with scripted exit codes."""

    def __init__(self, install=0, test=0, timeout_on=None):
        self.install, self.test, self.timeout_on = install, test, timeout_on
        self.commands = []

    def __call__(self, cmd, **kwargs):
        self.commands.append(cmd)
        if cmd[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        phase = "install" if "--network" not in cmd else "test"
        if phase == self.timeout_on:
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"), output="partial", stderr="")
        code = self.install if phase == "install" else self.test
        return subprocess.CompletedProcess(cmd, code, f"{phase} out", f"{phase} err")


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "package.json").write_text(
        json.dumps({"name": "r", "scripts": {"test": "node test.js"}, "dependencies": {"js-yaml": "3.13.0"}}, indent=2) + "\n",
        encoding="utf-8",
    )
    lock = {
        "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"js-yaml": "3.13.0"}}, "node_modules/js-yaml": {"version": "3.13.0"}},
    }
    (root / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    (root / "test.js").write_text("process.exit(0)\n", encoding="utf-8")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "junk.txt").write_text("x", encoding="utf-8")
    return root


BUMP = Candidate("bump_min_fix", "js-yaml", "3.13.0", "3.15.2", "minor", manifest_key="js-yaml")


def flag_pairs(cmd):
    return list(zip(cmd, cmd[1:]))


def test_install_has_ignore_scripts_and_network(tmp_path):
    cmd = DockerSandbox(SandboxConfig()).install_command(tmp_path, "c1")
    script = cmd[-1]
    assert script.count("--ignore-scripts") == 2
    assert "npm install --package-lock-only" in script and "npm ci" in script
    assert "--network" not in cmd
    for pair in [("--cap-drop", "ALL"), ("--security-opt", "no-new-privileges"), ("--user", "65534:65534"), ("--name", "c1")]:
        assert pair in flag_pairs(cmd)
    assert "--read-only" in cmd


def test_test_command_has_network_none_and_readonly(tmp_path):
    cmd = DockerSandbox(SandboxConfig()).test_command(tmp_path, "c2")
    pairs = flag_pairs(cmd)
    assert ("--network", "none") in pairs
    assert ("--cap-drop", "ALL") in pairs
    assert ("--pids-limit", "256") in pairs and ("--memory", "1g") in pairs
    assert "--read-only" in cmd
    assert cmd[-2:] == ["npm", "test"]


def test_verify_runs_install_then_test_on_a_copy(repo):
    fake = FakeRun()
    result, copy = DockerSandbox(SandboxConfig(), run=fake).verify(repo, BUMP)
    try:
        assert result.status == "ok" and result.install_ok and result.tests_ok
        assert len(fake.commands) == 2
        assert json.loads((copy / "package.json").read_text(encoding="utf-8"))["dependencies"]["js-yaml"] == "3.15.2"
        assert json.loads((repo / "package.json").read_text(encoding="utf-8"))["dependencies"]["js-yaml"] == "3.13.0"
        assert not (copy / "node_modules").exists()
        mount = next(a for a in fake.commands[0] if a.startswith("type=bind"))
        assert str(copy) in mount
    finally:
        shutil.rmtree(copy, ignore_errors=True)


def test_install_failure_skips_tests(repo):
    fake = FakeRun(install=1)
    result, copy = DockerSandbox(SandboxConfig(), run=fake).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "install_failed" and not result.tests_ok
    assert len(fake.commands) == 1
    assert "install err" in result.install_log_tail


def test_tests_failure(repo):
    result, copy = DockerSandbox(SandboxConfig(), run=FakeRun(test=1)).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "tests_failed" and result.install_ok and result.test_exit == 1


def test_verify_timeout_maps_to_timed_out(repo):
    fake = FakeRun(timeout_on="test")
    result, copy = DockerSandbox(SandboxConfig(), run=fake).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "timed_out" and result.timed_out and result.test_exit == 124
    assert any(cmd[:3] == ["docker", "rm", "-f"] for cmd in fake.commands)


def test_cannot_verify_without_test_script(repo):
    data = json.loads((repo / "package.json").read_text(encoding="utf-8"))
    del data["scripts"]
    (repo / "package.json").write_text(json.dumps(data), encoding="utf-8")
    fake = FakeRun()
    result, copy = DockerSandbox(SandboxConfig(), run=fake).verify(repo, BUMP)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "cannot_verify"
    assert fake.commands == []


def test_default_npm_placeholder_is_unusable(tmp_path):
    placeholder = 'echo "Error: no test specified" && exit 1'
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"test": placeholder}}), encoding="utf-8")
    assert has_usable_test_script(tmp_path) is False
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"test": "node --test"}}), encoding="utf-8")
    assert has_usable_test_script(tmp_path) is True


def test_lock_changed_counts():
    def d(name, version):
        return Dependency(name, version, direct=False, dev=False, lock_path=f"node_modules/{name}")

    before = [d("a", "1.0.0"), d("b", "1.0.0"), d("c", "1.0.0")]
    after = [d("a", "1.0.0"), d("b", "2.0.0"), d("e", "1.0.0")]
    assert lock_changed(before, after) == 3  # b changed, c removed, e added


@pytest.mark.docker
def test_acme_baseline_passes(repo_root, tmp_path):
    src = tmp_path / "acme"
    shutil.copytree(repo_root / "acme-checkout-service", src, ignore=shutil.ignore_patterns("node_modules"))
    sandbox = DockerSandbox(SandboxConfig())
    sandbox.ensure_image(repo_root / "sandbox")
    result, copy = sandbox.verify(src, None)
    shutil.rmtree(copy, ignore_errors=True)
    assert result.status == "ok", result.test_log_tail
