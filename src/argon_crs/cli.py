"""Command-line entry point: `argon scan`."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from .advisories import AdvisorySource, OsvClient, SnapshotSource
from .http import UrllibTransport
from .kev import load_kev
from .lockfile import LockfileError
from .reachability import Reachability, ReachabilityError, analyze, describe_reachability, load_symbols, reachability_to_json
from .registry import PackageRegistry, RegistryClient, SnapshotRegistry
from .pipeline import run_fix
from .policy.base import parse_policy
from .report import render_markdown, to_json
from .sandbox import DockerSandbox, SandboxConfig, remove_copy
from .scanner import Finding, ScanResult, scan, scan_to_json

DEFAULT_CACHE = Path(".argon-cache")
DEFAULT_SYMBOLS = Path(__file__).resolve().parents[2] / "data" / "vulnerable_symbols.json"
SANDBOX_DIR = Path(__file__).resolve().parents[2] / "sandbox"


def build_sources(snapshot_dir: Path | None, cache_dir: Path) -> tuple[AdvisorySource, PackageRegistry, frozenset[str]]:
    """Snapshot mode reads `osv.json`, `npm.json` and optional `kev.json` from one folder; live mode uses the network."""
    if snapshot_dir is not None:
        kev_path = snapshot_dir / "kev.json"
        kev = load_kev(kev_path) if kev_path.exists() else frozenset()
        return SnapshotSource(snapshot_dir / "osv.json"), SnapshotRegistry(snapshot_dir / "npm.json"), kev
    transport = UrllibTransport()
    return OsvClient(transport, cache_dir), RegistryClient(transport, cache_dir), load_kev(transport)


def _print_finding(f: Finding, out, reach: dict[str, Reachability] | None = None) -> None:
    scope = "dev" if f.dep.dev else "prod"
    kind = "direct" if f.dep.direct else "transitive"
    print(f"{f.dep.name}@{f.dep.version} ({kind}, {scope}): {len(f.advisories)} advisories, max {f.max_severity}", file=out)
    for a in f.advisories:
        kev = " [CISA KEV]" if any(c in f.kev_ids for c in a.cve_ids) else ""
        print(f"  {a.id} {a.severity}{kev} {a.summary}  {a.url}", file=out)
    if f.dep.direct:
        latest = f.info.latest if f.info else "?"
        print(
            f"  fix in same major: {f.fix_same_major or 'none'} | lowest fix: {f.fix_any or 'none'}"
            f" | latest {latest} ({'fixes' if f.latest_is_fix else 'does not fix'})",
            file=out,
        )
        if reach and f.dep.name in reach:
            print(f"  {describe_reachability(reach[f.dep.name])}", file=out)


def print_scan(result: ScanResult, out=None, reach: dict[str, Reachability] | None = None) -> None:
    out = out or sys.stdout
    for f in result.findings:
        _print_finding(f, out, reach)
    for f in result.transitive:
        _print_finding(f, out)
    print(
        f"{len(result.findings)} vulnerable direct dependencies, {len(result.transitive)} vulnerable transitive "
        f"dependencies ({result.dependencies_checked} installed packages checked).",
        file=out,
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    advisories, registry, kev = build_sources(args.snapshot_dir, args.cache_dir)
    result = scan(args.path, advisories, registry, kev)
    reach = analyze(args.path, result.findings, load_symbols(args.symbols)) if args.reach else None
    if args.json:
        data = scan_to_json(result)
        if reach is not None:
            for item in data["findings"]:
                item["reachability"] = reachability_to_json(reach[item["package"]])
        print(json.dumps(data, indent=2))
    else:
        print_scan(result, reach=reach)
    return 0


def make_sandbox(args: argparse.Namespace) -> DockerSandbox:
    sandbox = DockerSandbox(SandboxConfig(npm_cache_volume=args.npm_cache_volume))
    sandbox.ensure_image(SANDBOX_DIR)
    return sandbox


def _cmd_fix(args: argparse.Namespace) -> int:
    advisories, registry, kev = build_sources(args.snapshot_dir, args.cache_dir)
    result = scan(args.path, advisories, registry, kev)
    reach = analyze(args.path, result.findings, load_symbols(args.symbols))
    policy = parse_policy(args.policy)
    fix = run_fix(args.path, result, reach, policy, make_sandbox(args), budget=args.budget)
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.md").write_text(render_markdown(result, reach, fix), encoding="utf-8")
    (out / "result.json").write_text(json.dumps(to_json(result, reach, fix), indent=2), encoding="utf-8")
    if fix.combined_ok and fix.patch_dir is not None:
        for name in ("package.json", "package-lock.json"):
            shutil.copyfile(fix.patch_dir / name, out / name)
        remove_copy(fix.patch_dir)
    print(f"report: {out / 'report.md'}")
    if fix.combined_ok:
        print(f"patched package.json and package-lock.json written to {out}")
        return 0
    return 0 if not result.findings else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="argon", description="Find and fix vulnerable npm dependencies.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="list vulnerable dependencies from package-lock.json")
    p_scan.add_argument("path", type=Path)
    p_scan.add_argument("--snapshot-dir", type=Path, default=None, help="read osv.json, npm.json, kev.json from here")
    p_scan.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    p_scan.add_argument("--json", action="store_true")
    p_scan.add_argument("--reach", action="store_true", help="also check where each vulnerable package is used")
    p_scan.add_argument("--symbols", type=Path, default=DEFAULT_SYMBOLS, help="curated vulnerable-function list")
    p_scan.set_defaults(func=_cmd_scan)

    p_fix = sub.add_parser("fix", help="test candidate fixes in the sandbox and write a verified patch")
    p_fix.add_argument("path", type=Path)
    p_fix.add_argument("--out", type=Path, required=True, help="folder for report.md, result.json and the patch")
    p_fix.add_argument("--policy", default="rule", help="rule | random[:seed] | always:<action> | linucb:<model.json>")
    p_fix.add_argument("--budget", type=int, default=3, help="sandbox test runs per dependency")
    p_fix.add_argument("--snapshot-dir", type=Path, default=None)
    p_fix.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    p_fix.add_argument("--symbols", type=Path, default=DEFAULT_SYMBOLS)
    p_fix.add_argument("--npm-cache-volume", default=None, help="Docker volume to reuse as the npm cache during installs")
    p_fix.set_defaults(func=_cmd_fix)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (LockfileError, ReachabilityError) as exc:
        print(f"argon: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
