"""Command-line entry point: `argon scan`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .advisories import AdvisorySource, OsvClient, SnapshotSource
from .http import UrllibTransport
from .kev import load_kev
from .lockfile import LockfileError
from .registry import PackageRegistry, RegistryClient, SnapshotRegistry
from .scanner import Finding, ScanResult, scan, scan_to_json

DEFAULT_CACHE = Path(".argon-cache")


def build_sources(snapshot_dir: Path | None, cache_dir: Path) -> tuple[AdvisorySource, PackageRegistry, frozenset[str]]:
    """Snapshot mode reads `osv.json`, `npm.json` and optional `kev.json` from one folder; live mode uses the network."""
    if snapshot_dir is not None:
        kev_path = snapshot_dir / "kev.json"
        kev = load_kev(kev_path) if kev_path.exists() else frozenset()
        return SnapshotSource(snapshot_dir / "osv.json"), SnapshotRegistry(snapshot_dir / "npm.json"), kev
    transport = UrllibTransport()
    return OsvClient(transport, cache_dir), RegistryClient(transport, cache_dir), load_kev(transport)


def _print_finding(f: Finding, out) -> None:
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


def print_scan(result: ScanResult, out=None) -> None:
    out = out or sys.stdout
    for f in result.findings:
        _print_finding(f, out)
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
    if args.json:
        print(json.dumps(scan_to_json(result), indent=2))
    else:
        print_scan(result)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="argon", description="Find and fix vulnerable npm dependencies.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_scan = sub.add_parser("scan", help="list vulnerable dependencies from package-lock.json")
    p_scan.add_argument("path", type=Path)
    p_scan.add_argument("--snapshot-dir", type=Path, default=None, help="read osv.json, npm.json, kev.json from here")
    p_scan.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE)
    p_scan.add_argument("--json", action="store_true")
    p_scan.set_defaults(func=_cmd_scan)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except LockfileError as exc:
        print(f"argon: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
