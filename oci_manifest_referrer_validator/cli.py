from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .performance import run_real_read_benchmark
from .reconcile import ConvergenceCoordinator
from .scenario import DEFAULT_SEED, build_incident, run_acceptance


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m oci_manifest_referrer_validator",
        description="Deterministic OCI referrer/manifest GC convergence validator",
    )
    parser.add_argument("--version", action="version", version=f"oci-manifest-referrer-validator {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    acceptance = subparsers.add_parser("acceptance", help="run the deterministic incident and SLO acceptance")
    acceptance.add_argument("--seed", type=int, default=DEFAULT_SEED)
    acceptance.add_argument("--json", dest="json_path", default=None, help="write machine-readable report JSON")

    demo = subparsers.add_parser("demo", help="print the Chinese incident narrative and acceptance result")
    demo.add_argument("--seed", type=int, default=DEFAULT_SEED)
    demo.add_argument("--json", dest="json_path", default=None)

    benchmark = subparsers.add_parser("benchmark", help="run a real threaded in-process manifest read benchmark")
    benchmark.add_argument("--reads", type=int, default=300)
    benchmark.add_argument("--workers", type=int, default=8)
    benchmark.add_argument("--seed", type=int, default=DEFAULT_SEED)

    return parser


def write_json(path: str, payload: dict[str, Any]) -> None:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "acceptance"

    if command in {"acceptance", "demo"}:
        report = run_acceptance(seed=args.seed)
        print(report.render_text())
        if args.json_path:
            write_json(args.json_path, report.to_dict())
            print(f"\nreport written: {args.json_path}")
        return 0 if report.success else 1

    if command == "benchmark":
        world = build_incident(seed=args.seed)
        ConvergenceCoordinator(world.registry, world.clock).converge(replicas=[world.snapshot])
        result = run_real_read_benchmark(world.registry, requests=args.reads, workers=args.workers)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    parser.error(f"unknown command: {command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
