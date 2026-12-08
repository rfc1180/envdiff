"""CLI entrypoint for envdiff."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .core import diff_env_files, format_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envdiff",
        description="Safely diff two .env files without ever printing secret values.",
    )
    parser.add_argument("left", type=Path, help="Path to the baseline .env file (e.g. .env.dev)")
    parser.add_argument("right", type=Path, help="Path to the target .env file (e.g. .env.prod)")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output machine-readable JSON",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any difference is detected",
    )
    parser.add_argument(
        "--ignore-key",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob pattern of keys to ignore (repeatable, e.g. --ignore-key 'DEBUG_*')",
    )
    parser.add_argument(
        "--show-non-secrets",
        action="store_true",
        help="Display raw values ONLY for keys classified as non-sensitive",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    for path in (args.left, args.right):
        if not path.is_file():
            print(f"envdiff: file not found: {path}", file=sys.stderr)
            return 2

    report = diff_env_files(
        args.left,
        args.right,
        ignore_patterns=args.ignore_key,
        show_non_secrets=args.show_non_secrets,
    )

    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report(report, show_non_secrets=args.show_non_secrets))

    if args.strict and report.has_differences:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
