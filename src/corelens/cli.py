"""Command-line entry point for corelens."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .corefile import CoreLensError, analyze_core
from .formatter import render_json, render_markdown, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="corelens",
        description="Inspect ELF core dump metadata and Linux NT_FILE mappings without loading memory segments.",
    )
    parser.add_argument("core", help="path to an ELF core dump")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="write a JSON report")
    output.add_argument("--markdown", action="store_true", help="write a Markdown report")
    parser.add_argument("-o", "--output", metavar="PATH", help="write the report to PATH instead of stdout")
    parser.add_argument("-V", "--version", action="version", version=f"corelens {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report = analyze_core(args.core)
        if args.json:
            output = render_json(report)
        elif args.markdown:
            output = render_markdown(report)
        else:
            output = render_text(report)

        if args.output:
            destination = Path(args.output)
            if destination.resolve() == Path(args.core).resolve():
                raise CoreLensError("refusing to overwrite the input core dump")
            destination.write_text(output, encoding="utf-8", newline="\n")
        else:
            sys.stdout.write(output)
    except (CoreLensError, OSError) as error:
        print(f"corelens: error: {error}", file=sys.stderr)
        return 2
    return 0
