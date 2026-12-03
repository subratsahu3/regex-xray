"""CLI for Regex X-Ray."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .vm import RegexSyntaxError, analyze_redos, trace_regex


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="regex-xray", description="Step-through regex backtracking & ReDoS profiler.")
    sub = parser.add_subparsers(dest="command")

    tr = sub.add_parser("trace", help="Trace regex execution steps on a test input.")
    tr.add_argument("pattern")
    tr.add_argument("text")
    tr.add_argument("--max-steps", type=int, default=5000)
    tr.add_argument("--format", choices=("text", "json"), default="text")

    rd = sub.add_parser("redos", help="Profile regex backtracking growth for ReDoS risk.")
    rd.add_argument("pattern")
    rd.add_argument("--max-steps", type=int, default=8000)
    rd.add_argument("--format", choices=("text", "json"), default="text")

    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if not args.command:
        parser.print_help()
        return 0

    try:
        if args.command == "trace":
            res = trace_regex(args.pattern, args.text, max_steps=args.max_steps)
            if args.format == "json":
                print(json.dumps(res.to_dict(), indent=2))
            else:
                print(f"Pattern   : {res.pattern}")
                print(f"Matched   : {res.matched} (span={res.match_span})")
                print(f"Steps     : {res.steps_taken} (backtracks={res.backtracks}, aborted={res.aborted})")
                for s in res.trace[:25]:
                    print(f"  #{s.step:03d} pos={s.pos:<3d} {s.action:<9s} {s.node_label}")
            return 0

        rep = analyze_redos(args.pattern, max_steps=args.max_steps)
        if args.format == "json":
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(f"Pattern        : {rep.pattern}")
            print(f"Classification : {rep.classification}")
            for w in rep.static_warnings:
                print(f"  Warning: {w}")
            for n, steps, ab in rep.scaling_points:
                print(f"  N={n:<2d} -> {steps} steps{' (ABORTED)' if ab else ''}")
            if rep.suggested_rewrite:
                print(f"Suggestion     : {rep.suggested_rewrite}")
        return 2 if "EXPONENTIAL" in rep.classification else 0
    except RegexSyntaxError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
