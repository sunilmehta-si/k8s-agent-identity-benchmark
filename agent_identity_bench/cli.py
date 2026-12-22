"""The `aib` command."""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from . import __version__, report, results
from .chain import ChainError, actors, describe
from .checks import CHECKS, QUESTIONS, Context, run_all
from .jose import TokenError, split
from .reference import FAULTS, ReferenceSystem
from .system import AGENTS, MODES


def seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(f"{text!r} is not a positive number of seconds")
    return value


def _run(args: argparse.Namespace) -> int:
    system = ReferenceSystem(args.mode, args.fault, args.lifetime)
    ctx = Context(system, args.hops, args.objective, args.every)
    started = system.clock.now()
    result = results.build(ctx, run_all(ctx), name="reference", components=system.components(),
                           validation=system.validation, faults=args.fault, run_url=args.run_url, started=started)
    _finish(result, args.output)
    return 0


def _finish(result: dict, output: Path | None) -> None:
    """The file if one was asked for, and always a summary a person can read."""
    if output:
        results.save(result, output)
    if result["evidence"] == "reference":
        print(results.REFERENCE_NOTE)
    for question, text in QUESTIONS.items():
        print(f"\n{text}")
        for item in CHECKS:
            if item.question == question:
                finding = result["checks"][item.id]
                print(f"  {finding['outcome']:<11} {item.id}: {finding['detail']}")


def _report(args: argparse.Namespace) -> int:
    text = report.markdown([results.load(path) for path in args.results])
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


def _checks(_args: argparse.Namespace) -> int:
    for question, text in QUESTIONS.items():
        print(text)
        for item in CHECKS:
            if item.question == question:
                print(f"  {item.id:<26} {item.title}")
    return 0


def _faults(_args: argparse.Namespace) -> int:
    for name, text in FAULTS.items():
        print(f"{name:<26} {text}")
    return 0


def _inspect(args: argparse.Namespace) -> int:
    """What a token says about who asked and who is acting. The signature is not printed, and nothing is verified."""
    token = (sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")).strip()
    header, claims, _, _ = split(token)
    chain = actors(claims)
    print(json.dumps({"header": header, "claims": claims}, indent=2, ensure_ascii=False))
    print(f"\nnot verified; it says: {describe(claims.get('sub'), chain)}")
    if not chain:
        print("no act claim: a tool cannot tell from this token that an agent was involved")
    return 0


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="aib", description="Does the tool still know who asked, and through which agents?")
    top.add_argument("--version", action="version", version=f"aib {__version__}")
    commands = top.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="run the checks against the in-process reference issuer")
    run.add_argument("--mode", choices=MODES, default="delegation", help="how the request is passed on (default: %(default)s)")
    run.add_argument("--hops", type=int, choices=range(1, len(AGENTS) + 1), default=2, help="agents in the chain (default: %(default)s)")
    run.add_argument("--fault", action="append", choices=FAULTS, default=[], metavar="NAME",
                     help="make the reference get one thing wrong (see `aib faults`); may be repeated")
    run.add_argument("--lifetime", type=seconds, default=300, help="seconds a token lives (default: %(default)s)")
    run.add_argument("--objective", type=seconds, default=5, help="seconds a revocation may take (default: %(default)s)")
    run.add_argument("--every", type=seconds, default=1, help="seconds between two attempts (default: %(default)s)")
    run.add_argument("--run-url", help="the CI run this came from")
    run.add_argument("-o", "--output", type=Path, help="write the result here as JSON")
    run.set_defaults(func=_run)

    rep = commands.add_parser("report", help="put results side by side as Markdown")
    rep.add_argument("results", nargs="+", type=Path)
    rep.add_argument("-o", "--output", type=Path)
    rep.set_defaults(func=_report)

    commands.add_parser("checks", help="list the five questions and their checks").set_defaults(func=_checks)
    commands.add_parser("faults", help="list what the reference can be made to get wrong").set_defaults(func=_faults)
    inspect = commands.add_parser("inspect", help="show whom a token names as user and agents, without verifying it")
    inspect.add_argument("file", nargs="?", default="-", help="a file holding the token (default: standard input)")
    inspect.set_defaults(func=_inspect)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except (results.ResultError, TokenError, ChainError, OSError, UnicodeDecodeError) as exc:
        print(f"aib: {exc}", file=sys.stderr)
        return 2
