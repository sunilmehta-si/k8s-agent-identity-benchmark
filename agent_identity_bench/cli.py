"""The `aib` command."""
from __future__ import annotations

import argparse
import json
import math
import os
import signal
import sys
from datetime import date
from pathlib import Path

from . import __version__, gateway, keycloak, mcp_checks, report, results, versions, withdrawal
from .chain import ChainError, actors, describe
from .checks import CHECKS, QUESTIONS, Check, Context, run_all
from .clock import RealClock
from .jose import TokenError, split
from .reference import FAULTS, ReferenceSystem
from .mcp_server import McpToolServer
from .server import remote_tool
from .system import AGENTS, MODES, OTHER_TOOL, TOOL, SystemFailure


VALIDATIONS = ("introspection", "offline")
TRUSTING = "none"                                   # a tool behind a gateway, taking what comes through it without a token


def seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(f"{text!r} is not a positive number of seconds")
    return value


def component(text: str) -> tuple[str, str]:
    name, _, version = text.partition("=")
    if not name or not version:
        raise argparse.ArgumentTypeError(f"{text!r} is not NAME=RELEASE")
    return name, version


def _run(args: argparse.Namespace) -> int:
    system = ReferenceSystem(args.mode, args.fault, args.lifetime)
    ctx = Context(system, args.hops, args.objective, args.every)
    started = system.clock.now()
    result = results.build(ctx, run_all(ctx), name="reference", components=system.components(),
                           validation=system.validation, faults=args.fault, run_url=args.run_url, started=started)
    _finish(result, args.output)
    return 0


def _secrets(path: Path) -> dict[str, str]:
    """The run's secrets, from a file so that none is on a command line, where every process could read it."""
    try:
        found = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise results.ResultError(f"{path}: not JSON") from exc
    if not isinstance(found, dict) or not set(keycloak.new_secrets()) <= set(found):
        raise results.ResultError(f"{path}: not a file written by `aib secrets`")
    return found


def _admin(args: argparse.Namespace) -> keycloak.Admin:
    password = os.environ.get("AIB_ADMIN_PASSWORD")
    if not password:
        raise results.ResultError("AIB_ADMIN_PASSWORD is not set")
    return keycloak.Admin(args.url, args.admin, password, RealClock())


def _keycloak_secrets(args: argparse.Namespace) -> int:
    print(json.dumps(keycloak.new_secrets(), indent=2))
    return 0


def _keycloak_setup(args: argparse.Namespace) -> int:
    keycloak.set_up(_admin(args), _secrets(args.secrets), int(args.lifetime), args.downscope)
    print(f"realm {keycloak.REALM} is ready at {args.url}")
    return 0


def _keycloak_context(args: argparse.Namespace) -> Context:
    admin = _admin(args)
    system = keycloak.KeycloakSystem(args.url, {TOOL: args.records.rstrip("/"), OTHER_TOOL: args.billing.rstrip("/")},
                                     _secrets(args.secrets), admin, mode=args.mode, lifetime=int(args.lifetime),
                                     sender_constrained=not args.bearer, downscoped=admin.is_downscoped())
    return Context(system, args.hops, args.objective, args.every)


def _about(args: argparse.Namespace, ctx: Context) -> dict:
    return {"name": args.name, "validation": args.validation, "tokens": "bearer" if args.bearer else "bound", "run_url": args.run_url,
            "realm": "downscoped" if ctx.system.downscoped else None, "started": ctx.system.clock.now()}


def _keycloak_withdraw(args: argparse.Namespace) -> int:
    ctx = _keycloak_context(args)
    about = _about(args, ctx)
    result = results.build_withdrawals(ctx, withdrawal.try_all(ctx, args.way), components=dict(args.component), **about)
    if str(args.output) == "-":
        print(results.dump(result), end="")
    else:
        if args.output:
            results.save(result, args.output)
        print(report.markdown([result]), end="")
    return 1 if any(found["outcome"] == "error" for found in result["ways"].values()) else 0


def _keycloak_run(args: argparse.Namespace) -> int:
    ctx = _keycloak_context(args)
    about = _about(args, ctx)
    result = results.build(ctx, run_all(ctx), components=dict(args.component) | {"revocation": "the user's session is deleted"}, **about)
    _finish(result, args.output)
    # A failed check is a finding. A run in which a check got no usable answer is not one to keep.
    return 1 if any(f["outcome"] == "error" for f in result["checks"].values()) else 0


def _versions(args: argparse.Namespace) -> int:
    pins = versions.read_pins()
    listed = versions.node_image_listed(pins)
    text = versions.markdown(versions.report(pins), listed, date.today())
    if args.output:
        args.output.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0 if listed else 1


def _behind_a_gateway(args: argparse.Namespace) -> keycloak.KeycloakSystem:
    """No token here is bound to a key: a gateway cannot hand on a proof of one, and MCP clients make none."""
    admin = _admin(args)
    return keycloak.KeycloakSystem(args.url, {TOOL: args.records.rstrip("/")}, _secrets(args.secrets), admin, mode="delegation",
                                   lifetime=int(args.lifetime), sender_constrained=False, downscoped=admin.is_downscoped())


def _keycloak_mcp(args: argparse.Namespace) -> int:
    ctx = mcp_checks.Front(_behind_a_gateway(args), 1, args.objective, args.every, url=args.endpoint, hands_on=args.hands_on)
    about = _about(args, ctx)
    result = results.build_mcp(ctx, mcp_checks.run_all(ctx), components=dict(args.component), **about)
    _finish(result, args.output, mcp_checks.CHECKS)
    return 1 if any(f["outcome"] == "error" for f in result["checks"].values()) else 0


def _keycloak_gateway(args: argparse.Namespace) -> int:
    ctx = gateway.Behind(_behind_a_gateway(args), 1, args.objective, args.every, gateway=args.gateway.rstrip("/"))
    about = _about(args, ctx)
    result = results.build_gateway(ctx, gateway.run_all(ctx), cache=args.cache, components=dict(args.component), **about)
    _finish(result, args.output, gateway.CHECKS)
    return 1 if any(f["outcome"] == "error" for f in result["checks"].values()) else 0


def _tool(args: argparse.Namespace) -> int:
    realm = f"{args.url.rstrip('/')}/realms/{keycloak.REALM}"
    secret = None
    if args.validation == "introspection" and not (secret := os.environ.get("AIB_TOOL_SECRET")):
        raise results.ResultError("AIB_TOOL_SECRET is not set, and introspection needs it")
    endpoint = f"{realm}/protocol/openid-connect"
    tool = remote_tool(args.name, realm, f"{endpoint}/certs", f"{endpoint}/token/introspect" if secret else None, secret,
                       base_url=args.base_url, trusting=args.validation == TRUSTING)
    server = McpToolServer((args.listen, args.port), tool)
    # As a container's first process it gets no default handling of SIGTERM, and a pod would take 30 s to go.
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(f"{args.name} listens on {args.listen}:{server.server_address[1]}, {args.validation}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _finish(result: dict, output: Path | None, asked: list[Check] = CHECKS) -> None:
    """The file if one was asked for, and a summary a person can read; with `-`, the JSON alone."""
    if str(output) == "-":                          # a cluster Job has only its log to hand a result over in
        print(results.dump(result), end="")
        return
    if output:
        results.save(result, output)
    if result["evidence"] == "reference":
        print(results.REFERENCE_NOTE)
    for question, text in QUESTIONS.items():
        print(f"\n{text}")
        for item in asked:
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


def _compare(args: argparse.Namespace) -> int:
    """Kind by kind, for what a workflow hands over holds several side by side. Withdrawals are times and not checks."""
    before, after = ([results.load(path) for path in sorted(side.glob("*.json"))] for side in (args.before, args.after))
    of = lambda side, kind: [result for result in side if results.kind(result) == kind]
    present = [{results.kind(result) for result in side} for side in (before, after)]
    shared = [kind for kind in results.ASKED if all(kind in kinds for kinds in present)]
    if not shared:
        raise results.ResultError("the two sides have no checks in common")
    if left_out := sorted(set().union(*present) - set(shared)):
        print(f"not compared: {', '.join(left_out)}", file=sys.stderr)
    for kind in shared:
        print((f"## {kind}\n\n" if len(shared) > 1 else "") + report.comparison(of(before, kind), of(after, kind)), end="" if kind == shared[-1] else "\n")
    return 0


def _checks(args: argparse.Namespace) -> int:
    for question, text in QUESTIONS.items():
        print(text)
        for item in results.ASKED[args.of]:
            if item.question == question:
                print(f"  {item.id:<26} {item.title}")
    return 0


def _faults(_args: argparse.Namespace) -> int:
    for name, text in FAULTS.items():
        print(f"{name:<26} {text}")
    return 0


def _withdrawals(_args: argparse.Namespace) -> int:
    for name, text in withdrawal.WAYS.items():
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

    def add_run_options(run: argparse.ArgumentParser) -> None:
        run.add_argument("--mode", choices=MODES, default="delegation", help="how the request is passed on (default: %(default)s)")
        run.add_argument("--hops", type=int, choices=range(1, len(AGENTS) + 1), default=2,
                         help="agents in the chain (default: %(default)s)")
        add_timing_options(run)

    def add_timing_options(run: argparse.ArgumentParser) -> None:
        run.add_argument("--objective", type=seconds, default=5, help="seconds a revocation may take (default: %(default)s)")
        run.add_argument("--every", type=seconds, default=1, help="seconds between two attempts (default: %(default)s)")
        run.add_argument("--run-url", help="the CI run this came from")
        run.add_argument("-o", "--output", type=Path, help="write the result here as JSON; - for standard output")

    run = commands.add_parser("run", help="run the checks against the in-process reference issuer")
    add_run_options(run)
    run.add_argument("--fault", action="append", choices=FAULTS, default=[], metavar="NAME",
                     help="make the reference get one thing wrong (see `aib faults`); may be repeated")
    run.add_argument("--lifetime", type=seconds, default=300, help="seconds a token lives (default: %(default)s)")
    run.set_defaults(func=_run)

    kc = commands.add_parser("keycloak", help="run the checks against a Keycloak made for this and nothing else")
    steps = kc.add_subparsers(dest="step", required=True)
    steps.add_parser("secrets", help="print random secrets for one run").set_defaults(func=_keycloak_secrets)
    setup, measure = steps.add_parser("setup", help="create the realm"), steps.add_parser("run", help="run the checks")
    withdraw = steps.add_parser("withdraw", help="withdraw a request in every way there is, and time what goes on working")
    through = steps.add_parser("gateway", help="ask a gateway that makes the exchange itself")
    front = steps.add_parser("mcp", help="ask a gateway in front of an MCP server")
    for step in (setup, measure, withdraw, through, front):
        step.add_argument("--url", required=True, help="Keycloak's address, the same for everything that talks to it")
        step.add_argument("--admin", default="admin", help="administrator; the password is read from AIB_ADMIN_PASSWORD")
        step.add_argument("--secrets", type=Path, required=True, help="the file `aib keycloak secrets` printed")
    for step in (setup, measure, withdraw, through, front):
        step.add_argument("--lifetime", type=seconds, default=120, help="seconds a token lives (default: %(default)s)")
    setup.add_argument("--downscope", action="store_true", help="have the realm refuse an exchange for more than the subject token has")
    setup.set_defaults(func=_keycloak_setup)
    through.add_argument("--gateway", required=True, help="the gateway's address")
    through.add_argument("--cache", choices=results.CACHE, required=True, help="whether the gateway was told to remember exchanged tokens")
    through.set_defaults(func=_keycloak_gateway, bearer=True)
    front.add_argument("--endpoint", required=True, help="the address of the MCP endpoint at the gateway")
    front.add_argument("--hands-on", choices=mcp_checks.HANDS_ON, required=True, help="what the gateway was told to give the server behind it")
    front.set_defaults(func=_keycloak_mcp, bearer=True)
    for step in (through, front):
        step.add_argument("--records", required=True, help="address of the records tool behind it")
        add_timing_options(step)
    for step in (measure, withdraw):
        add_run_options(step)
        step.add_argument("--records", required=True, help="address of the records tool")
        step.add_argument("--billing", required=True, help="address of the billing tool")
        step.add_argument("--bearer", action="store_true", help="ask for plain bearer tokens, not ones bound to the agent's key")
    for step in (measure, withdraw, through, front):
        step.add_argument("--validation", choices=(*VALIDATIONS, TRUSTING) if step is front else VALIDATIONS, required=True,
                          help="how the tools were started")
        step.add_argument("--name", default="keycloak")
        step.add_argument("--component", type=component, action="append", required=True, metavar="NAME=RELEASE",
                          help="what ran, for the result; may be repeated")
    measure.set_defaults(func=_keycloak_run)
    withdraw.add_argument("--way", action="append", choices=withdrawal.WAYS, metavar="WAY",
                          help="only this way (see `aib withdrawals`); may be repeated (default: all of them)")
    withdraw.set_defaults(func=_keycloak_withdraw)

    tool = commands.add_parser("tool", help="serve one tool over HTTP")
    tool.add_argument("name", choices=(TOOL, OTHER_TOOL))
    tool.add_argument("--url", required=True, help="Keycloak's address")
    tool.add_argument("--base-url", required=True, help="the tool's own address as callers use it: proofs name it")
    tool.add_argument("--validation", choices=(*VALIDATIONS, TRUSTING), default="introspection",
                      help="ask the issuer about each token, trust its signature and expiry, or take MCP calls without one "
                           "(default: %(default)s)")
    tool.add_argument("--listen", default="127.0.0.1")
    tool.add_argument("--port", type=int, default=8080)
    tool.set_defaults(func=_tool)

    rep = commands.add_parser("report", help="put results side by side as Markdown")
    rep.add_argument("results", nargs="+", type=Path)
    rep.add_argument("-o", "--output", type=Path)
    rep.set_defaults(func=_report)

    compare = commands.add_parser("compare", help="list the checks that came out differently in two directories of results")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    compare.set_defaults(func=_compare)

    listed = commands.add_parser("checks", help="list the five questions and their checks")
    listed.add_argument("--of", choices=results.ASKED, default=results.CHECKS_KIND, help="which set of them (default: %(default)s)")
    listed.set_defaults(func=_checks)
    commands.add_parser("faults", help="list what the reference can be made to get wrong").set_defaults(func=_faults)
    commands.add_parser("withdrawals", help="list the ways a request can be withdrawn").set_defaults(func=_withdrawals)
    inspect = commands.add_parser("inspect", help="show whom a token names as user and agents, without verifying it")
    inspect.add_argument("file", nargs="?", default="-", help="a file holding the token (default: standard input)")
    inspect.set_defaults(func=_inspect)
    ver = commands.add_parser("versions", help="compare the pinned releases with upstream's (reads api.github.com)")
    ver.add_argument("-o", "--output", type=Path)
    ver.set_defaults(func=_versions)
    return top


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except (results.ResultError, TokenError, ChainError, SystemFailure, versions.VersionsError, OSError, UnicodeDecodeError) as exc:
        print(f"aib: {exc}", file=sys.stderr)
        return 2
