"""Command-line interface for sigtrace.

Subcommands::

    sigtrace analyze CAP [CAP ...]   classify fields across captures
    sigtrace redact HAR              strip secrets from a HAR for sharing
    sigtrace codegen CAP [CAP ...]   write a Python replay script
    sigtrace lab serve               run the loopback practice lab
    sigtrace lab capture             drive the lab, write a HAR
    sigtrace vm PROGRAM.json         disassemble/run a bytecode signer
    sigtrace bench                   measure recovery rate on the lab

Exit codes: 0 ok, 1 gate failed, 2 usage error, 130 interrupted.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile

from . import __version__
from .classify import analyse_endpoint, group_by_endpoint
from .har import HarError, load_captures
from .model import FieldKind

EXIT_OK = 0
EXIT_GATE = 1
EXIT_USAGE = 2
EXIT_INTERRUPT = 130


def _err(msg: str) -> None:
    print(f"sigtrace: {msg}", file=sys.stderr)


def _write_output(path: str, text: str) -> None:
    """Write text to ``path``; ``-`` means stdout. Files are written atomically."""
    if path == "-":
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        return
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a port number: {value!r}") from None
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 0 and 65535")
    return port


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not an integer") from None
    if n <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return n


def _load_all(paths: list[str], max_bytes: int) -> tuple[list, list[str]]:
    captures = []
    warnings = []
    for path in paths:
        caps, warns = load_captures(path, max_bytes=max_bytes)
        captures.extend(caps)
        warnings.extend(warns)
    return captures, warnings


def _analyse(paths, *, show_raw, max_ops, wordlist, max_bytes):
    captures, warnings = _load_all(paths, max_bytes)
    for w in warnings:
        _err(w)
    if not captures:
        raise HarError("no requests found in the given files")
    groups = group_by_endpoint(captures)
    analyses = []
    for _, caps in sorted(groups.items()):
        analyses.append(analyse_endpoint(caps, show_raw=show_raw, max_ops=max_ops, wordlist=wordlist))
    return analyses


def cmd_analyze(args: argparse.Namespace) -> int:
    from . import report
    from .reports import html as html_report

    wordlist = _read_wordlist(args.wordlist) if args.wordlist else None
    analyses = _analyse(
        args.captures,
        show_raw=args.raw,
        max_ops=args.max_ops,
        wordlist=wordlist,
        max_bytes=args.max_bytes,
    )
    if args.json:
        _write_output(args.json, report.to_json(analyses))
    if args.html:
        _write_output(args.html, html_report.render(analyses))
    if not args.json or args.json != "-":
        print(report.summary_line(analyses))
        for a in analyses:
            print()
            print(report.to_terminal(a))
    # Optional gate: fail if a changing field has no explanation.
    if args.fail_on_unknown:
        for a in analyses:
            for f in a.fields:
                if f.kind is FieldKind.UNKNOWN and "no construction" in f.detail:
                    return EXIT_GATE
    return EXIT_OK


def _read_wordlist(path: str) -> list[str]:
    with open(path, encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip()]


def cmd_redact(args: argparse.Namespace) -> int:
    from .redact import redact_har

    if os.path.isdir(args.har):
        _err(f"{args.har}: is a directory")
        return EXIT_USAGE
    try:
        with open(args.har, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        _err(f"{args.har}: {exc}")
        return EXIT_USAGE
    if not isinstance(data, dict) or "log" not in data:
        _err(f"{args.har}: not a HAR file")
        return EXIT_USAGE
    count = redact_har(data)
    _write_output(args.out, json.dumps(data, indent=2))
    _err(f"redacted {count} value(s)")
    return EXIT_OK


def cmd_codegen(args: argparse.Namespace) -> int:
    from . import codegen

    wordlist = _read_wordlist(args.wordlist) if args.wordlist else None
    captures, warnings = _load_all(args.captures, args.max_bytes)
    for w in warnings:
        _err(w)
    if not captures:
        _err("no requests found")
        return EXIT_USAGE
    groups = group_by_endpoint(captures)
    key, caps = sorted(groups.items())[0]
    if len(groups) > 1:
        _err(f"{len(groups)} endpoints found; generating for {key[0]} {key[2]}")
    analysis = analyse_endpoint(caps, show_raw=True, max_ops=args.max_ops, wordlist=wordlist)
    script = codegen.generate(analysis, caps[0], base_url=args.base_url)
    _write_output(args.out, script)
    return EXIT_OK


def cmd_lab_serve(args: argparse.Namespace) -> int:
    from .lab import LabConfig, make_server

    cfg = LabConfig.random_for(args.tier, args.seed)
    server = make_server(cfg, args.port)
    host, port = server.server_address[:2]
    print(f"sigtrace lab ({args.tier}) on http://{host}:{port}  (seed {args.seed}, Ctrl-C to stop)")
    print(f"  POST /api/v1/search with {args.tier} signatures; GET /session, /nonce")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return EXIT_INTERRUPT
    finally:
        server.server_close()
    return EXIT_OK


def cmd_lab_capture(args: argparse.Namespace) -> int:
    from .lab import LabConfig, make_har

    cfg = LabConfig.random_for(args.tier, args.seed)
    har = make_har(cfg, args.count, seed=args.seed)
    _write_output(args.out, json.dumps(har, indent=2))
    if args.out != "-":
        _err(f"wrote {args.count} {args.tier} captures to {args.out}")
    return EXIT_OK


def cmd_vm(args: argparse.Namespace) -> int:
    from .vm import VMError, disassemble, emulate, load_program

    try:
        with open(args.program, encoding="utf-8") as fh:
            data = json.load(fh)
        program = load_program(data)
    except (OSError, json.JSONDecodeError, VMError) as exc:
        _err(f"{args.program}: {exc}")
        return EXIT_USAGE
    print(disassemble(program))
    if args.input:
        inputs = {}
        for item in args.input:
            if "=" not in item:
                _err(f"input must be name=value: {item!r}")
                return EXIT_USAGE
            name, val = item.split("=", 1)
            inputs[name] = val
        try:
            result = emulate(program, inputs)
        except VMError as exc:
            _err(f"run failed: {exc}")
            return EXIT_GATE
        shown = result.decode("latin-1") if isinstance(result, bytes) else result
        print(f"\nresult: {shown}")
    return EXIT_OK


def cmd_bench(args: argparse.Namespace) -> int:
    from .bench import run_bench

    report = run_bench(tiers=args.tiers, configs=args.configs, captures=args.captures, max_ops=args.max_ops)
    print(json.dumps(report, indent=2) if args.json else _format_bench(report))
    return EXIT_OK


def _format_bench(report: dict) -> str:
    lines = [f"sigtrace bench: {report['configs']} configs x {report['captures']} captures per tier"]
    lines.append(f"{'tier':<10} {'classify_acc':>12} {'recovered':>10} {'replay_ok':>10} {'false_deriv':>12}")
    for tier, r in report["tiers"].items():
        lines.append(
            f"{tier:<10} {r['classify_accuracy']:>11.1%} {r['recovered']:>9.1%} "
            f"{r['replay_ok']:>9.1%} {r['false_derivation']:>11.1%}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sigtrace", description="Analyse how a request signature is built.")
    p.add_argument("--version", action="version", version=f"sigtrace {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def add_common(sp):
        sp.add_argument(
            "--max-ops", type=_positive_int, default=400_000, help="derivation search budget (recipes tried)"
        )
        sp.add_argument(
            "--max-bytes", type=_positive_int, default=512 * 1024 * 1024, help="per-file size cap"
        )
        sp.add_argument("--wordlist", help="file of extra HMAC key candidates, one per line")

    a = sub.add_parser("analyze", help="classify fields across captures")
    a.add_argument("captures", nargs="+", help="HAR or mitmproxy JSON files (each file = one session)")
    a.add_argument("--json", metavar="PATH", help="write JSON report ('-' for stdout)")
    a.add_argument("--html", metavar="PATH", help="write HTML report")
    a.add_argument("--raw", action="store_true", help="show secret values unredacted")
    a.add_argument(
        "--fail-on-unknown", action="store_true", help="exit 1 if a changing field has no explanation"
    )
    add_common(a)
    a.set_defaults(func=cmd_analyze)

    r = sub.add_parser("redact", help="strip secrets from a HAR")
    r.add_argument("har", help="HAR file to redact")
    r.add_argument("--out", default="-", help="output path ('-' for stdout)")
    r.set_defaults(func=cmd_redact)

    c = sub.add_parser("codegen", help="write a Python replay script")
    c.add_argument("captures", nargs="+", help="HAR or mitmproxy JSON files")
    c.add_argument("--out", default="-", help="output path ('-' for stdout)")
    c.add_argument(
        "--base-url",
        default="https://CHANGE-ME.example",
        help="base URL to put in the script (your authorised target)",
    )
    add_common(c)
    c.set_defaults(func=cmd_codegen)

    lab = sub.add_parser("lab", help="the practice lab")
    labsub = lab.add_subparsers(dest="labcommand", required=True)
    ls = labsub.add_parser("serve", help="run the loopback lab server")
    ls.add_argument("--tier", choices=list(_tiers()), default="t1-b64")
    ls.add_argument("--port", type=_port, default=0, help="port (0 = pick a free one)")
    ls.add_argument("--seed", type=int, default=1)
    ls.set_defaults(func=cmd_lab_serve)
    lc = labsub.add_parser("capture", help="drive the lab and write a HAR")
    lc.add_argument("--tier", choices=list(_tiers()), default="t1-b64")
    lc.add_argument("--count", type=_positive_int, default=8, help="how many captures")
    lc.add_argument("--seed", type=int, default=1)
    lc.add_argument("--out", default="-", help="output HAR path ('-' for stdout)")
    lc.set_defaults(func=cmd_lab_capture)

    v = sub.add_parser("vm", help="disassemble and run a bytecode signer")
    v.add_argument("program", help="JSON program file")
    v.add_argument("--input", action="append", metavar="NAME=VALUE", help="input value (repeatable)")
    v.set_defaults(func=cmd_vm)

    b = sub.add_parser("bench", help="measure recovery rate on the lab")
    b.add_argument("--tiers", nargs="+", default=list(_tiers()))
    b.add_argument("--configs", type=_positive_int, default=20, help="random configs per tier")
    b.add_argument("--captures", type=_positive_int, default=8, help="captures per config")
    b.add_argument("--max-ops", type=_positive_int, default=400_000)
    b.add_argument("--json", action="store_true")
    b.set_defaults(func=cmd_bench)
    return p


def _tiers():
    from .lab import TIERS

    return TIERS


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except HarError as exc:
        _err(str(exc))
        return EXIT_USAGE
    except BrokenPipeError:
        return EXIT_OK
    except KeyboardInterrupt:
        return EXIT_INTERRUPT


if __name__ == "__main__":
    sys.exit(main())
