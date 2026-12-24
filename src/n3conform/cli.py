"""Command line interface: n3-conform check | scan | diff."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from typing import Any

from . import __version__, diff
from .conform import Result, analyse_state, check_deployed, check_local, manifest_lookup, sort_key
from .codec import to_hash
from .nef import Nef, NefError
from .report import FAIL, INFO, PASS, WARN, counts, verdict
from .rpc import RecordingRpc, ReplayRpc, Rpc, RpcError

EXIT_OK, EXIT_FAIL, EXIT_ERROR = 0, 1, 2

AREAS = (
    ("standard", "Standards (manifest against the NEP interfaces)"),
    ("manifest", "Manifest"),
    ("nef", "NEF"),
    ("bytecode", "Bytecode (every path from each ABI method)"),
    ("probe", "Behaviour probes (simulated with invokefunction: nothing signed, nothing sent)"),
)


def _rpc(args: argparse.Namespace) -> Any:
    if getattr(args, "replay", None):
        return ReplayRpc.load(args.replay)
    inner = Rpc.for_network(args.network, args.rpc or [], timeout=args.timeout)
    return RecordingRpc(inner) if getattr(args, "record", None) else inner


def _save(rpc: Any, args: argparse.Namespace) -> None:
    if getattr(args, "record", None) and isinstance(rpc, RecordingRpc):
        rpc.save(args.record)


def render(res: Result, network: str, show_pass: bool = True) -> str:
    c = counts(res.findings)
    out = []
    where = f"{network}" + (f" at block {res.height:,}" if res.height is not None else "")
    title = f"{res.name}" + (f" (id {res.id})" if res.id is not None else "")
    out.append(f"{title}  {res.hash or '(local files)'}")
    std = ", ".join(res.declared) if res.declared else "nothing"
    meta = f"  {where} · compiled by {res.compiler or '?'} · declares {std}"
    if res.updatecounter is not None:
        meta += f" · update counter {res.updatecounter}"
    out.append(meta)
    out.append(f"  verdict: {verdict(res.findings)}  ({c[FAIL]} fail, {c[WARN]} warn, {c[INFO]} info, {c[PASS]} pass)")
    for area, label in AREAS:
        items = [f for f in res.findings if f.area == area and (show_pass or f.level != PASS)]
        if area != "probe":
            items.sort(key=sort_key)
        if not items:
            continue
        out.append("")
        out.append(label)
        for f in items:
            out.append(f"  {f.level:<4}  {f.message}")
    if res.calls:
        out.append("")
        out.append("Calls out (constant targets found in the code)")
        for line in res.calls[:25]:
            out.append(f"  {line}")
        if len(res.calls) > 25:
            out.append(f"  … {len(res.calls) - 25} more")
    if res.notes:
        out.append("")
        out.append("Notes")
        for n in res.notes:
            out.append(f"  - {n}")
    return "\n".join(out) + "\n"


def _exit(res_findings: list, strict: bool) -> int:
    c = counts(res_findings)
    if c[FAIL] or (strict and c[WARN]):
        return EXIT_FAIL
    return EXIT_OK


def cmd_check(args: argparse.Namespace) -> int:
    if args.nef or args.manifest:
        if not (args.nef and args.manifest):
            print("error: local mode needs both --nef and --manifest", file=sys.stderr)
            return EXIT_ERROR
        try:
            res = check_local(args.nef, args.manifest)
        except (OSError, NefError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        network = "local"
    else:
        if not args.contract:
            print("error: give a contract (hash, address, id or native name) or --nef/--manifest", file=sys.stderr)
            return EXIT_ERROR
        rpc = _rpc(args)
        try:
            res = check_deployed(rpc, args.contract, probe=not args.no_probe, holder=args.holder)
        except RpcError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        except (ValueError, NefError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        finally:
            _save(rpc, args)
        network = args.network if not args.rpc else "custom RPC"
    if args.json:
        json.dump({"tool": f"n3-conform {__version__}", "network": network, **res.to_json()}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(render(res, network, show_pass=not args.quiet))
    return _exit(res.findings, args.strict)


def _parse_ids(spec: str) -> list[int]:
    """'1-800', '5,50,300', '-11--1' (natives) -> ids."""
    ids: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.fullmatch(r"(-?\d+)(?:-(-?\d+))?", part)
        if not m:
            raise ValueError(part)
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) is not None else lo
        if hi < lo or hi - lo > 100000:
            raise ValueError(part)
        ids.extend(range(lo, hi + 1))
    return ids


def scan_ids(rpc: Any, ids: list[int], tokens: bool = False, probe: bool = False,
             lookup: Any = None) -> tuple[list[dict[str, Any]], int]:
    """One row per deployed contract among `ids`, and how many ids are not deployed. A node error raises RpcError."""
    rows: list[dict[str, Any]] = []
    missing = 0
    lookup = lookup or manifest_lookup(rpc)
    try:
        for start in range(0, len(ids), 40):
            chunk = ids[start : start + 40]
            states = rpc.batch([("getcontractstate", [i]) for i in chunk])
            for cid, st in zip(chunk, states):
                if isinstance(st, RpcError) and not st.unknown_contract:
                    raise st  # a node error is not "not found"
                if isinstance(st, RpcError):
                    missing += 1
                    continue
                if not isinstance(st, dict):  # nodes answer an id without a contract with an error, never with null
                    raise RpcError(f"getcontractstate {cid}: the node's answer holds no contract state")
                manifest = st["manifest"]
                nef = Nef.from_json(st["nef"])
                findings, toks, _calls = analyse_state(nef, manifest, lookup=lookup)
                if tokens and not toks:
                    continue
                skipped: list[str] = []
                if probe and toks:  # a node error stops the scan (exit 2), never a probe-less verdict
                    if sys.stderr.isatty():
                        done = start + chunk.index(cid) + 1
                        print(f"\rprobing id {cid} ({done}/{len(ids)})", end="", file=sys.stderr, flush=True)
                    res = check_deployed(rpc, str(cid), probe=True)
                    findings = res.findings
                    skipped = [n for n in res.notes if "probe" in n and "skipped" in n]
                rows.append({
                    "id": cid, "hash": st.get("hash"), "name": manifest.get("name"),
                    "compiler": nef.compiler, "supportedstandards": manifest.get("supportedstandards") or [],
                    "tokens": toks, "verdict": verdict(findings), "counts": counts(findings),
                    "fail": sorted({f.code for f in findings if f.level == FAIL}),
                    "warn": sorted({f.code for f in findings if f.level == WARN}),
                    "first_fail": next((f.message for f in sorted(findings, key=sort_key) if f.level == FAIL), None),
                    **({"probes_skipped": skipped} if skipped else {}),
                })
    finally:
        if probe and sys.stderr.isatty():
            print("\r\033[K", end="", file=sys.stderr)  # clear the progress line
    return rows, missing


def scan_doc(network: str, ids: str, rows: list[dict[str, Any]], missing: int) -> dict[str, Any]:
    """The `scan --json` document."""
    return {"tool": f"n3-conform {__version__}", "network": network, "ids": ids, "missing": missing,
            "contracts": rows, "verdicts": Counter(r["verdict"] for r in rows),
            "fail_codes": Counter(code for r in rows for code in r["fail"]),
            "warn_codes": Counter(code for r in rows for code in r["warn"])}


def cmd_scan(args: argparse.Namespace) -> int:
    """Manifest and bytecode checks (probes with --probe) over a range of contract ids, one line each plus totals."""
    rpc = _rpc(args)
    try:
        ids = _parse_ids(args.ids)
    except ValueError:
        print(f"error: bad --ids {args.ids!r} (use e.g. 1-800 or 5,50,300)", file=sys.stderr)
        return EXIT_ERROR
    try:
        rows, missing = scan_ids(rpc, ids, args.tokens, args.probe)
    except RpcError as exc:
        print(f"error: {exc}", file=sys.stderr)
        _save(rpc, args)
        return EXIT_ERROR
    _save(rpc, args)
    if args.json:
        json.dump(scan_doc(args.network, args.ids, rows, missing), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return EXIT_OK
    print(f"{'id':>5}  {'name':<28} {'standards':<16} {'verdict':<23} first failure")
    for r in rows:
        std = ",".join(r["tokens"]) or "-"
        ff = (r["first_fail"] or "")[:90]
        print(f"{r['id']:>5}  {str(r['name'])[:28]:<28} {std:<16} {r['verdict']:<23} {ff}".rstrip())
    print()
    print(scan_totals(rows, missing), end="")
    return EXIT_OK


def scan_totals(rows: list[dict[str, Any]], missing: int) -> str:
    """The totals under a scan (also rebuilt from a saved --json scan by the README test)."""
    total_fail = Counter(code for r in rows for code in r["fail"])
    total_warn = Counter(code for r in rows for code in r["warn"])
    verdicts = Counter(r["verdict"] for r in rows)
    out = [f"{len(rows)} contract(s) checked, {missing} id(s) not found (destroyed or not yet deployed)"]
    out += [f"  {v:<23} {verdicts.get(v, 0)}" for v in ("CONFORMS", "CONFORMS WITH WARNINGS", "DOES NOT CONFORM")]
    if total_fail:
        out.append("most common failures:")
        out += [f"  {n:>4}  {code}" for code, n in total_fail.most_common(8)]
    if total_warn:
        out.append("most common warnings:")
        out += [f"  {n:>4}  {code}" for code, n in total_warn.most_common(8)]
    unprobed = [str(r["id"]) for r in rows if r.get("probes_skipped")]
    if unprobed:
        out.append(f"{len(unprobed)} token(s) without transfer probes, no holder or token id was found (see `check ID`): "
                   + ", ".join(unprobed))
    return "\n".join(out) + "\n"


def cmd_diff(args: argparse.Namespace) -> int:
    """The same JSON-RPC requests to two nodes; each answer pair is same, NEP-23 variance or divergence."""
    try:
        doc = diff.load_cases(args.cases)
    except (OSError, ValueError) as exc:
        print(f"error: --cases: {exc}", file=sys.stderr)
        return EXIT_ERROR
    cases = doc["cases"]
    if args.only:
        want = [x.strip() for x in args.only.split(",") if x.strip()]
        cases = [c for c in cases if c.get("id") in want]
        if len(cases) != len(want):
            print(f"error: --only: no case {sorted(set(want) - {c.get('id') for c in cases})}", file=sys.stderr)
            return EXIT_ERROR
    if args.replay:
        with open(args.replay, encoding="utf-8") as fh:
            source: Any = diff.Replay(json.load(fh))
    elif args.a and args.b:
        tape = {"urls": {"a": args.a, "b": args.b}} if args.record else None
        source = diff.Live(args.a, args.b, timeout=args.timeout, tape=tape)
    else:
        print("error: give --a URL and --b URL (or --replay FILE)", file=sys.stderr)
        return EXIT_ERROR
    try:
        agents = {s: diff.version(source, s) for s in ("a", "b")}
        down = [s for s, v in agents.items() if v.startswith("(")]
        if down:
            print(f"error: no getversion answer from {' and '.join(down)}", file=sys.stderr)
            return EXIT_ERROR
        skipped = diff.off_network(source, cases)
        cases = [c for c in cases if c not in skipped]
        outcomes = diff.run(source, cases)
    except (KeyError, LookupError) as exc:
        print(f"error: {exc.args[0] if exc.args else exc}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        if args.record and isinstance(source, diff.Live):
            with open(args.record, "w", encoding="utf-8") as fh:
                json.dump(source.tape, fh, indent=0, sort_keys=True)
                fh.write("\n")
    urls = source.urls
    if args.json:
        json.dump({"tool": f"n3-conform {__version__}", "a": {"url": urls["a"], "useragent": agents["a"]},
                   "b": {"url": urls["b"], "useragent": agents["b"]}, "cases": [o.to_json() for o in outcomes],
                   "skipped": [c.get("id") or c["method"] for c in skipped]},
                  sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        head = [f"n3-conform {__version__} diff", f"  a: {urls['a']}  {agents['a']}", f"  b: {urls['b']}  {agents['b']}",
                f"  cases: {args.cases or 'built-in'} ({len(cases)})"]
        if skipped:
            ids = ", ".join(c.get("id") or c["method"] for c in skipped)
            head.append(f"  skipped, node a is on another network: {ids}")
        sys.stdout.write(diff.render(outcomes, head, show_same=not args.quiet))
    return EXIT_FAIL if any(o.cls == diff.DIVERGENCE for o in outcomes) else EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="n3-conform",
        description="Does a Neo N3 contract really conform to the NEP standards it claims? Manifest, bytecode and "
                    "live behaviour checks from public RPC; read-only.")
    p.add_argument("--version", action="version", version=f"n3-conform {__version__}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--network", default="mainnet", help="mainnet (default) or testnet")
    common.add_argument("--rpc", action="append", help="RPC URL (repeat for failover); overrides --network nodes")
    common.add_argument("--timeout", type=float, default=30.0)
    common.add_argument("--json", action="store_true", help="machine-readable output")
    common.add_argument("--record", metavar="FILE", help="save every RPC answer to FILE (for offline tests)")
    common.add_argument("--replay", metavar="FILE", help="answer RPC calls from a recorded FILE instead of the network")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", parents=[common], help="check one contract (deployed, or local .nef + manifest)")
    c.add_argument("contract", nargs="?", help="contract hash, its N… address, its id, or a native name (gas, neo)")
    c.add_argument("--nef", help="local .nef file (pre-deploy mode, with --manifest)")
    c.add_argument("--manifest", help="local .manifest.json file")
    c.add_argument("--holder", help="account to use for the simulated transfers (default: found in storage)")
    c.add_argument("--no-probe", action="store_true", help="skip the behaviour probes")
    c.add_argument("--strict", action="store_true", help="exit 1 on warnings too (for CI)")
    c.add_argument("--quiet", "-q", action="store_true", help="hide PASS lines")
    c.set_defaults(func=cmd_check)

    s = sub.add_parser("scan", parents=[common],
                       help="manifest and bytecode checks over a range of contract ids (--probe adds the probes)")
    s.add_argument("--ids", required=True, help="e.g. 1-800, or 5,50,300")
    s.add_argument("--tokens", action="store_true", help="only list NEP-17 / NEP-11 tokens")
    s.add_argument("--probe", action="store_true", help="also run the behaviour probes on tokens (slower)")
    s.set_defaults(func=cmd_scan)

    d = sub.add_parser("diff", help="send the same JSON-RPC requests to two nodes and compare the answers (NEP-23)")
    d.add_argument("--a", metavar="URL", help="first node's RPC URL")
    d.add_argument("--b", metavar="URL", help="second node's RPC URL")
    d.add_argument("--cases", metavar="FILE", help="JSON case file (default: the built-in diff_cases.json)")
    d.add_argument("--only", metavar="IDS", help="run only these case ids, e.g. A1,B,D1")
    d.add_argument("--timeout", type=float, default=30.0)
    d.add_argument("--json", action="store_true", help="machine-readable output")
    d.add_argument("--quiet", "-q", action="store_true", help="hide requests both nodes answer the same")
    d.add_argument("--record", metavar="FILE", help="save every answer to FILE (for offline tests)")
    d.add_argument("--replay", metavar="FILE", help="answer from a recorded FILE instead of the network")
    d.set_defaults(func=cmd_diff)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return EXIT_ERROR


__all__ = ["main", "to_hash"]
