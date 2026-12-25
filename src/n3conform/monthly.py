"""The monthly mainnet report: scan every deployed contract, write reports/NAME.md and .json, and diff them
against the newest earlier report (new, fixed, regressed, gone).

    python -m n3conform.monthly --dir reports --name 2027-01

Nothing is written when a node errors or the scan looks partial: the run exits 2 instead.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from typing import Any

from . import __version__
from .cli import EXIT_ERROR, EXIT_OK, scan_doc, scan_ids
from .conform import manifest_lookup
from .rpc import Rpc, RpcError

DNC = "DOES NOT CONFORM"
BLOCK = 200  # ids are scanned in blocks until a whole block is not deployed (mainnet gaps are 1-2 ids)
MIN_KEPT = 0.9  # fewer contracts than this share of the previous report means a node lost state: no report


def scan_all(rpc: Any, block: int = BLOCK) -> tuple[list[dict[str, Any]], int, int]:
    """Rows for ids 1..hi, missing count, and hi: the end of the first block with no deployed contract."""
    rows: list[dict[str, Any]] = []
    missing, hi = 0, 0
    lookup = manifest_lookup(rpc)
    while True:
        got, miss = scan_ids(rpc, list(range(hi + 1, hi + block + 1)), lookup=lookup)
        rows += got
        missing += miss
        hi += block
        if not got:
            return rows, missing, hi


def diff(prev: dict[str, Any], cur: dict[str, Any]) -> dict[str, list[tuple[Any, Any]]]:
    """(before, after) row pairs by contract id: new, fixed (did not conform, now does), regressed, gone."""
    old = {r["id"]: r for r in prev["contracts"]}
    now = {r["id"]: r for r in cur["contracts"]}
    out: dict[str, list[tuple[Any, Any]]] = {"new": [], "fixed": [], "regressed": [], "gone": []}
    for cid in sorted(old.keys() | now.keys()):
        a, b = old.get(cid), now.get(cid)
        if a is None:
            out["new"].append((a, b))
        elif b is None:
            out["gone"].append((a, b))
        elif a["verdict"] == DNC and b["verdict"] != DNC:
            out["fixed"].append((a, b))
        elif a["verdict"] != DNC and b["verdict"] == DNC:
            out["regressed"].append((a, b))
    return out


def summary(d: dict[str, list[Any]]) -> str:
    return ", ".join(f"{len(d[k])} {k}" for k in ("new", "fixed", "regressed", "gone"))


def previous(folder: str, name: str) -> str | None:
    """The newest report before `name` (names start with the date, so they sort by time)."""
    names = sorted(f[:-5] for f in os.listdir(folder) if f.endswith(".json") and f[:-5] < name)
    return names[-1] if names else None


def free_name(folder: str, base: str) -> str:
    """`base`, or base-2, base-3 ... when a report of that name exists: a report is never overwritten."""
    name, n = base, 1
    while os.path.exists(os.path.join(folder, name + ".json")) or os.path.exists(os.path.join(folder, name + ".md")):
        n += 1
        name = f"{base}-{n}"
    return name


def _cell(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def _codes(codes: list[str]) -> str:
    return ", ".join(f"`{c}`" for c in codes) or "-"


def _std(row: dict[str, Any]) -> str:
    return ", ".join(row["tokens"]) or "-"


def render(name: str, cur: dict[str, Any], prev_name: str | None, prev: dict[str, Any] | None) -> str:
    rows = cur["contracts"]
    v = cur["verdicts"]
    toks = [r for r in rows if r["tokens"]]
    tv = {k: sum(r["verdict"] == k for r in toks) for k in ("CONFORMS", "CONFORMS WITH WARNINGS", DNC)}
    out = [
        f"# Mainnet conformance report, {name}",
        "",
        f"Scan of Neo N3 mainnet contract ids {cur['ids']} at block ~{cur['height']:,}, made with {cur['tool']} "
        "(`python -m n3conform.monthly`, run by the [monthly-report workflow](../.github/workflows/monthly-report.yml)):",
        "",
        "```",
        f"n3-conform scan --ids {cur['ids']} --json > reports/{name}.json",
        "```",
        "",
        f"Raw results for every contract: [{name}.json]({name}.json). Re-run the command to check any line.",
        "",
        "## Totals",
        "",
        f"- {len(rows)} contracts checked; {cur['missing']} ids not found (destroyed or not yet deployed).",
        f"- CONFORMS {v.get('CONFORMS', 0)}, CONFORMS WITH WARNINGS {v.get('CONFORMS WITH WARNINGS', 0)}, "
        f"DOES NOT CONFORM {v.get(DNC, 0)}.",
        f"- Tokens (NEP-17 or NEP-11 by ABI): {len(toks)}. {tv[DNC]} have at least one hard failure, "
        f"{tv['CONFORMS WITH WARNINGS']} conform with warnings, {tv['CONFORMS']} pass clean.",
        "",
        "## Changes since the previous report",
        "",
    ]
    if prev is None:
        out += ["No earlier report: this one is the baseline.", ""]
    else:
        d = diff(prev, cur)
        pv = prev["verdicts"]
        out += [
            f"Against [{prev_name}]({prev_name}.md) ({len(prev['contracts'])} checked, {pv.get(DNC, 0)} did not "
            f"conform): **{summary(d)}**.",
            "",
        ]
        if prev.get("tool") != cur["tool"]:
            out += [f"{prev_name} was made with {prev.get('tool')}, this report with {cur['tool']}: a fixed or "
                    "regressed verdict can come from a changed check as well as a changed contract. The failure "
                    "codes before and after show which.", ""]
        sections = (
            ("new", "New contracts", ("verdict", "failures"),
             lambda a, b: (b["verdict"], _codes(b["fail"]))),
            ("fixed", "Fixed (did not conform, now conforms)", ("failures before", "verdict now"),
             lambda a, b: (_codes(a["fail"]), b["verdict"])),
            ("regressed", "Regressed (conformed, now does not)", ("verdict before", "failures now"),
             lambda a, b: (a["verdict"], _codes(b["fail"]))),
            ("gone", "Gone (destroyed)", ("verdict before", "failures before"),
             lambda a, b: (a["verdict"], _codes(a["fail"]))),
        )
        for key, title, cols, cells in sections:
            out += [f"### {title}: {len(d[key])}", ""]
            if not d[key]:
                out += ["None.", ""]
                continue
            out += [f"| id | name | standards | {cols[0]} | {cols[1]} |", "|---|---|---|---|---|"]
            for a, b in d[key]:
                r = b or a
                c1, c2 = cells(a, b)
                out.append(f"| {r['id']} | {_cell(r['name'])} | {_std(r)} | {c1} | {c2} |")
            out.append("")
    for title, key in (("Most common failures", "fail_codes"), ("Most common warnings", "warn_codes")):
        codes = sorted(cur[key].items(), key=lambda kv: (-kv[1], kv[0]))
        out += [f"## {title}", ""]
        if not codes:
            out += ["None.", ""]
            continue
        out += ["| code | contracts |", "|---|---|"] + [f"| `{c}` | {n} |" for c, n in codes] + [""]
        if key == "fail_codes":
            out += ["`n3-conform check ID --json` prints each finding of a contract with its code and what is wrong; "
                    "[README, \"What each finding means\"](../README.md#what-each-finding-means) explains the "
                    "levels.", ""]
    out += ["## Tokens that do not conform", "", "| id | name | standards | failures |", "|---|---|---|---|"]
    out += [f"| {r['id']} | {_cell(r['name'])} | {_std(r)} | {_codes(r['fail'])} |" for r in toks
            if r["verdict"] == DNC]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m n3conform.monthly", description=__doc__.split("\n\n")[0])
    p.add_argument("--dir", default="reports", help="report folder (default: reports)")
    p.add_argument("--name", help="report name; default today's UTC date, YYYY-MM-DD (-2, -3 if it exists)")
    p.add_argument("--rpc", action="append", help="RPC URL (repeat for failover); default the public mainnet nodes")
    p.add_argument("--timeout", type=float, default=30.0)
    args = p.parse_args(argv)
    rpc = Rpc.for_network("mainnet", args.rpc or [], timeout=args.timeout)
    os.makedirs(args.dir, exist_ok=True)
    name = free_name(args.dir, args.name or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"))
    prev_name = previous(args.dir, name)
    prev = None
    if prev_name:
        with open(os.path.join(args.dir, prev_name + ".json"), encoding="utf-8") as fh:
            prev = json.load(fh)
    try:
        height = rpc.call("getblockcount")
        rows, missing, hi = scan_all(rpc, BLOCK)
    except RpcError as exc:
        print(f"error: {exc} (no report written)", file=sys.stderr)
        return EXIT_ERROR
    if prev and len(rows) < MIN_KEPT * len(prev["contracts"]):
        print(f"error: {len(rows)} contracts found, {prev_name} had {len(prev['contracts'])}: the node looks "
              "partial (no report written)", file=sys.stderr)
        return EXIT_ERROR
    cur = {**scan_doc("mainnet", f"1-{hi}", rows, missing), "height": height}
    with open(os.path.join(args.dir, name + ".json"), "w", encoding="utf-8") as fh:
        json.dump(cur, fh, indent=2)
        fh.write("\n")
    with open(os.path.join(args.dir, name + ".md"), "w", encoding="utf-8") as fh:
        fh.write(render(name, json.loads(json.dumps(cur)), prev_name, prev))
    d = diff(prev, cur) if prev else None
    print(f"{os.path.join(args.dir, name)}.md: {len(rows)} checked, {cur['verdicts'].get(DNC, 0)} do not conform"
          + (f"; against {prev_name}: {summary(d)}" if d else "; baseline"))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
