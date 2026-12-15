"""Differential RPC: send the same JSON-RPC requests to two nodes and compare the answers against NEP-23.

Each request (a "case") gets one class:
  same       both nodes return an equal result, or an error with the same code;
  variance   different error codes that NEP-23 allows for that method (or that the case lists in "allow");
  divergence anything else: a result against an error, different results, a non-JSON-RPC answer (HTTP 502),
             an error code outside NEP-23, or an answer the case's "expect" rules out.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

from .rpc import USER_AGENT, _key

SAME, VARIANCE, DIVERGENCE = "same", "variance", "divergence"
CASES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "diff_cases.json")

JSONRPC_CODES = {-32700, -32600, -32601, -32602, -32603}
# NEP-23 (neo-project/proposals nep-23.mediawiki): every code it defines, and its informative per-method table.
NEP23_CODES = {
    -101, -102, -103, -104, -105, -106, -107, -108, -109,
    -300, -301, -302, -303, -304,
    *range(-513, -499),
    *range(-608, -599),
}
NEP23_METHODS = {
    "calculatenetworkfee": {-508, -512}, "dumpprivkey": {-302}, "findstates": {-102, -606},
    "getapplicationlog": {-105}, "getblock": {-101, -109}, "getblockhash": {-109}, "getblockheader": {-101, -109},
    "getcontractstate": {-102}, "getnep11properties": {-608}, "getnewaddress": {-302},
    "getproof": {-102, -104, -606}, "getrawtransaction": {-103}, "getstate": {-102, -606},
    "getstateroot": {-106}, "getstorage": {-102, -104}, "gettransactionheight": {-103},
    "getwalletbalance": {-302}, "getwalletunclaimedgas": {-302}, "invokecontractverify": {-102, -512},
    "importprivkey": {-302}, "listaddress": {-302}, "openwallet": {-302, -303, -304},
    "sendfrom": {-300, -301, -302}, "sendmany": {-300, -301, -302}, "sendtoaddress": {-300, -301, -302},
    "sendrawtransaction": set(range(-511, -499)), "submitblock": set(range(-511, -499)),
    "submitoracleresponse": {-508, -602, -603, -604, -605}, "terminatesession": {-107, -601},
    "traverseiterator": {-107, -108, -601}, "verifyproof": {-606, -607},
}


def code_problem(code: Any) -> str | None:
    """Why an error code breaks NEP-23's code rules, or None if it is allowed."""
    if not isinstance(code, int) or isinstance(code, bool):
        return f"code {code!r} is not an integer"
    if code in JSONRPC_CODES or code in NEP23_CODES or -32099 <= code <= -32000:
        return None
    if -15000 <= code <= -10000:
        return None  # experimental, implementation-defined
    if not -65536 <= code <= -1:
        return "outside NEP-23's -1..-65536"
    return "not defined by NEP-23 or JSON-RPC (reserved)"


def table_codes(method: str) -> set[int]:
    """Codes NEP-23 lists for `method`, plus -600, which it allows for any call."""
    return NEP23_METHODS.get(method, set()) | {-600}


# -- transport ---------------------------------------------------------------

def post(url: str, method: str, params: list[Any], timeout: float = 30.0) -> dict[str, Any]:
    """One JSON-RPC call, kept raw: {"http": status, "body": JSON} or {"http": status, "text": ...} or {"fail": ...}."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        with exc:
            status, raw = exc.code, exc.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError, OSError) as exc:
        return {"fail": str(getattr(exc, "reason", exc))}
    try:
        return {"http": status, "body": json.loads(raw)}
    except ValueError:
        return {"http": status, "text": raw[:200].decode("utf-8", "replace")}


class Live:
    """Both nodes over the network; with `tape` set, every answer is also recorded for offline replay."""

    def __init__(self, a: str, b: str, timeout: float = 30.0, tape: dict[str, Any] | None = None):
        self.urls = {"a": a, "b": b}
        self.timeout = timeout
        self.tape = tape

    def ask(self, side: str, method: str, params: list[Any]) -> dict[str, Any]:
        reply = post(self.urls[side], method, params, self.timeout)
        if self.tape is not None:
            self.tape.setdefault(side, {})[_key(method, params)] = reply
        return reply


class Replay:
    """Answers from a tape saved by `diff --record`."""

    def __init__(self, tape: dict[str, Any]):
        self.tape = tape
        self.urls = tape.get("urls", {"a": "a", "b": "b"})

    def ask(self, side: str, method: str, params: list[Any]) -> dict[str, Any]:
        key = _key(method, params)
        if key not in self.tape.get(side, {}):
            raise KeyError(f"not in fixture ({side}): {key[:160]}")
        return self.tape[side][key]


# -- one answer --------------------------------------------------------------

@dataclass
class Answer:
    kind: str  # "result", "error" or "broken" (no JSON-RPC answer: HTTP error page, timeout, bad JSON)
    result: Any = None
    code: Any = None
    message: str = ""
    problems: list[str] = field(default_factory=list)

    def summary(self) -> str:
        if self.kind == "error":
            msg = self.message if len(self.message) <= 70 else self.message[:69] + "…"
            return f"error {self.code} {json.dumps(msg, ensure_ascii=False)}"
        if self.kind == "broken":
            return self.message
        return "result " + short(self.result, 110)


def compact(value: Any, top: bool = True) -> Any:
    """Long strings cut to 16 characters and long lists replaced by their length, to fit one line."""
    if isinstance(value, str) and len(value) > 20:
        return value[:16] + "…"
    if isinstance(value, list) and (len(value) > 3 or not top):
        return f"<{len(value)} items>"
    if isinstance(value, list):
        return [compact(v, False) for v in value]
    if isinstance(value, dict):
        return {k: compact(v, False) for k, v in value.items()}
    return value


def short(value: Any, width: int = 90) -> str:
    dump = lambda v: json.dumps(v, separators=(",", ":"), ensure_ascii=False)
    text = dump(value)
    if len(text) > width:
        text = dump(compact(value)).replace('"<', "<").replace('>"', ">")
    return text if len(text) <= width else text[: width - 1] + "…"


def read(reply: dict[str, Any]) -> Answer:
    """Turn a raw reply into an Answer and list what breaks JSON-RPC or NEP-23 in it."""
    if "fail" in reply:
        return Answer("broken", message=f"no answer: {reply['fail']}"[:120])
    body = reply.get("body")
    if not isinstance(body, dict) or ("result" in body) == ("error" in body):
        what = f"HTTP {reply.get('http')}"
        if "text" in reply:
            title = re.search(r"<title>([^<]*)</title>", reply["text"], re.I)
            text = title.group(1).strip() if title else " ".join(re.sub(r"<[^>]+>", " ", reply["text"]).split())
            what += f", not JSON ({text[:60]})" if text else ", empty body"
        else:
            what += ", not a JSON-RPC response object"
        return Answer("broken", message=what, problems=["no JSON-RPC answer"])
    if "result" in body:
        return Answer("result", result=body["result"])
    err = body["error"] if isinstance(body["error"], dict) else {}
    ans = Answer("error", code=err.get("code"), message=str(err.get("message", "")))
    bad = code_problem(ans.code)
    if bad:
        ans.problems.append(bad)
    if not isinstance(err.get("message"), str):
        ans.problems.append("message is not a string")
    if "data" in err and not isinstance(err["data"], str):
        ans.problems.append("data is not a string")
    if reply.get("http") not in (200, None) and not bad:
        ans.problems.append(f"HTTP {reply['http']}")
    return ans


# -- one case ----------------------------------------------------------------

@dataclass
class Outcome:
    case: dict[str, Any]
    params: list[Any]
    a: Answer
    b: Answer
    cls: str = SAME
    why: str = ""

    def to_json(self) -> dict[str, Any]:
        side = lambda x: {"kind": x.kind, "code": x.code, "message": x.message, "problems": x.problems,
                          **({"result": x.result} if x.kind == "result" else {})}
        return {"id": self.case.get("id"), "method": self.case["method"], "params": self.params,
                "class": self.cls, "why": self.why, "a": side(self.a), "b": side(self.b)}


def first_difference(x: Any, y: Any, path: str = "") -> str:
    """Where two results first differ, e.g. '.results: 100 items vs 0 items'."""
    if isinstance(x, dict) and isinstance(y, dict):
        for k in sorted(set(x) & set(y)):
            if x[k] != y[k]:
                return first_difference(x[k], y[k], f"{path}.{k}")
        k = sorted(set(x) ^ set(y))[0]
        return f"{path}.{k}: only in {'a' if k in x else 'b'}"
    if isinstance(x, list) and isinstance(y, list):
        if len(x) != len(y):
            return f"{path or 'result'}: {len(x)} items vs {len(y)} items"
        for i, (p, q) in enumerate(zip(x, y)):
            if p != q:
                return first_difference(p, q, f"{path}[{i}]")
    return f"{path or 'result'}: {short(x, 40)} vs {short(y, 40)}"


def strip(value: Any, ignore: list[str]) -> Any:
    if isinstance(value, dict):
        return {k: strip(v, ignore) for k, v in value.items() if k not in ignore}
    if isinstance(value, list):
        return [strip(v, ignore) for v in value]
    return value


def classify(case: dict[str, Any], a: Answer, b: Answer) -> tuple[str, str]:
    """(class, one-line reason) for one pair of answers."""
    expect = case.get("expect")
    for side, ans in (("a", a), ("b", b)):
        if expect is None or ans.kind == "broken":
            continue
        if expect == "result" and ans.kind != "result":
            ans.problems.append("a result is expected")
        elif isinstance(expect, list) and not (ans.kind == "error" and ans.code in expect):
            ans.problems.append(f"NEP-23 expects {', '.join(map(str, expect))}")
    flagged = [s for s, ans in (("a", a), ("b", b)) if ans.problems]
    if flagged:
        sides = " and ".join(flagged)
        return DIVERGENCE, f"{sides}: " + "; ".join(p for ans in (a, b) for p in ans.problems)
    allow = set(case.get("allow", []))
    if a.kind != b.kind:
        err = a if a.kind == "error" else b
        if "result" in allow and err.code in allow:
            return VARIANCE, f"a result vs {err.code}, both allowed for this request"
        return DIVERGENCE, f"a returns {'a result' if a.kind == 'result' else 'an error'}, b " \
                           f"{'a result' if b.kind == 'result' else 'an error'}"
    if a.kind == "result":
        x, y = strip(a.result, case.get("ignore", [])), strip(b.result, case.get("ignore", []))
        return (SAME, "equal results") if x == y else (DIVERGENCE, "results differ at " + first_difference(x, y))
    if a.code == b.code:
        return SAME, f"both {a.code}"
    if {a.code, b.code} <= allow:
        return VARIANCE, f"{a.code} vs {b.code}, both allowed for this request"
    listed = table_codes(case["method"])
    if {a.code, b.code} <= listed:
        return VARIANCE, f"{a.code} vs {b.code}, NEP-23 lists both for {case['method']}"
    return DIVERGENCE, f"{a.code} vs {b.code}"


# -- a run -------------------------------------------------------------------

def load_cases(path: str | None = None) -> dict[str, Any]:
    with open(path or CASES, encoding="utf-8") as fh:
        doc = json.load(fh)
    if not isinstance(doc.get("cases"), list) or not all("method" in c for c in doc["cases"]):
        raise ValueError("a case file needs {\"cases\": [{\"method\": ..., \"params\": [...]}, ...]}")
    return doc


PLACEHOLDER = re.compile(r"^\{(stateroot|blockhash):(\d+)\}$")


def resolver(ask: Callable[[str, str, list[Any]], dict[str, Any]]) -> Callable[[Any], Any]:
    """Fill "{stateroot:N}" and "{blockhash:N}" from node a, so one case file works on any network."""
    cache: dict[str, Any] = {}

    def fill(value: Any) -> Any:
        if isinstance(value, list):
            return [fill(v) for v in value]
        m = PLACEHOLDER.match(value) if isinstance(value, str) else None
        if not m:
            return value
        if value not in cache:
            kind, height = m.group(1), int(m.group(2))
            method = "getstateroot" if kind == "stateroot" else "getblockhash"
            body = ask("a", method, [height]).get("body") or {}
            res = body.get("result")
            if kind == "stateroot":
                res = res.get("roothash") if isinstance(res, dict) else None
            if not isinstance(res, str):
                raise LookupError(f"{value}: node a did not answer {method} {height}: {body.get('error') or body}")
            cache[value] = res
        return cache[value]

    return fill


def version(source: Any, side: str) -> str:
    body = source.ask(side, "getversion", []).get("body") or {}
    res = body.get("result") if isinstance(body, dict) else None
    return res.get("useragent", "?") if isinstance(res, dict) else "(getversion failed)"


NETWORKS = {"mainnet": 860833102, "testnet": 894710606}


def off_network(source: Any, cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Cases tied to a network (fixed mainnet blocks and accounts) that node a is not on."""
    body = source.ask("a", "getversion", []).get("body") or {}
    res = body.get("result") if isinstance(body, dict) else None
    magic = (res.get("protocol") or {}).get("network") if isinstance(res, dict) else None
    return [c for c in cases if "network" in c and NETWORKS.get(c["network"]) != magic]


def run(source: Any, cases: list[dict[str, Any]]) -> list[Outcome]:
    fill = resolver(source.ask)
    outcomes = []
    with ThreadPoolExecutor(2) as pool:
        for case in cases:
            params = fill(case.get("params", []))
            ra, rb = pool.map(lambda s: source.ask(s, case["method"], params), ("a", "b"))
            out = Outcome(case, params, read(ra), read(rb))
            out.cls, out.why = classify(case, out.a, out.b)
            outcomes.append(out)
    return outcomes


def render(outcomes: list[Outcome], head: list[str], show_same: bool = True) -> str:
    out = list(head) + [""]
    label = {SAME: "same", VARIANCE: "variance", DIVERGENCE: "DIVERGENCE"}
    for o in outcomes:
        if o.cls == SAME and not show_same:
            continue
        cid = o.case.get("id", "")
        out.append(f"{label[o.cls]:<10}  {cid:<5} {o.case['method']} {json.dumps(o.params, separators=(',', ':'))}")
        if o.case.get("note"):
            out.append(f"            {o.case['note']}")
        if o.cls == SAME:
            out.append(f"            both: {o.a.summary()}")
            continue
        for side, ans in (("a", o.a), ("b", o.b)):
            flag = f"  <- {'; '.join(ans.problems)}" if ans.problems else ""
            out.append(f"            {side}: {ans.summary()}{flag}")
        if o.cls == VARIANCE or not (o.a.problems or o.b.problems):
            out.append(f"            ({o.why})")
    totals = {c: sum(o.cls == c for o in outcomes) for c in (SAME, VARIANCE, DIVERGENCE)}
    out.append("")
    out.append(f"{len(outcomes)} requests: {totals[SAME]} same, {totals[VARIANCE]} NEP-23 variance, "
               f"{totals[DIVERGENCE]} divergence")
    div = [o.case.get("id") or o.case["method"] for o in outcomes if o.cls == DIVERGENCE]
    if div:
        out.append("divergent: " + ", ".join(div))
    return "\n".join(out) + "\n"
