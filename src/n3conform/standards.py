"""The NEP interfaces, and a manifest check against them.

The method and event signatures mirror NeoGo's reference tables (nspcc-dev/neo-go
pkg/smartcontract/manifest/standard), which follow the NEP texts in neo-project/proposals. Unlike a
compile-time check this one reports every mismatch, not the first, and also finds standards a contract
implements without declaring them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .report import FAIL, INFO, PASS, WARN, Finding


@dataclass(frozen=True)
class M:
    name: str
    params: tuple[tuple[str, str], ...] | None  # None: any parameters (NEP-30 verify)
    returns: str
    safe: bool = False


@dataclass(frozen=True)
class E:
    name: str
    params: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Standard:
    name: str
    title: str
    methods: tuple[M, ...] = ()
    events: tuple[E, ...] = ()
    optional: tuple[M, ...] = ()
    requires: tuple[str, ...] = ()
    variants: tuple["Standard", ...] = field(default=())  # NEP-11: non-divisible OR divisible


H160, INT, BOOL, STR, BYTES, ANY, ITER, VOID, MAP, ARR = (
    "Hash160", "Integer", "Boolean", "String", "ByteArray", "Any", "InteropInterface", "Void", "Map", "Array")

_TOKEN_BASE = (
    M("decimals", (), INT, True),
    M("symbol", (), STR, True),
    M("totalSupply", (), INT, True),
)

NEP17 = Standard(
    "NEP-17", "fungible token",
    methods=_TOKEN_BASE + (
        M("balanceOf", (("account", H160),), INT, True),
        M("transfer", (("from", H160), ("to", H160), ("amount", INT), ("data", ANY)), BOOL),
    ),
    events=(E("Transfer", (("from", H160), ("to", H160), ("amount", INT))),),
)

_NEP11_EVENT = E("Transfer", (("from", H160), ("to", H160), ("amount", INT), ("tokenId", BYTES)))
_NEP11_OPTIONAL = (
    M("properties", (("tokenId", BYTES),), MAP, True),
    M("tokens", (), ITER, True),
)
NEP11_NONDIV = Standard(
    "NEP-11", "non-fungible token (non-divisible)",
    methods=_TOKEN_BASE + (
        M("balanceOf", (("owner", H160),), INT, True),
        M("tokensOf", (("owner", H160),), ITER, True),
        M("transfer", (("to", H160), ("tokenId", BYTES), ("data", ANY)), BOOL),
        M("ownerOf", (("tokenId", BYTES),), H160, True),
    ),
    events=(_NEP11_EVENT,),
    optional=_NEP11_OPTIONAL,
)
NEP11_DIV = Standard(
    "NEP-11", "non-fungible token (divisible)",
    methods=_TOKEN_BASE + (
        M("balanceOf", (("owner", H160),), INT, True),
        M("tokensOf", (("owner", H160),), ITER, True),
        M("transfer", (("to", H160), ("tokenId", BYTES), ("data", ANY)), BOOL),
        M("balanceOf", (("owner", H160), ("tokenId", BYTES)), INT, True),
        M("ownerOf", (("tokenId", BYTES),), ITER, True),
        M("transfer", (("from", H160), ("to", H160), ("amount", INT), ("tokenId", BYTES), ("data", ANY)), BOOL),
    ),
    events=(_NEP11_EVENT,),
    optional=_NEP11_OPTIONAL,
)
NEP11 = Standard("NEP-11", "non-fungible token", variants=(NEP11_NONDIV, NEP11_DIV))
NEP22 = Standard("NEP-22", "contract update",
                 methods=(M("update", (("nefFile", BYTES), ("manifest", BYTES), ("data", ANY)), VOID),))
NEP24 = Standard("NEP-24", "NFT royalties",
                 methods=(M("royaltyInfo", (("tokenId", BYTES), ("royaltyToken", H160), ("salePrice", INT)), ARR, True),),
                 requires=("NEP-11",))
NEP26 = Standard("NEP-26", "NEP-11 receiver",
                 methods=(M("onNEP11Payment", (("from", H160), ("amount", INT), ("tokenId", BYTES), ("data", ANY)), VOID),))
NEP27 = Standard("NEP-27", "NEP-17 receiver",
                 methods=(M("onNEP17Payment", (("from", H160), ("amount", INT), ("data", ANY)), VOID),))
NEP29 = Standard("NEP-29", "_deploy callback", methods=(M("_deploy", (("data", ANY), ("update", BOOL)), VOID),))
NEP30 = Standard("NEP-30", "contract witness verification", methods=(M("verify", None, BOOL, True),))
NEP31 = Standard("NEP-31", "contract destroy", methods=(M("destroy", (), VOID),))

CATALOG: dict[str, Standard] = {s.name: s for s in (NEP11, NEP17, NEP22, NEP24, NEP26, NEP27, NEP29, NEP30, NEP31)}

# How loudly to report a standard that is implemented but not declared in supportedstandards.
UNDECLARED_LEVEL = {"NEP-17": WARN, "NEP-11": WARN, "NEP-24": WARN}

_STD_RE = re.compile(r"^\s*NEP[\s_-]*0*(\d+)\s*$", re.I)


def normalize(name: str) -> str | None:
    """'NEP17', 'nep-17', 'NEP 17' -> 'NEP-17'; anything else -> None."""
    m = _STD_RE.match(name)
    return f"NEP-{int(m.group(1))}" if m else None


def _get_method(abi: dict[str, Any], name: str, nparams: int | None) -> dict[str, Any] | None:
    for m in abi.get("methods") or []:
        if m.get("name") == name and (nparams is None or len(m.get("parameters") or []) == nparams):
            return m
    return None


def _sig(m: M | E) -> str:
    if m.params is None:
        return f"{m.name}(...)"
    return f"{m.name}(" + ", ".join(f"{n}: {t}" for n, t in m.params) + ")"


def _method_problems(abi: dict[str, Any], want: M, optional: bool, std: str) -> list[Finding]:
    out: list[Finding] = []
    n = None if want.params is None else len(want.params)
    got = _get_method(abi, want.name, n)
    if got is None:
        if optional:
            return out
        other = [m for m in abi.get("methods") or [] if m.get("name") == want.name]
        hint = ""
        if other:
            hint = " (found " + ", ".join(f"{want.name}/{len(m.get('parameters') or [])}" for m in other) + ")"
        out.append(Finding(FAIL, "standard", f"{_code(std)}.method.missing",
                           f"{std}: method {_sig(want)} -> {want.returns} is missing{hint}"))
        return out
    label = f"{want.name}/{len(got.get('parameters') or [])}"
    if got.get("returntype") != want.returns:
        out.append(Finding(FAIL, "standard", f"{_code(std)}.method.return",
                           f"{std}: {label} returns {got.get('returntype')}, the standard says {want.returns}"))
    for i, (pname, ptype) in enumerate(want.params or ()):
        gp = (got.get("parameters") or [])[i]
        if gp.get("type") != ptype:
            out.append(Finding(FAIL, "standard", f"{_code(std)}.param.type",
                               f"{std}: {label} parameter {i} ({gp.get('name')}) is {gp.get('type')}, the standard says {ptype}"))
        elif gp.get("name") != pname:
            out.append(Finding(WARN, "standard", f"{_code(std)}.param.name",
                               f"{std}: {label} parameter {i} is named {gp.get('name')!r}, the standard says {pname!r}"))
    if bool(got.get("safe")) != want.safe:
        if want.safe:
            msg = (f"{std}: {label} is not marked safe as the standard requires; every contract that calls it "
                   f"now needs a manifest permission for it, and tooling treats it as state-changing")
        else:
            msg = f"{std}: {label} is marked safe, so it cannot write storage or emit events and can never succeed"
        out.append(Finding(FAIL, "standard", f"{_code(std)}.method.safe", msg))
    return out


def _event_problems(abi: dict[str, Any], want: E, std: str) -> list[Finding]:
    got = next((e for e in abi.get("events") or [] if e.get("name") == want.name), None)
    if got is None:
        return [Finding(FAIL, "standard", f"{_code(std)}.event.missing", f"{std}: event {_sig(want)} is not declared")]
    gps = got.get("parameters") or []
    if len(gps) != len(want.params):
        return [Finding(FAIL, "standard", f"{_code(std)}.event.params",
                        f"{std}: event {want.name} has {len(gps)} parameter(s), the standard says {len(want.params)}")]
    out = []
    for i, (pname, ptype) in enumerate(want.params):
        if gps[i].get("type") != ptype:
            out.append(Finding(FAIL, "standard", f"{_code(std)}.event.type",
                               f"{std}: event {want.name} parameter {i} ({gps[i].get('name')}) is {gps[i].get('type')}, "
                               f"the standard says {ptype}"))
        elif gps[i].get("name") != pname:
            out.append(Finding(WARN, "standard", f"{_code(std)}.event.name",
                               f"{std}: event {want.name} parameter {i} is named {gps[i].get('name')!r}, "
                               f"the standard says {pname!r}"))
    return out


def _code(std: str) -> str:
    return std.lower().replace("-", "")


def problems(abi: dict[str, Any], std: Standard) -> list[Finding]:
    """Every way `abi` departs from `std` (for NEP-11: from the closer of its two variants)."""
    if std.variants:
        best: list[Finding] | None = None
        for v in std.variants:
            p = problems(abi, v)
            if best is None or _score(p) < _score(best):
                best = p
        return best or []
    out: list[Finding] = []
    for m in std.methods:
        out += _method_problems(abi, m, False, std.name)
    for e in std.events:
        out += _event_problems(abi, e, std.name)
    for m in std.optional:
        out += _method_problems(abi, m, True, std.name)
    return out


def _score(p: list[Finding]) -> tuple[int, int]:
    return (sum(f.level == FAIL for f in p), sum(f.level == WARN for f in p))


def variant(abi: dict[str, Any]) -> Standard | None:
    """Which NEP-11 variant the ABI is closest to."""
    best = None
    for v in NEP11.variants:
        if best is None or _score(problems(abi, v)) < _score(problems(abi, best)):
            best = v
    return best


def implements(abi: dict[str, Any], std: Standard) -> bool:
    """True when the ABI has the standard's methods by name and arity (whatever the details)."""
    if std.variants:
        return any(implements(abi, v) for v in std.variants)
    return all(_get_method(abi, m.name, None if m.params is None else len(m.params)) for m in std.methods)


def implemented_standards(manifest: Any) -> list[str]:
    """The NEPs this ABI implements with no failing signature, declared or not.

    A compiler or build step can merge these into supportedstandards (CityOfZion/neo-mamba#372).
    """
    if hasattr(manifest, "to_json"):
        manifest = manifest.to_json()
    abi = manifest.get("abi") or {}
    found = []
    for name, std in CATALOG.items():
        if not implements(abi, std):
            continue
        if std.variants:
            ok = any(implements(abi, v) and not any(f.level == FAIL for f in problems(abi, v)) for v in std.variants)
        else:
            ok = not any(f.level == FAIL for f in problems(abi, std))
        if ok:
            found.append(name)
    return [n for n in found if all(r in found for r in CATALOG[n].requires)]


def check_manifest(manifest: dict[str, Any]) -> tuple[list[Finding], list[str]]:
    """Check declared standards and find undeclared ones. Returns findings and the standards to probe."""
    abi = manifest.get("abi") or {}
    declared_raw = manifest.get("supportedstandards") or []
    findings: list[Finding] = []
    declared: list[str] = []
    for raw in declared_raw:
        norm = normalize(str(raw))
        if norm is None:
            findings.append(Finding(INFO, "manifest", "standards.unknown",
                                    f"supportedstandards lists {raw!r}, which is not a NEP name"))
            continue
        if norm != raw:
            findings.append(Finding(WARN, "manifest", "standards.format",
                                    f"supportedstandards lists {raw!r}; tools match the exact form {norm!r}"))
        if norm in declared:
            continue
        declared.append(norm)
    for name in declared:
        std = CATALOG.get(name)
        if std is None:
            findings.append(Finding(INFO, "standard", "standards.unchecked", f"{name}: declared, no ABI rules for it here"))
            continue
        p = problems(abi, std)
        for req in std.requires:
            if req not in declared:
                p.append(Finding(FAIL, "standard", f"{_code(name)}.requires",
                                 f"{name} requires {req}, which is not declared"))
        findings += p
        if not any(f.level == FAIL for f in p):
            label = name
            if std.variants:
                v = variant(abi)
                label = f"{name} ({v.title.split('(')[1].rstrip(')')})" if v else name
            findings.append(Finding(PASS, "standard", f"{_code(name)}.abi",
                                    f"{label}: declared, every required method and event matches the standard"))
    for name, std in CATALOG.items():
        if name in declared or not implements(abi, std):
            continue
        fails = [f for f in problems(abi, std) if f.level == FAIL]
        level = UNDECLARED_LEVEL.get(name, INFO)
        what = "matches it" if not fails else f"has {len(fails)} signature problem(s)"
        msg = (f"{name} ({std.title}): implemented but not declared in supportedstandards ({what})")
        if level == WARN:
            msg += "; wallets and explorers that read supportedstandards will not list it as one"
        findings.append(Finding(level, "standard", f"{_code(name)}.undeclared", msg))
        if level == WARN:
            findings += fails
    tokens = [n for n in ("NEP-17", "NEP-11") if n in declared or implements(abi, CATALOG[n])]
    return findings, tokens
