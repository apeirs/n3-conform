"""Shared test helpers: recorded mainnet fixtures, a tiny assembler and manifest builders."""

from __future__ import annotations

import copy
import io
import os
from contextlib import redirect_stderr, redirect_stdout
from typing import Any

from n3conform.cli import main
from n3conform.rpc import ReplayRpc
from n3conform.vm import BY_NAME, emit_push, syscall_id

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")

# Mainnet contracts the fixtures were recorded from (November 2026, block ~15,311,880).
GAS = "0xd2a4cff31913016155e38e474a2c06d08be276cf"
PANDA = "0xbff82785912d37e3fd4ac54e789acf210e08829a"  # id 50, C# 3.0.3, declares NEP-17
NEP17_THROWS = "0x1302152aa39cbe37048569b17fb50e5756fc54a4"  # id 5, NEP-17 that throws instead of returning false
GHOST = "0x577a51f7d39162c9de1db12a6b319c848e4c54e5"  # id 7, GhostMarket NFT (neo3-boa)
LIZARD = "0xa6f144d552cc96103393b9ca4e34cc8fd384f4bf"  # id 334, neo3-boa NFT calling a contract it may not call
FUSD = "0x1005d400bcc2a56b7352f09e273be3f9933a5fb1"  # id 293, Flamingo FUSD (neow3j 3.19.0), recorded 2026-12-03
CNEO = "0x38bcb5d4802964e595786d2621dbac9cb6949f6d"  # id 312, NeoCompounder cNEO (neow3j 3.19.3), recorded 2026-12-03


def replay(name: str) -> ReplayRpc:
    return ReplayRpc.load(os.path.join(FIX, name))


def fixture_path(name: str) -> str:
    return os.path.join(FIX, name)


def read_fixture(name: str) -> str:
    with open(fixture_path(name), encoding="utf-8") as fh:
        return fh.read()


def run_cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def asm(*parts: Any) -> bytes:
    """Assemble opcodes ('RET'), ('SYSCALL', 'System.Runtime.Notify'), raw bytes, or constant pushes (push=...)."""
    out = b""
    for p in parts:
        if isinstance(p, bytes):
            out += p
        elif isinstance(p, tuple) and p[0] == "SYSCALL":
            out += bytes([BY_NAME["SYSCALL"]]) + syscall_id(p[1])
        elif isinstance(p, tuple) and p[0] == "push":
            out += emit_push(p[1])
        elif isinstance(p, tuple):
            out += bytes([BY_NAME[p[0]]]) + p[1]
        else:
            out += bytes([BY_NAME[p]])
    return out


def method(name: str, offset: int, params: list[tuple[str, str]] = (), returns: str = "Void",
           safe: bool = False) -> dict[str, Any]:
    return {"name": name, "offset": offset, "returntype": returns, "safe": safe,
            "parameters": [{"name": n, "type": t} for n, t in params]}


def event(name: str, params: list[tuple[str, str]]) -> dict[str, Any]:
    return {"name": name, "parameters": [{"name": n, "type": t} for n, t in params]}


def manifest(methods: list[dict[str, Any]], events: list[dict[str, Any]] = (), standards: list[str] = (),
             permissions: list[dict[str, Any]] | None = None, name: str = "Test") -> dict[str, Any]:
    return {"name": name, "groups": [], "features": {}, "supportedstandards": list(standards),
            "abi": {"methods": list(methods), "events": list(events)},
            "permissions": permissions if permissions is not None else [{"contract": "*", "methods": "*"}],
            "trusts": [], "extra": None}


H160, INT, BOOL, STR, BYTES, ANY = "Hash160", "Integer", "Boolean", "String", "ByteArray", "Any"

NEP17_METHODS = [
    ("symbol", [], STR, True), ("decimals", [], INT, True), ("totalSupply", [], INT, True),
    ("balanceOf", [("account", H160)], INT, True),
    ("transfer", [("from", H160), ("to", H160), ("amount", INT), ("data", ANY)], BOOL, False),
]
TRANSFER17 = event("Transfer", [("from", H160), ("to", H160), ("amount", INT)])


def nep17_manifest(**changes: Any) -> dict[str, Any]:
    """A NEP-17 manifest whose methods all point at offset 0; `changes` edits one method {name: dict}."""
    ms = []
    for n, ps, r, safe in NEP17_METHODS:
        m = method(n, 0, ps, r, safe)
        m.update(changes.get(n, {}))
        ms.append(m)
    return manifest(ms, [copy.deepcopy(TRANSFER17)], ["NEP-17"])
