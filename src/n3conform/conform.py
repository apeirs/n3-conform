"""Run every check on one contract: manifest vs NEPs, bytecode, and live behaviour probes."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from . import standards, static
from .codec import address_to_le, le_to_hash, to_hash
from .nef import Nef
from .probes import Prober
from .report import FAIL, INFO, LEVELS, WARN, Finding
from .rpc import RpcError

NATIVES = {
    "contractmanagement": -1, "stdlib": -2, "cryptolib": -3, "ledger": -4, "ledgercontract": -4,
    "neo": -5, "neotoken": -5, "gas": -6, "gastoken": -6, "policy": -7, "policycontract": -7,
    "rolemanagement": -8, "oracle": -9, "oraclecontract": -9, "notary": -10, "treasury": -11,
}


@dataclass
class Result:
    name: str
    hash: str | None
    id: int | None
    updatecounter: int | None
    compiler: str
    declared: list[str]
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    probed: list[str] = field(default_factory=list)
    height: int | None = None

    def failed(self, strict: bool = False) -> bool:
        """True when a check FAILs (or, with strict, WARNs): the same rule as the CLI's exit code 1."""
        return any(f.level == FAIL or (strict and f.level == WARN) for f in self.findings)

    def to_json(self) -> dict[str, Any]:
        from .report import counts, verdict
        return {
            "name": self.name, "hash": self.hash, "id": self.id, "updatecounter": self.updatecounter,
            "compiler": self.compiler, "supportedstandards": self.declared, "height": self.height,
            "verdict": verdict(self.findings), "counts": counts(self.findings), "probed": self.probed,
            "findings": [f.to_json() for f in self.findings], "notes": self.notes, "calls": self.calls,
        }


def resolve(ref: str) -> str | int:
    """A contract reference for getcontractstate: 0x hash, N… address of the contract, id, or native name."""
    r = ref.strip()
    if r.lower() in NATIVES:
        return NATIVES[r.lower()]
    if r.lstrip("-").isdigit():
        return int(r)
    if r.startswith("N") and len(r) == 34:
        return le_to_hash(address_to_le(r))
    return to_hash(r)


def holder_hash(ref: str | None) -> str | None:
    if not ref:
        return None
    if ref.startswith("N") and len(ref) == 34:
        return le_to_hash(address_to_le(ref))
    return to_hash(ref)


def contract_state(st: Any, ref: Any) -> dict[str, Any]:
    """The getcontractstate answer, or an RpcError when it lacks a part. A node answers an unknown contract with an error."""
    for part in ("manifest", "nef"):
        if not isinstance(st, dict) or not isinstance(st.get(part), dict):
            raise RpcError(f"getcontractstate {ref}: the node's answer has no {part}")
    return st


def manifest_lookup(rpc: Any) -> Any:
    """lookup(hash) -> manifest of a deployed contract, cached; None when it is not deployed. Node errors raise."""
    cache: dict[str, Any] = {}

    def lookup(h: str) -> Any:
        if h not in cache:
            try:
                st = rpc.call("getcontractstate", [h])
            except RpcError as exc:
                if not exc.unknown_contract:
                    raise  # a node error is not "not deployed": that would change the permission findings
                cache[h] = None
            else:
                cache[h] = contract_state(st, h)["manifest"]
        return cache[h]
    return lookup


def analyse_state(nef: Nef, manifest: dict[str, Any], local: bool = False,
                  lookup: Any = None) -> tuple[list[Finding], list[str], list[str]]:
    """Offline part: standards + bytecode. Returns findings, token standards to probe, outgoing calls."""
    std_findings, tokens = standards.check_manifest(manifest)
    st_findings, analysis = static.check(nef, manifest, local=local, lookup=lookup)
    return std_findings + st_findings, tokens, static.describe_calls(analysis)


def check_deployed(rpc: Any, ref: str, probe: bool = True, holder: str | None = None) -> Result:
    st = contract_state(rpc.call("getcontractstate", [resolve(ref)]), ref)
    nef = Nef.from_json(st["nef"])
    manifest = st["manifest"]
    res = Result(manifest.get("name", "?"), st.get("hash"), st.get("id"), st.get("updatecounter"), nef.compiler,
                 list(manifest.get("supportedstandards") or []))
    try:
        res.height = int(rpc.call("getblockcount", [])) - 1
    except (RpcError, KeyError, ValueError, TypeError):
        res.height = None
    findings, tokens, res.calls = analyse_state(nef, manifest, lookup=manifest_lookup(rpc))
    res.findings += findings
    if st.get("id", 0) < 0:
        res.notes.append("native contract: its code lives in the node, not in this NEF, so the bytecode checks are skipped")
        res.findings = [f for f in res.findings if f.area != "bytecode"]
        res.calls = []
    if probe and tokens:
        p = Prober(rpc, st["hash"], manifest, holder_hash(holder))
        for t in tokens:  # a node error stops the check (exit 2) rather than leave probes out of the verdict
            if t == "NEP-17":
                p.nep17()
            else:
                p.nep11()
            res.probed.append(t)
        res.findings += p.findings
        res.notes += p.notes
    elif not tokens:
        res.notes.append("not a NEP-17 or NEP-11 token: no behaviour probes to run")
    return res


def check_local(nef_path: str, manifest_path: str) -> Result:
    with open(nef_path, "rb") as fh:
        nef = fh.read()
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    return check_artifacts(nef, manifest)


def check_artifacts(nef: Any, manifest: Any) -> Result:
    """Check a compiled contract in memory, before it is deployed.

    nef: NEF file bytes, a parsed Nef, or any object with to_array() (e.g. neo-mamba's NEF).
    manifest: a dict, its JSON text, or any object with to_json() (e.g. neo-mamba's ContractManifest).
    """
    if not isinstance(nef, Nef):
        nef = Nef.from_bytes(bytes(nef.to_array() if hasattr(nef, "to_array") else nef))
    if hasattr(manifest, "to_json"):
        manifest = manifest.to_json()
    elif isinstance(manifest, (str, bytes)):
        manifest = json.loads(manifest)
    res = Result(manifest.get("name", "?"), None, None, None, nef.compiler, list(manifest.get("supportedstandards") or []))
    findings, tokens, res.calls = analyse_state(nef, manifest, local=True)
    res.findings = findings
    if tokens:
        res.notes.append("local files: behaviour probes need a deployed contract (run `check` on its hash after deploy)")
    return res


def sort_key(f: Finding) -> int:
    return LEVELS.index(f.level)


__all__ = ["Result", "check_artifacts", "check_deployed", "check_local", "resolve", "analyse_state", "FAIL", "INFO"]
