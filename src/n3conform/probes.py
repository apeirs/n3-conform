"""Behaviour probes: call the deployed token the way wallets and DEXes do, and compare with the NEP text.

Every probe is a read-only simulation (`invokefunction` / `invokescript`). A transfer "signed" by a holder
is simulated by naming the holder as a signer: the node evaluates CheckWitness as if the holder had signed,
but nothing is signed, nothing is sent and no state changes. No keys are involved.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from typing import Any

from .codec import as_int, b64d, hash_to_le, le_to_address, le_to_hash, stack_value
from .report import FAIL, INFO, PASS, WARN, Finding
from .rpc import RpcError
from .vm import BY_NAME, emit_contract_call, syscall_id

CRYPTOLIB = "0x726cb6e0cd8628a1350a611384688911ab75f51b"  # a deployed contract with no onNEP17/11Payment


def probe_account(tag: str) -> str:
    """A fixed, never-used account (0x… hash) derived from a label, so probes are reproducible."""
    return le_to_hash(hashlib.sha256(f"n3-conform probe {tag}".encode()).digest()[:20])


FRESH_A = probe_account("A")
FRESH_B = probe_account("B")


def h160(h: str) -> dict[str, str]:
    return {"type": "Hash160", "value": h}


def integer(n: int) -> dict[str, str]:
    return {"type": "Integer", "value": str(n)}


def bytearray_(b: bytes) -> dict[str, str]:
    return {"type": "ByteArray", "value": base64.b64encode(b).decode()}


ANY = {"type": "Any"}


def signer(h: str) -> dict[str, str]:
    return {"account": h, "scopes": "CalledByEntry"}


@dataclass
class Run:
    state: str
    stack: list[Any]
    exception: str | None
    notifications: list[dict[str, Any]]
    gas: int

    @property
    def halt(self) -> bool:
        return self.state == "HALT"

    def value(self, i: int = 0) -> Any:
        return self.stack[i] if i < len(self.stack) else None

    def events(self, contract: str, name: str) -> list[list[Any]]:
        out = []
        for n in self.notifications:
            if n.get("contract", "").lower() == contract.lower() and n.get("eventname") == name:
                st = n.get("state") or {}
                out.append([stack_value(x) for x in st.get("value") or []])
        return out

    def outcome(self) -> str:
        if not self.halt:
            return f"FAULT ({(self.exception or '').strip()[:140]})"
        v = self.value()
        return f"HALT, returned {_show(v)}"


def _show(v: Any) -> str:
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
        if len(b) == 20:
            return le_to_address(b)
        try:
            t = b.decode("ascii")
            if t.isprintable():
                return repr(t)
        except UnicodeDecodeError:
            pass
        return "0x" + b.hex()
    return repr(v)


def _run(res: dict[str, Any]) -> Run:
    stack = []
    for item in res.get("stack") or []:
        try:
            stack.append(stack_value(item))
        except (ValueError, TypeError):
            stack.append(item)
    return Run(res.get("state", "?"), stack, res.get("exception"), res.get("notifications") or [],
               int(res.get("gasconsumed") or 0))


@dataclass
class Prober:
    rpc: Any
    contract: str  # 0x… hash
    manifest: dict[str, Any]
    holder: str | None = None  # 0x… hash, or None to discover one
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    supply: int | None = None  # totalSupply() once read

    # -- plumbing -----------------------------------------------------------------
    def invoke(self, method: str, args: list[dict[str, Any]], signers: list[dict[str, str]] | None = None) -> Run:
        params: list[Any] = [self.contract, method, args]
        if signers:
            params.append(signers)
        return _run(self.rpc.call("invokefunction", params))

    def script(self, calls: list[tuple[str, list[Any]]], signers: list[dict[str, str]] | None = None) -> Run:
        """Several calls to this contract in one simulated script; each call leaves its result on the stack."""
        le = hash_to_le(self.contract)
        body = b"".join(emit_contract_call(le, m, a) for m, a in calls)
        params: list[Any] = [base64.b64encode(body).decode()]
        if signers:
            params.append(signers)
        return _run(self.rpc.call("invokescript", params))

    def first_of_iterator(self, method: str, args: list[Any]) -> tuple[Run, bytes | None]:
        """Call a method returning an iterator and read its first value inside the VM (no RPC sessions needed)."""
        le = hash_to_le(self.contract)
        body = (emit_contract_call(le, method, args)
                + bytes([BY_NAME["DUP"], BY_NAME["SYSCALL"]]) + syscall_id("System.Iterator.Next")
                + bytes([BY_NAME["ASSERT"], BY_NAME["SYSCALL"]]) + syscall_id("System.Iterator.Value"))
        r = _run(self.rpc.call("invokescript", [base64.b64encode(body).decode()]))
        v = r.value() if r.halt else None
        if isinstance(v, list) and v:  # some iterators yield [key, value] structs
            v = v[0]
        return r, v if isinstance(v, (bytes, bytearray)) else None

    def add(self, level: str, code: str, message: str, **detail: Any) -> None:
        self.findings.append(Finding(level, "probe", code, message, detail))

    def has(self, name: str, nparams: int) -> bool:
        return any(m.get("name") == name and len(m.get("parameters") or []) == nparams
                   for m in (self.manifest.get("abi") or {}).get("methods") or [])

    # -- shared token basics ------------------------------------------------------
    def basics(self, std: str) -> int | None:
        r = self.invoke("symbol", [])
        if not r.halt:
            self.add(FAIL, "symbol.fault", f"symbol() FAULTs: {r.exception}")
        else:
            v = r.value()
            text = bytes(v).decode("utf-8", "replace") if isinstance(v, (bytes, bytearray)) else str(v)
            bad = [c for c in text if ord(c) > 126 or ord(c) <= 32]
            if bad:
                lvl = FAIL if std == "NEP-17" else WARN
                self.add(lvl, "symbol.chars", f"symbol() = {text!r} contains whitespace, control or non-ASCII "
                         f"characters ({std} says it {'MUST' if lvl == FAIL else 'SHOULD'} not)")
            elif not (text.isupper() and text.isalpha() and 3 <= len(text) <= 8):
                self.add(INFO, "symbol.style", f"symbol() = {text!r} (the standard recommends 3-8 uppercase letters)")
            else:
                self.add(PASS, "symbol", f"symbol() = {text!r}")
        decimals = None
        r = self.invoke("decimals", [])
        if not r.halt or not isinstance(r.value(), int) or isinstance(r.value(), bool):
            self.add(FAIL, "decimals.fault", f"decimals() did not return an integer: {r.outcome()}")
        else:
            decimals = r.value()
            if decimals < 0:
                self.add(FAIL, "decimals.negative", f"decimals() = {decimals}")
            else:
                self.add(PASS, "decimals", f"decimals() = {decimals}")
        r = self.invoke("totalSupply", [])
        if not r.halt or not isinstance(r.value(), int) or isinstance(r.value(), bool) or r.value() < 0:
            self.add(FAIL, "totalsupply.fault", f"totalSupply() did not return a non-negative integer: {r.outcome()}")
        else:
            self.supply = r.value()
            self.add(PASS, "totalsupply", f"totalSupply() = {r.value()}")
        return decimals

    # -- NEP-17 ---------------------------------------------------------------------
    def find_holder(self) -> tuple[str | None, int]:
        """An account with a balance: --holder, else candidates read from the contract's own storage keys."""
        if self.holder:
            return self.holder, self.balance(self.holder)
        cands: list[str] = []
        start = 0
        for _page in range(3):
            try:
                res = self.rpc.call("findstorage", [self.contract, "", start])
            except RpcError as exc:
                self.notes.append(f"findstorage not available on this node ({exc}); pass --holder to run transfer probes")
                break
            for item in res.get("results") or []:
                key = b64d(item.get("key") or "")
                for raw in ((key[-20:],) if len(key) >= 20 else ()) + ((key[1:21],) if len(key) >= 21 else ()):
                    h = le_to_hash(raw)
                    if h not in cands and h.lower() != self.contract.lower():
                        cands.append(h)
            if not res.get("truncated"):
                break
            start = int(res.get("next") or 0)
        cands = cands[:120]
        if not cands:
            return None, 0
        le = hash_to_le(self.contract)
        best, best_bal = None, 0
        for i in range(0, len(cands), 40):
            chunk = cands[i : i + 40]
            body = b"".join(emit_contract_call(le, "balanceOf", [hash_to_le(h)]) for h in chunk)
            r = _run(self.rpc.call("invokescript", [base64.b64encode(body).decode()]))
            if not r.halt:
                continue
            for h, v in zip(chunk, r.stack):
                if isinstance(v, int) and not isinstance(v, bool) and v > best_bal:
                    best, best_bal = h, v
        return best, best_bal

    def balance(self, h: str) -> int:
        r = self.invoke("balanceOf", [h160(h)])
        return r.value() if r.halt and isinstance(r.value(), int) else 0

    def transfer_script(self, frm: str, to: str, amount: int, signed: bool) -> Run:
        """One atomic simulation: supply and both balances, transfer, then the same three reads again.

        Stack (bottom to top): supply, to, from, transfer result, to, from, supply.
        """
        reads = [("totalSupply", []), ("balanceOf", [hash_to_le(to)]), ("balanceOf", [hash_to_le(frm)])]
        return self.script(reads + [("transfer", [hash_to_le(frm), hash_to_le(to), amount, None])] + reads[1:] + reads[:1],
                           [signer(frm)] if signed else None)

    def nep17(self) -> list[Finding]:
        self.basics("NEP-17")
        r = self.invoke("balanceOf", [h160(FRESH_A)])
        if r.halt and r.value() == 0:
            self.add(PASS, "balanceof.unused", "balanceOf(unused account) = 0")
        else:
            self.add(FAIL, "balanceof.unused", f"balanceOf(unused account) should be 0 (MUST): {r.outcome()}")
        r = self.invoke("balanceOf", [bytearray_(b"\x01" * 19)])
        if r.halt:
            self.add(WARN, "balanceof.short", f"balanceOf(19-byte value) returned {_show(r.value())}; "
                     f"NEP-17 says it SHOULD throw for anything but a 20-byte address")
        else:
            self.add(PASS, "balanceof.short", "balanceOf(19-byte value) throws")

        holder, bal = self.find_holder()
        frm = holder or FRESH_A
        # 1. No witness: the transfer must not be processed and must return false.
        r = self.invoke("transfer", [h160(frm), h160(FRESH_B), integer(1), ANY])
        if r.halt and r.value() is True:
            self.add(FAIL, "transfer.nowitness",
                     f"transfer({_who(frm)} -> probe account, 1) with NO signer returned true: anyone can move "
                     f"anyone's tokens")
        elif r.halt and r.value() is False:
            self.add(PASS, "transfer.nowitness", "transfer without the sender's witness returns false")
        else:
            self.add(FAIL, "transfer.nowitness", f"transfer without the sender's witness: {r.outcome()}; NEP-17: "
                     f"\"If the transfer is not processed, the function MUST return false\"")
        if holder is None:
            self.notes.append("no account with a balance found in the first storage pages; the transfer probes "
                              "that need one were skipped (use --holder ADDRESS)")
            return self.findings
        self.notes.append(f"holder used for simulated transfers: {_who(holder)} (balance {bal})")
        # 2. A normal transfer of 1 unit, with supply and balances read before and after in the same simulation.
        r = self.transfer_script(holder, FRESH_B, 1, True)
        if not (r.halt and r.value(3) is True):
            self.add(FAIL, "transfer.ok", f"transfer(holder -> probe account, 1 unit) signed by the holder: "
                     f"{_outcome_at(r, 3)}")
        else:
            ev = r.events(self.contract, "Transfer")
            want = [hash_to_le(holder), hash_to_le(FRESH_B), 1]
            if ev == [want]:
                self.add(PASS, "transfer.ok", "transfer of 1 unit returns true and emits exactly "
                         "Transfer(from, to, 1)")
            elif not ev:
                self.add(FAIL, "transfer.event", "transfer returned true but emitted no Transfer event (MUST)")
            else:
                self.add(FAIL, "transfer.event", f"transfer of 1 unit emitted Transfer {[_args(e) for e in ev]}, "
                         f"expected exactly one Transfer({_who(holder)}, {_who(FRESH_B)}, 1)")
            d_to = _int(r.value(4)) - _int(r.value(1))
            d_from = _int(r.value(5)) - _int(r.value(2))
            if d_to == 1 and d_from == -1:
                self.add(PASS, "transfer.balances", "balances move by exactly the amount (+1 / -1)")
            else:
                self.add(WARN, "transfer.balances", f"after transferring 1 unit the receiver changed by {d_to} and the "
                         f"sender by {d_from} (fee-on-transfer or rebasing? wallets and DEXes assume exact amounts)")
            if r.value(6) != r.value(0):
                self.add(WARN, "transfer.supply", f"totalSupply changed during a transfer: {r.value(0)} -> {r.value(6)}")
            else:
                self.add(PASS, "transfer.supply", "totalSupply is unchanged by a transfer")
        # 3. Zero amount and self-transfer must succeed and emit Transfer.
        for code, to, amount, what in (("transfer.zero", FRESH_B, 0, "amount 0"),
                                       ("transfer.self", holder, 1, "to itself")):
            r = self.invoke("transfer", [h160(holder), h160(to), integer(amount), ANY], [signer(holder)])
            ok = r.halt and r.value() is True
            ev = r.events(self.contract, "Transfer") if ok else []
            if ok and ev:
                self.add(PASS, code, f"transfer {what} returns true and emits Transfer")
            elif ok:
                self.add(FAIL, code, f"transfer {what} returned true but emitted no Transfer event; NEP-17: it MUST "
                         f"fire Transfer \"even if the amount is 0, or from and to are the same address\"")
            elif r.halt and r.value() is False:
                self.add(WARN, code, f"transfer {what} signed by the holder returned false; NEP-17 expects it to succeed "
                         f"(\"MUST return true, even if the amount is 0, or from and to are the same address\")")
            else:
                self.add(FAIL, code, f"transfer {what} signed by the holder: {r.outcome()}; NEP-17 allows this "
                         f"transfer, and \"if the transfer is not processed, the function MUST return false\" "
                         f"(only a negative amount or a malformed address may throw)")
        # 4. More than the balance: MUST return false (not FAULT).
        r = self.invoke("transfer", [h160(holder), h160(FRESH_B), integer(bal + 1), ANY], [signer(holder)])
        if r.halt and r.value() is False:
            self.add(PASS, "transfer.insufficient", "transfer of more than the balance returns false")
        else:
            self.add(FAIL, "transfer.insufficient", f"transfer of balance+1 signed by the holder: {r.outcome()}; "
                     f"NEP-17: it MUST return false")
        # 5. Negative amount: SHOULD throw.
        r = self.invoke("transfer", [h160(holder), h160(FRESH_B), integer(-1), ANY], [signer(holder)])
        if not r.halt:
            self.add(PASS, "transfer.negative", "transfer of a negative amount throws")
        elif r.value() is True:
            self.add(FAIL, "transfer.negative", "transfer of amount -1 returned true: a negative transfer is accepted")
        else:
            self.add(WARN, "transfer.negative", f"transfer of amount -1: {r.outcome()}; NEP-17 says it SHOULD throw")
        # 6. Receiver is a contract without onNEP17Payment: the call MUST be made, so the transfer FAULTs.
        r = self.invoke("transfer", [h160(holder), h160(CRYPTOLIB), integer(1), ANY], [signer(holder)])
        if not r.halt and "onNEP17Payment" in (r.exception or ""):
            self.add(PASS, "transfer.callback", "transfer to a contract calls its onNEP17Payment (it FAULTs when the "
                     "receiver has none)")
        elif r.halt and r.value() is True:
            self.add(FAIL, "transfer.callback", "transfer to a contract without onNEP17Payment (CryptoLib) succeeded: "
                     "the token does not call onNEP17Payment (MUST), so contracts cannot react to or refuse payments")
        else:
            self.add(WARN, "transfer.callback", f"transfer to a contract without onNEP17Payment: {r.outcome()}; "
                     f"expected a FAULT from the missing onNEP17Payment")
        return self.findings

    # -- NEP-11 ---------------------------------------------------------------------
    def nep11(self) -> list[Finding]:
        decimals = self.basics("NEP-11")
        divisible = self.has("balanceOf", 2)
        if decimals is not None and not divisible and decimals != 0:
            self.add(WARN, "decimals.nondivisible", f"non-divisible NFT but decimals() = {decimals} (SHOULD be 0)")
        token_id = None
        if self.has("tokens", 0):
            r, token_id = self.first_of_iterator("tokens", [])
            if not r.halt and "ASSERT" not in (r.exception or "").upper():
                self.add(FAIL, "tokens.fault", f"tokens() FAULTs: {r.exception}")
            elif token_id is None and self.supply:
                self.add(WARN, "tokens.empty", f"tokens() yields nothing although totalSupply() = {self.supply}; "
                         f"NEP-11 says it returns every token minted, so indexers and marketplaces see no tokens")
        if token_id is None and self.holder:
            r, token_id = self.first_of_iterator("tokensOf", [hash_to_le(self.holder)])
        if token_id is None:
            self.notes.append("no token id found (tokens() empty or absent and no --holder): ownership and transfer "
                              "probes skipped")
            return self.findings
        if len(token_id) > 64:
            self.add(WARN, "tokenid.length", f"token id is {len(token_id)} bytes; NEP-11 says ids SHOULD be at most 64")
        self.notes.append(f"token id used: {_show(token_id)}")
        if divisible:
            r = self.invoke("ownerOf", [bytearray_(token_id)])
            self.add(PASS if r.halt else FAIL, "ownerof", f"ownerOf(token) on a divisible NFT: {r.outcome()}")
            self.notes.append("transfer probes cover non-divisible NEP-11 only")
            return self.findings
        r = self.invoke("ownerOf", [bytearray_(token_id)])
        owner_le = r.value() if r.halt else None
        if not (isinstance(owner_le, (bytes, bytearray)) and len(owner_le) == 20):
            self.add(FAIL, "ownerof", f"ownerOf(first token) should return a 20-byte account: {r.outcome()}")
            return self.findings
        owner = le_to_hash(bytes(owner_le))
        self.add(PASS, "ownerof", f"ownerOf(first token) = {_who(owner)}")
        b = self.invoke("balanceOf", [h160(owner)])
        if b.halt and isinstance(b.value(), int) and b.value() >= 1:
            self.add(PASS, "balanceof.owner", f"balanceOf(owner) = {b.value()}")
        else:
            self.add(FAIL, "balanceof.owner", f"balanceOf(owner of a token) should be at least 1: {b.outcome()}")
        tr, tok = self.first_of_iterator("tokensOf", [bytes(owner_le)])
        if tok is None:
            self.add(FAIL, "tokensof", f"tokensOf(owner) yields nothing although ownerOf says it owns a token: "
                     f"{tr.outcome()}")
        else:
            self.add(PASS, "tokensof", "tokensOf(owner) yields at least one token")
        if self.has("properties", 1):
            res = self.rpc.call("invokefunction", [self.contract, "properties", [bytearray_(token_id)]])
            p = _run(res)
            raw = (res.get("stack") or [None])[0]
            if not p.halt:
                self.add(FAIL, "properties", f"properties(token): {p.outcome()}")
            elif not isinstance(raw, dict) or raw.get("type") != "Map":
                self.add(FAIL, "properties", f"properties(token) returned {raw.get('type') if isinstance(raw, dict) else raw}"
                         f", NEP-11 says Map")
            elif "name" not in _map_keys(raw):
                self.add(WARN, "properties.name", "properties(token) has no \"name\" key (NEP-11 lists it as required)")
            else:
                self.add(PASS, "properties", "properties(token) returns a Map with \"name\"")
        # transfers
        r = self.invoke("transfer", [h160(FRESH_B), bytearray_(token_id), ANY])
        if r.halt and r.value() is True:
            self.add(FAIL, "transfer.nowitness", "transfer(probe account, token) with NO signer returned true: anyone "
                     "can take anyone's NFT")
        elif r.halt and r.value() is False:
            self.add(PASS, "transfer.nowitness", "transfer without the owner's witness returns false")
        else:
            self.add(WARN, "transfer.nowitness", f"transfer without the owner's witness: {r.outcome()}; NEP-11 says it "
                     f"SHOULD return false")
        r = self.script([("transfer", [hash_to_le(FRESH_B), bytes(token_id), None]),
                         ("ownerOf", [bytes(token_id)]),
                         ("balanceOf", [hash_to_le(FRESH_B)])], [signer(owner)])
        if not (r.halt and r.value(0) is True):
            self.add(FAIL, "transfer.ok", f"transfer(probe account, token) signed by the owner: {r.outcome()}")
        else:
            ev = r.events(self.contract, "Transfer")
            want = [bytes(owner_le), hash_to_le(FRESH_B), 1, bytes(token_id)]
            if ev == [want]:
                self.add(PASS, "transfer.ok", "transfer by the owner returns true and emits exactly "
                         "Transfer(owner, to, 1, tokenId)")
            else:
                self.add(FAIL, "transfer.event", f"transfer by the owner emitted {[_args(e) for e in ev] or 'no Transfer'}, "
                         f"expected exactly one Transfer({_who(owner)}, {_who(FRESH_B)}, 1, tokenId)")
            if r.value(1) == hash_to_le(FRESH_B) and r.value(2) == 1:
                self.add(PASS, "transfer.owner", "after the transfer ownerOf = receiver and balanceOf(receiver) = 1")
            else:
                self.add(FAIL, "transfer.owner", f"after the transfer ownerOf = {_show(r.value(1))}, "
                         f"balanceOf(receiver) = {r.value(2)}")
        r = self.invoke("transfer", [h160(CRYPTOLIB), bytearray_(token_id), ANY], [signer(owner)])
        if not r.halt and "onNEP11Payment" in (r.exception or ""):
            self.add(PASS, "transfer.callback", "transfer to a contract calls its onNEP11Payment")
        elif r.halt and r.value() is True:
            self.add(FAIL, "transfer.callback", "transfer to a contract without onNEP11Payment (CryptoLib) succeeded: "
                     "the token does not call onNEP11Payment (MUST)")
        else:
            self.add(WARN, "transfer.callback", f"transfer to a contract without onNEP11Payment: {r.outcome()}")
        return self.findings


def _map_keys(item: dict[str, Any]) -> list[str]:
    out = []
    for kv in item.get("value") or []:
        k = kv.get("key") or {}
        try:
            out.append(b64d(k.get("value") or "").decode("utf-8", "replace") if k.get("type") == "ByteString"
                       else str(k.get("value")))
        except (ValueError, TypeError):
            pass
    return out


def _int(v: Any) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


def _outcome_at(r: Run, i: int) -> str:
    if not r.halt:
        return r.outcome()
    return f"HALT, returned {_show(r.value(i))}"


def _who(h: str) -> str:
    return le_to_address(hash_to_le(h))


def _args(ev: list[Any]) -> str:
    return "(" + ", ".join(_show(x) for x in ev) + ")"


__all__ = ["Prober", "probe_account", "FRESH_A", "FRESH_B", "CRYPTOLIB", "as_int"]
