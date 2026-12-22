"""What the bytecode can do, per ABI method, and the paths that are certain to FAULT.

For each manifest method we walk every instruction reachable from its offset (following jumps, CALLs,
TRY handlers and PUSHA function pointers) and collect the syscalls, CALLT tokens, constant
System.Contract.Call targets and Runtime.Notify event names on those paths. That is an over-approximation
("can reach"), so the findings say "can" and only rule-breaking facts are FAIL.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .codec import le_to_hash
from .nef import Nef, flags_text
from .report import FAIL, INFO, PASS, WARN, Finding
from .vm import SYSCALLS, DisassemblyError, Instr, disassemble

CONTRACT_MANAGEMENT = "0xfffdc93764dbaddd97c48f252a53ea4643faa3fd"
NATIVE_NAMES = {
    "0xfffdc93764dbaddd97c48f252a53ea4643faa3fd": "ContractManagement",
    "0xacce6fd80d44e1796aa0c2c625e9e4e0ce39efc0": "StdLib",
    "0x726cb6e0cd8628a1350a611384688911ab75f51b": "CryptoLib",
    "0xda65b600f7124ce6c79950c1772a36403104f2be": "LedgerContract",
    "0xef4073a0f2b305a38ec4050e4d3d28bc40ea63f5": "NeoToken",
    "0xd2a4cff31913016155e38e474a2c06d08be276cf": "GasToken",
    "0xcc5e4edd9f5f8dba8bb65734541df7a1c081c67b": "PolicyContract",
    "0x49cf4e5378ffcd4dec034fd98a174c5491e395e2": "RoleManagement",
    "0xfe924b7cfe89ddd271abaf7210a80a7e11178758": "OracleContract",
    "0xc1e14f19c3e60d0b9244d06dd7ba9b113135ec3b": "Notary",
    "0x156326f25b1b5d839a4d326aeaa75383c9563ac1": "Treasury",
    "0x93463501fc72d6a55ba38ead9c8b1ae91b15c2bb": "TemporaryStorage",  # from the Huyao hardfork
}

WRITES = {"System.Storage.Put", "System.Storage.Delete", "System.Storage.Local.Put", "System.Storage.Local.Delete"}
AUTH = {"System.Runtime.CheckWitness", "System.Crypto.CheckSig", "System.Crypto.CheckMultisig",
        "System.Runtime.GetCallingScriptHash", "System.Runtime.CurrentSigners"}
_STOP = {"RET", "THROW", "ABORT", "ABORTMSG", "JMP", "JMP_L", "ENDFINALLY", "ENDTRY", "ENDTRY_L"}


# Safe methods of the native contracts (from getnativecontracts on mainnet, neo 3.9). Calls to a safe method
# skip the caller's permission check, so they never need a manifest permission.
NATIVE_SAFE = {
    "0xfffdc93764dbaddd97c48f252a53ea4643faa3fd": "getContract getContractById getContractHashes "
                                                  "getMinimumDeploymentFee hasMethod isContract",
    "0xacce6fd80d44e1796aa0c2c625e9e4e0ce39efc0": "*",
    "0x726cb6e0cd8628a1350a611384688911ab75f51b": "*",
    "0xda65b600f7124ce6c79950c1772a36403104f2be": "*",
    "0xef4073a0f2b305a38ec4050e4d3d28bc40ea63f5": "balanceOf decimals getAccountState getAllCandidates "
                                                  "getCandidateVote getCandidates getCommittee getCommitteeAddress "
                                                  "getGasPerBlock getNextBlockValidators getRegisterPrice symbol "
                                                  "totalSupply unclaimedGas",
    "0xd2a4cff31913016155e38e474a2c06d08be276cf": "balanceOf decimals symbol totalSupply",
    "0xcc5e4edd9f5f8dba8bb65734541df7a1c081c67b": "getAttributeFee getBlockedAccounts getExecFeeFactor "
                                                  "getExecPicoFeeFactor getFeePerByte getHardforkActivationHeight "
                                                  "getMaxTraceableBlocks getTemporaryStorageMaxTTL "
                                                  "getMaxValidUntilBlockIncrement getMillisecondsPerBlock "
                                                  "getStoragePrice getWhitelistFeeContracts isBlocked",
    "0x49cf4e5378ffcd4dec034fd98a174c5491e395e2": "getDesignatedByRole",
    "0xfe924b7cfe89ddd271abaf7210a80a7e11178758": "getPrice verify",
    "0xc1e14f19c3e60d0b9244d06dd7ba9b113135ec3b": "balanceOf expirationOf getMaxNotValidBeforeDelta verify",
    "0x156326f25b1b5d839a4d326aeaa75383c9563ac1": "*",
    "0x93463501fc72d6a55ba38ead9c8b1ae91b15c2bb": "find get getExpiration",
}


def target_info(target: str, method: str, lookup: Any = None) -> tuple[bool | None, list[str] | None]:
    """(is target.method safe?, target's group keys) -- None where unknown."""
    t = target.lower()
    if t in NATIVE_SAFE:
        safe = NATIVE_SAFE[t]
        return (safe == "*" or method in safe.split()), []
    m = lookup(t) if lookup else None
    if not isinstance(m, dict):
        return None, None
    ms = [x for x in (m.get("abi") or {}).get("methods") or [] if x.get("name") == method]
    groups = [g.get("pubkey", "") for g in m.get("groups") or []]
    if not ms:
        return None, groups
    return all(x.get("safe") for x in ms), groups


def native_name(h: str) -> str | None:
    return NATIVE_NAMES.get(h.lower())


@dataclass
class Call:
    contract: str  # 0x… hash
    method: str
    via: str  # "token #i" or "Contract.Call at N"
    offset: int


@dataclass
class Notify:
    event: str | None  # None: name not a constant just before the syscall
    nargs: int | None
    offset: int


@dataclass
class MethodFacts:
    name: str
    nparams: int
    offset: int
    safe: bool
    reach: set[int] = field(default_factory=set)
    syscalls: set[str] = field(default_factory=set)
    calls: list[Call] = field(default_factory=list)
    notifies: list[Notify] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.name}/{self.nparams}"


@dataclass
class Analysis:
    instrs: list[Instr]
    methods: list[MethodFacts]
    error: str | None = None

    def method(self, name: str, nparams: int | None = None) -> MethodFacts | None:
        for m in self.methods:
            if m.name == name and (nparams is None or m.nparams == nparams):
                return m
        return None


def _successors(ins: Instr, at: dict[int, int]) -> list[int]:
    out: list[int] = []
    n = ins.name
    if n not in _STOP:
        out.append(ins.offset + ins.size)
    if n in ("TRY", "TRY_L"):
        half = len(ins.operand) // 2
        for part in (ins.operand[:half], ins.operand[half:]):
            rel = int.from_bytes(part, "little", signed=True)
            if rel:
                out.append(ins.offset + rel)
    else:
        t = ins.jump_target()
        if t is not None:
            out.append(t)
    return [o for o in out if o in at]


def _notify_at(instrs: list[Instr], i: int) -> Notify:
    """Runtime.Notify takes (name, args array). Compilers emit the name as a constant right before the syscall,
    and the array either as `<args> PUSHn PACK` or as `NEWARRAY0 (DUP <arg> APPEND)*` (older C# compilers)."""
    name = None
    nargs = None
    if (i >= 6 and instrs[i - 1].name == "SWAP" and instrs[i - 2].name.startswith("LDLOC")
            and instrs[i - 3].name.startswith("PUSHDATA") and instrs[i - 4].name.startswith("STLOC")):
        # NeoGo: <args> PUSHn PACK STLOC x PUSHDATA name LDLOC x SWAP SYSCALL
        try:
            name = instrs[i - 3].operand.decode("utf-8")
        except UnicodeDecodeError:
            return Notify(None, None, instrs[i].offset)
        if instrs[i - 5].name == "PACK":
            try:
                v = instrs[i - 6].push_value()
                nargs = v if isinstance(v, int) and not isinstance(v, bool) else None
            except ValueError:
                nargs = None
        elif instrs[i - 5].name == "NEWARRAY0":
            nargs = 0
    elif i >= 1 and instrs[i - 1].name.startswith("PUSHDATA"):
        try:
            name = instrs[i - 1].operand.decode("utf-8")
        except UnicodeDecodeError:
            name = None
        if i >= 3 and instrs[i - 2].name == "PACK":
            try:
                v = instrs[i - 3].push_value()
                nargs = v if isinstance(v, int) and not isinstance(v, bool) else None
            except ValueError:
                nargs = None
        elif i >= 2 and instrs[i - 2].name == "NEWARRAY0":
            nargs = 0
        elif i >= 2 and instrs[i - 2].name == "APPEND":
            nargs = _count_appends(instrs, i - 2)
    return Notify(name, nargs, instrs[i].offset)


_FLOW = ("JMP", "CALL", "RET", "TRY", "ENDTRY", "THROW", "ABORT", "PACK", "NEWARRAY", "NEWSTRUCT", "UNPACK")


def _count_appends(instrs: list[Instr], j: int) -> int | None:
    """Count `DUP <one push> APPEND` groups back to a NEWARRAY0; None if the shape is anything else."""
    n = 0
    while j >= 2 and instrs[j].name == "APPEND":
        k = j - 1
        # the appended value: one instruction (a push or an argument/local load), possibly with a CONVERT
        if instrs[k].name.startswith(_FLOW):
            return None
        if instrs[k].name == "CONVERT" and k >= 1:
            k -= 1
        if instrs[k - 1].name != "DUP":
            return None
        n += 1
        j = k - 2
    if j >= 0 and instrs[j].name == "NEWARRAY0":
        return n
    return None


# Stack effects for the walk back from a Contract.Call: name -> (items popped, items pushed). Each pushed item is the
# position (0 = top) it held before the instruction, or None for a new value. Anything else ends the walk.
_STACK: dict[str, tuple[int, tuple[int | None, ...]]] = {
    "NOP": (0, ()), "SWAP": (2, (1, 0)), "DUP": (1, (0, 0)), "OVER": (2, (1, 0, 1)), "TUCK": (2, (0, 1, 0)),
    "NIP": (2, (0,)), "ROT": (3, (2, 0, 1)), "REVERSE3": (3, (2, 1, 0)), "REVERSE4": (4, (3, 2, 1, 0)),
    **dict.fromkeys("PUSH PUSHINT PUSHDATA PUSHT PUSHF PUSHNULL PUSHM PUSHA LDSFLD LDLOC LDARG NEWARRAY0 NEWSTRUCT0 "
                    "NEWMAP".split(), (0, (None,))),
    **dict.fromkeys("DROP STSFLD STLOC STARG".split(), (1, ())),
    **dict.fromkeys("CONVERT ISNULL ISTYPE NOT NZ SIZE NEGATE ABS INC DEC SIGN INVERT KEYS VALUES NEWARRAY NEWARRAY_T "
                    "NEWSTRUCT NEWBUFFER".split(), (1, (None,))),
    **dict.fromkeys("ADD SUB MUL DIV MOD POW SHL SHR AND OR XOR BOOLAND BOOLOR EQUAL NOTEQUAL NUMEQUAL NUMNOTEQUAL "
                    "LT LE GT GE MIN MAX CAT LEFT RIGHT PICKITEM HASKEY".split(), (2, (None,))),
    **dict.fromkeys("APPEND REMOVE".split(), (2, ())),
    "SETITEM": (3, ()), "SUBSTR": (3, (None,)), "WITHIN": (3, (None,)),
}


def _const_call(instrs: list[Instr], i: int, targets: set[int] = frozenset()) -> Call | None:
    """A System.Contract.Call whose hash and method are constants.

    Walks back from the syscall over straight-line code, tracking where the top two stack items (hash, method)
    were pushed, and through local variables (LDLOC back to its STLOC). That covers `<args> PUSH15 PUSHDATA method
    PUSHDATA hash` (C#, NeoGo) as well as neow3j's `PUSHDATA hash <args> SWAP PUSH15 SWAP PUSHDATA method SWAP`.
    `targets`: offsets other code jumps to.
    """
    # where the hash and the method are (a stack position, or ("loc", n) for local n); their constant once found
    pos: list[Any] = [0, 1]
    val: list[Any] = [None, None]
    for j in range(i - 1, max(i - 65, -1), -1):
        if instrs[j + 1].offset in targets:
            return None  # another path joins here
        ins = instrs[j]
        eff = _STACK.get(ins.name) or _STACK.get(ins.name.rstrip("0123456789"))
        if ins.name in ("PACK", "PACKSTRUCT") and j > 0:
            try:
                n = instrs[j - 1].push_value()
            except ValueError:
                return None
            eff = (n + 1, (None,)) if isinstance(n, int) and not isinstance(n, bool) else None
        if eff is None and any(v is None and not isinstance(p, tuple) for p, v in zip(pos, val)):
            return None  # only a value held in a local can be followed past an instruction not in _STACK
        pops, out = eff or (0, ())
        for k in (0, 1):
            if val[k] is not None:
                continue
            if isinstance(pos[k], tuple):
                if ins.name.startswith("STLOC") and ("loc", _slot(ins)) == pos[k]:
                    pos[k] = 0
            elif pos[k] >= len(out):
                pos[k] += pops - len(out)
            elif out[pos[k]] is not None:
                pos[k] = out[pos[k]]
            elif ins.name.startswith("LDLOC"):
                pos[k] = ("loc", _slot(ins))
            elif ins.name.startswith("PUSHDATA"):
                val[k] = ins.push_value()
            else:
                return None  # not a constant
        if None not in val:
            break
    h, m = val
    if h is None or m is None or len(h) != 20:
        return None
    try:
        method = m.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return Call(le_to_hash(h), method, f"Contract.Call at {instrs[i].offset}", instrs[i].offset)


def _origin(instrs: list[Instr], i: int, pos: int, targets: set[int], tokens: list = ()) -> Instr | None:
    """The instruction that pushed the item at stack position `pos` (0 = top) just before instrs[i].

    Same walk as _const_call: straight-line code only, through locals (LDLOC back to its STLOC) and over CALLT
    (its method token gives the stack effect). None when another path joins, or an instruction with an unknown
    stack effect computes the item.
    """
    where: Any = pos
    for j in range(i - 1, max(i - 65, -1), -1):
        if instrs[j + 1].offset in targets:
            return None
        ins = instrs[j]
        if isinstance(where, tuple):
            if ins.name.startswith("STLOC") and _slot(ins) == where[1]:
                where = 0
            continue
        eff = _STACK.get(ins.name) or _STACK.get(ins.name.rstrip("0123456789"))
        if ins.name == "CALLT" and int.from_bytes(ins.operand, "little") < len(tokens):
            t = tokens[int.from_bytes(ins.operand, "little")]
            eff = (t.paramcount, (None,) if t.hasreturnvalue else ())
        if eff is None:
            return None
        pops, out = eff
        if where >= len(out):
            where += pops - len(out)
        elif out[where] is not None:
            where = out[where]
        elif ins.name.startswith("LDLOC"):
            where = ("loc", _slot(ins))
        else:
            return ins
    return None


def _null_message(instrs: list[Instr], k: int, targets: set[int], callers: dict[int, list[int]],
                  tokens: list = ()) -> tuple[int, int | None] | None:
    """Does ABORTMSG/ASSERTMSG at instrs[k] get a constant Null message? (PUSHNULL offset, call offset or None).

    Follows the message back to its PUSH, and one call level up when it is an argument of the enclosing function
    (a compiled `Assert(cond, msg)` helper): every CALL into that function is checked.
    """
    src = _origin(instrs, k, 0, targets, tokens)
    if src is None:
        return None
    if src.name == "PUSHNULL":
        return src.offset, None
    if not src.name.startswith("LDARG"):
        return None
    e = k
    while e >= 0 and instrs[e].name != "INITSLOT":
        e -= 1
    for c in callers.get(instrs[e].offset, []) if e >= 0 else []:
        arg = _origin(instrs, c, _slot(src), targets, tokens)
        if arg is not None and arg.name == "PUSHNULL":
            return arg.offset, instrs[c].offset
    return None


def removes_in_try(a: Analysis) -> list[tuple[int, int, int]]:
    """Reachable REMOVEs that run while a TRY with a catch handler is active: (REMOVE, TRY, catch) offsets.

    The protected block of `TRY catch finally` is the code from the TRY up to its catch handler; a REMOVE counts
    when it lies in that block or in a function CALLed from it (followed transitively). The innermost TRY is named.
    Handlers in other contracts, CALLA targets and catch-less TRYs (a finally rethrows) are not followed.
    """
    reach = set().union(*(mf.reach for mf in a.methods)) if a.methods else set()
    at = {ins.offset: k for k, ins in enumerate(a.instrs)}
    hits: dict[int, tuple[int, int, int]] = {}
    tries = []
    for ins in a.instrs:
        if ins.name in ("TRY", "TRY_L") and ins.offset in reach:
            rel = int.from_bytes(ins.operand[:len(ins.operand) // 2], "little", signed=True)
            if rel > 0:
                tries.append((ins.offset, ins.offset + rel))
    for t, catch in sorted(tries, key=lambda x: x[1] - x[0], reverse=True):  # inner TRYs overwrite outer ones
        seen: set[int] = set()
        todo = [ins.offset for ins in a.instrs if t < ins.offset < catch]
        while todo:
            off = todo.pop()
            if off in seen or off not in at:
                continue
            seen.add(off)
            ins = a.instrs[at[off]]
            if ins.name == "REMOVE" and off in reach:
                hits[off] = (off, t, catch)
            if t < off < catch:
                if ins.name in ("CALL", "CALL_L"):
                    todo.append(ins.jump_target())
            else:
                todo.extend(_successors(ins, at))
    return sorted(hits.values())


def _slot(ins: Instr) -> int:
    """The local variable index of an LDLOC/STLOC (LDLOC0..6, or LDLOC with an operand)."""
    return ins.operand[0] if ins.operand else int(ins.name[5:])


def _jump_targets(instrs: list[Instr]) -> set[int]:
    out = {t for ins in instrs if (t := ins.jump_target()) is not None}
    for ins in instrs:
        if ins.name in ("TRY", "TRY_L"):
            half = len(ins.operand) // 2
            out |= {ins.offset + int.from_bytes(p, "little", signed=True) for p in (ins.operand[:half], ins.operand[half:])}
    return out


def analyse(nef: Nef, manifest: dict[str, Any]) -> Analysis:
    try:
        instrs = disassemble(nef.script)
    except DisassemblyError as exc:
        return Analysis([], [], str(exc))
    at = {ins.offset: k for k, ins in enumerate(instrs)}
    targets = _jump_targets(instrs)
    methods: list[MethodFacts] = []
    for m in (manifest.get("abi") or {}).get("methods") or []:
        mf = MethodFacts(m.get("name", "?"), len(m.get("parameters") or []), int(m.get("offset", -1)), bool(m.get("safe")))
        methods.append(mf)
        if mf.offset not in at:
            continue
        todo = [mf.offset]
        while todo:
            off = todo.pop()
            if off in mf.reach:
                continue
            mf.reach.add(off)
            k = at[off]
            ins = instrs[k]
            if ins.name == "SYSCALL":
                sc = SYSCALLS.get(ins.operand, "unknown 0x" + ins.operand.hex())
                mf.syscalls.add(sc)
                if sc == "System.Runtime.Notify":
                    mf.notifies.append(_notify_at(instrs, k))
                elif sc == "System.Contract.Call":
                    c = _const_call(instrs, k, targets)
                    if c:
                        mf.calls.append(c)
            elif ins.name == "CALLT":
                idx = int.from_bytes(ins.operand, "little")
                if idx < len(nef.tokens):
                    t = nef.tokens[idx]
                    mf.calls.append(Call(t.hash, t.method, f"token #{idx}", ins.offset))
            todo.extend(_successors(ins, at))
    return Analysis(instrs, methods)


# -- permission rules ---------------------------------------------------------------
def permitted(manifest: dict[str, Any], target: str, method: str, target_groups: list[str] | None = None) -> bool | None:
    """Does the manifest allow calling target.method? None when it depends on the target's groups (unknown)."""
    unknown = False
    for p in manifest.get("permissions") or []:
        c = p.get("contract")
        ms = p.get("methods")
        method_ok = ms == "*" or (isinstance(ms, list) and method in ms)
        if not method_ok:
            continue
        if c == "*" or (isinstance(c, str) and c.lower() == target.lower()):
            return True
        if isinstance(c, str) and len(c) == 66:  # a group public key
            if target_groups is None:
                unknown = True
            elif c.lower() in (g.lower() for g in target_groups):
                return True
    return None if unknown else False


def check(nef: Nef, manifest: dict[str, Any], local: bool = False,
          lookup: Any = None) -> tuple[list[Finding], Analysis]:
    """Offline checks. `lookup(hash) -> manifest | None` resolves called contracts (deployed mode)."""
    out: list[Finding] = []
    # NEF itself
    if not nef.checksum_ok():
        out.append(Finding(FAIL, "nef", "nef.checksum",
                           f"NEF checksum 0x{nef.checksum:08x} is wrong (computed 0x{nef.computed_checksum():08x}); "
                           f"ContractManagement will refuse to deploy it"))
    out.append(Finding(INFO, "nef", "nef.compiler", f"compiled by {nef.compiler or '(empty)'}"
                       + (f", source {nef.source}" if nef.source else ", no source link in the NEF")))
    a = analyse(nef, manifest)
    if a.error:
        out.append(Finding(FAIL, "bytecode", "bytecode.disasm", f"script does not disassemble: {a.error}"))
        return out, a
    at = {ins.offset for ins in a.instrs}
    for mf in a.methods:
        if mf.offset not in at:
            out.append(Finding(FAIL, "manifest", "abi.offset",
                               f"method {mf.label} starts at offset {mf.offset}, which is not an instruction "
                               f"(script is {len(nef.script)} bytes); every call to it FAULTs"))

    # Events: emitted vs declared (enforced since HF_Basilisk)
    events = {e.get("name"): len(e.get("parameters") or []) for e in (manifest.get("abi") or {}).get("events") or []}
    seen: dict[tuple[str | None, int | None, int], list[str]] = {}
    for mf in a.methods:
        for n in mf.notifies:
            seen.setdefault((n.event, n.nargs, n.offset), []).append(mf.label)
    emitted = set()
    for (ev, nargs, off), by in sorted(seen.items(), key=lambda kv: kv[0][2]):
        if ev is None:
            continue
        emitted.add(ev)
        who = ", ".join(sorted(set(by))[:3])
        if ev not in events:
            out.append(Finding(FAIL, "bytecode", "event.undeclared",
                               f"Runtime.Notify({ev!r}) at offset {off} (reachable from {who}): {ev!r} is not declared "
                               f"in the manifest, so that path FAULTs (enforced since the Basilisk hardfork)",
                               {"offset": off, "event": ev}))
        elif nargs is not None and nargs != events[ev]:
            out.append(Finding(FAIL, "bytecode", "event.arity",
                               f"Runtime.Notify({ev!r}) at offset {off} (reachable from {who}) passes {nargs} argument(s); "
                               f"the manifest declares {events[ev]}, so that path FAULTs",
                               {"offset": off, "event": ev}))
    dyn = sum(1 for k in seen if k[0] is None)
    for ev in events:
        if ev not in emitted and not dyn:
            out.append(Finding(INFO, "bytecode", "event.unused", f"event {ev!r} is declared but never emitted by the code"))

    # Safe methods run with read-only call flags
    for mf in a.methods:
        if not mf.safe:
            continue
        bad = sorted(s for s in mf.syscalls if s in WRITES or s == "System.Runtime.Notify")
        if bad:
            out.append(Finding(WARN, "bytecode", "safe.writes",
                               f"{mf.label} is marked safe but can reach {', '.join(bad)}; safe methods run read-only, "
                               f"so that path FAULTs"))

    # Calls the manifest does not permit
    flagged: set[tuple[str, str]] = set()
    for mf in a.methods:
        for c in mf.calls:
            if (c.contract, c.method) in flagged:
                continue
            safe, groups = target_info(c.contract, c.method, lookup)
            if safe:
                continue  # safe methods skip the caller's permission check
            ok = permitted(manifest, c.contract, c.method, groups)
            if ok is False:
                flagged.add((c.contract, c.method))
                name = native_name(c.contract) or c.contract
                if safe is False:
                    out.append(Finding(FAIL, "manifest", "permission.missing",
                                       f"{mf.label} calls {name}.{c.method} ({c.via}) but the manifest permissions do "
                                       f"not allow it, so that call FAULTs"))
                else:
                    out.append(Finding(WARN, "manifest", "permission.missing",
                                       f"{mf.label} calls {name}.{c.method} ({c.via}), which the manifest permissions "
                                       f"do not allow; that call FAULTs unless the target method is safe"))
    for i, t in enumerate(nef.tokens):
        if t.callflags & ~0x0F:
            out.append(Finding(FAIL, "nef", "token.flags", f"token #{i} {t.method} has invalid call flags {t.callflags}"))

    # ABORTMSG/ASSERTMSG with a Null message (neo-vm#620, #622)
    reach = set().union(*(mf.reach for mf in a.methods)) if a.methods else set()
    targets = _jump_targets(a.instrs)
    callers: dict[int, list[int]] = {}
    for k, ins in enumerate(a.instrs):
        if ins.name in ("CALL", "CALL_L"):
            callers.setdefault(ins.jump_target(), []).append(k)
    for k, ins in enumerate(a.instrs):
        if ins.name not in ("ABORTMSG", "ASSERTMSG") or ins.offset not in reach:
            continue
        hit = _null_message(a.instrs, k, targets, callers, nef.tokens)
        if hit is None:
            continue
        where = f"PUSHNULL at {hit[0]}" + (f", passed by the call at {hit[1]}" if hit[1] is not None else "")
        who = ", ".join(sorted(mf.label for mf in a.methods if ins.offset in mf.reach)[:3])
        if ins.name == "ASSERTMSG":
            out.append(Finding(WARN, "bytecode", "msg.null",
                               f"ASSERTMSG at offset {ins.offset} (reachable from {who}) gets a Null message ({where}): "
                               f"a passing assertion with a Null message FAULTs on Neo.VM builds without neo-vm#620, and "
                               f"neo-vm#622 proposes that any Null message FAULT from the Iara hardfork; pass a string",
                               {"offset": ins.offset, "null_at": hit[0], "call_at": hit[1]}))
        else:
            out.append(Finding(INFO, "bytecode", "msg.null",
                               f"ABORTMSG at offset {ins.offset} (reachable from {who}) gets a Null message ({where}): "
                               f"it FAULTs with an empty reason (neo-vm#622 proposes allowing only strings)",
                               {"offset": ins.offset, "null_at": hit[0], "call_at": hit[1]}))

    # REMOVE that a catch block of this contract could catch (neo-vm#618)
    for (rm, t, catch) in removes_in_try(a):
        who = ", ".join(sorted(mf.label for mf in a.methods if t in mf.reach)[:3])
        out.append(Finding(INFO, "bytecode", "remove.try",
                           f"REMOVE at offset {rm} can run inside the TRY at {t} (reachable from {who}), whose catch is "
                           f"at {catch}: an out-of-range array index FAULTs the transaction today, past the catch; "
                           f"neo-vm#618 proposes making it catchable at a future hardfork, so the catch block would run",
                           {"offset": rm, "try_at": t, "catch_at": catch}))

    # Who can replace or destroy the contract
    for op in ("update", "destroy"):
        holders = [mf for mf in a.methods if any(c.contract == CONTRACT_MANAGEMENT and c.method == op for c in mf.calls)]
        for mf in holders:
            auth = sorted(s.split(".")[-1] for s in mf.syscalls & AUTH)
            if auth:
                out.append(Finding(INFO, "bytecode", f"{op}.guarded",
                                   f"{'upgradeable' if op == 'update' else 'destroyable'}: {mf.label} can call "
                                   f"ContractManagement.{op}; a witness/caller check ({', '.join(auth)}) is on its paths"))
            else:
                out.append(Finding(WARN, "bytecode", f"{op}.unguarded",
                                   f"{mf.label} can call ContractManagement.{op} and no witness or caller check "
                                   f"(CheckWitness, CheckSig, GetCallingScriptHash) is reachable from it: verify who can "
                                   f"{'replace' if op == 'update' else 'destroy'} this contract"))

    # Token-specific static facts
    tr = a.method("transfer", 4) or a.method("transfer", 3)
    if tr is not None:
        if not any(n.event == "Transfer" for n in tr.notifies) and not any(n.event is None for n in tr.notifies):
            out.append(Finding(WARN, "bytecode", "transfer.no_event",
                               f"{tr.label} never emits a Transfer event on any path: fine only if it never "
                               f"succeeds (a soulbound token); a transfer that returns true MUST emit Transfer"))
        if not tr.syscalls & AUTH:
            out.append(Finding(WARN, "bytecode", "transfer.no_witness",
                               f"{tr.label}: no CheckWitness or caller check is reachable; see the probes for whether "
                               f"anyone can move anyone's tokens"))
    perms = manifest.get("permissions") or []
    if any(p.get("contract") == "*" and p.get("methods") == "*" for p in perms):
        out.append(Finding(INFO, "manifest", "permission.wildcard", "permissions: may call any method of any contract"))
    if manifest.get("trusts") == "*":
        out.append(Finding(INFO, "manifest", "trusts.wildcard", "trusts: every contract (wallets may skip prompts for it)"))
    if not local:
        nsys = sorted({s for mf in a.methods for s in mf.syscalls})
        out.append(Finding(PASS, "bytecode", "bytecode.walk",
                           f"walked {len(a.instrs)} instructions from {len(a.methods)} ABI method(s); "
                           f"{len(nef.tokens)} method token(s), {len(nsys)} distinct syscall(s)"))
    return out, a


def describe_calls(a: Analysis) -> list[str]:
    """One line per external call target, for the report."""
    seen: dict[tuple[str, str], set[str]] = {}
    for mf in a.methods:
        for c in mf.calls:
            seen.setdefault((c.contract, c.method), set()).add(mf.label)
    rows = []
    for (h, m), by in sorted(seen.items(), key=lambda kv: (native_name(kv[0][0]) or "~" + kv[0][0], kv[0][1])):
        rows.append(f"{native_name(h) or h}.{m}  <- {', '.join(sorted(by)[:4])}{' …' if len(by) > 4 else ''}")
    return rows


__all__ = ["analyse", "check", "permitted", "describe_calls", "native_name", "flags_text"]
