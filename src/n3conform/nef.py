"""NEF (Neo Executable Format) files: parse the binary form, rebuild it from RPC JSON, verify the checksum.

Layout (neo-project/neo src/Neo/SmartContract/NefFile.cs):
magic u32 | compiler 64 bytes | source var-string | 0x00 | tokens var-array | 0x0000 | script var-bytes | checksum u32
MethodToken: hash 20 | method var-string | paramcount u16 | hasreturnvalue bool | callflags u8
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from typing import Any

from .codec import hash_to_le, le_to_hash

MAGIC = 0x3346454E  # "NEF3"

CALL_FLAGS = {"None": 0, "ReadStates": 1, "WriteStates": 2, "AllowCall": 4, "AllowNotify": 8,
              "States": 3, "ReadOnly": 5, "All": 15}


class NefError(ValueError):
    pass


def flags_from_text(v: Any) -> int:
    """'All' / 'ReadStates, AllowCall' / 15 -> int."""
    if isinstance(v, int):
        return v
    total = 0
    for part in str(v).replace("|", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if part not in CALL_FLAGS:
            raise NefError(f"unknown call flag {part!r}")
        total |= CALL_FLAGS[part]
    return total


def flags_text(v: int) -> str:
    for name in ("All", "ReadOnly", "States", "None"):
        if v == CALL_FLAGS[name]:
            return name
    return ", ".join(n for n in ("ReadStates", "WriteStates", "AllowCall", "AllowNotify") if v & CALL_FLAGS[n])


@dataclass(frozen=True)
class MethodToken:
    hash: str  # 0x… big-endian
    method: str
    paramcount: int
    hasreturnvalue: bool
    callflags: int


@dataclass
class Nef:
    compiler: str
    source: str
    tokens: list[MethodToken] = field(default_factory=list)
    script: bytes = b""
    checksum: int = 0
    magic: int = MAGIC

    def body(self) -> bytes:
        """Everything the checksum covers."""
        out = bytearray()
        out += self.magic.to_bytes(4, "little")
        comp = self.compiler.encode()
        if len(comp) > 64:
            raise NefError("compiler field longer than 64 bytes")
        out += comp.ljust(64, b"\0")
        out += _var_bytes(self.source.encode())
        out += b"\0"
        out += _var_int(len(self.tokens))
        for t in self.tokens:
            out += hash_to_le(t.hash)
            out += _var_bytes(t.method.encode())
            out += t.paramcount.to_bytes(2, "little")
            out += b"\1" if t.hasreturnvalue else b"\0"
            out += bytes([t.callflags])
        out += b"\0\0"
        out += _var_bytes(self.script)
        return bytes(out)

    def computed_checksum(self) -> int:
        return int.from_bytes(hashlib.sha256(hashlib.sha256(self.body()).digest()).digest()[:4], "little")

    def checksum_ok(self) -> bool:
        return self.computed_checksum() == self.checksum

    def to_bytes(self) -> bytes:
        return self.body() + self.checksum.to_bytes(4, "little")

    @classmethod
    def from_json(cls, j: dict[str, Any]) -> "Nef":
        tokens = [
            MethodToken(t["hash"], t["method"], int(t["paramcount"]), bool(t["hasreturnvalue"]),
                        flags_from_text(t["callflags"]))
            for t in j.get("tokens") or []
        ]
        return cls(j.get("compiler") or "", j.get("source") or "", tokens, base64.b64decode(j.get("script") or ""),
                   int(j.get("checksum") or 0), int(j.get("magic") or MAGIC))

    @classmethod
    def from_bytes(cls, b: bytes) -> "Nef":
        r = _Reader(b)
        magic = r.u(4)
        if magic != MAGIC:
            raise NefError(f"not a NEF file (magic 0x{magic:08x})")
        compiler = r.take(64).rstrip(b"\0").decode("utf-8", "replace")
        source = r.var_bytes(256).decode("utf-8", "replace")
        if r.take(1) != b"\0":
            raise NefError("reserved byte after source is not zero")
        tokens = []
        for _ in range(r.var_int(128)):
            h = le_to_hash(r.take(20))
            m = r.var_bytes(32).decode("utf-8", "replace")
            tokens.append(MethodToken(h, m, r.u(2), r.take(1) != b"\0", r.u(1)))
        if r.take(2) != b"\0\0":
            raise NefError("reserved u16 after tokens is not zero")
        script = r.var_bytes(512 * 1024)
        checksum = r.u(4)
        if r.i != len(b):
            raise NefError(f"{len(b) - r.i} trailing byte(s) after the checksum")
        return cls(compiler, source, tokens, script, checksum, magic)


def _var_int(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _var_bytes(b: bytes) -> bytes:
    return _var_int(len(b)) + b


class _Reader:
    def __init__(self, b: bytes):
        self.b = b
        self.i = 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise NefError("truncated NEF file")
        out = self.b[self.i : self.i + n]
        self.i += n
        return out

    def u(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")

    def var_int(self, limit: int) -> int:
        first = self.u(1)
        n = first if first < 0xFD else self.u({0xFD: 2, 0xFE: 4, 0xFF: 8}[first])
        if n > limit:
            raise NefError(f"length {n} exceeds limit {limit}")
        return n

    def var_bytes(self, limit: int) -> bytes:
        return self.take(self.var_int(limit))
