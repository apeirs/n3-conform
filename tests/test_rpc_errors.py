"""A node error must never turn into a skipped check, a note or a different finding: the run stops with exit 2.

0.2.1 hid a real bug this way: neo-go 0.124 refused its findstorage start ("illegal base64"), the error became the
note "findstorage not available", and every signed transfer probe was skipped while the verdict still printed.
"""

import json
import unittest

from helpers import fixture_path, replay, run_cli

from n3conform.conform import check_deployed, manifest_lookup
from n3conform.probes import Prober
from n3conform.rpc import ReplayRpc, RpcError

GAS = "0xd2a4cff31913016155e38e474a2c06d08be276cf"
INTERNAL = (-32603, "Internal error")


class Failing:
    """A recorded tape whose answers to `method` (and params matching `when`) become a node error."""

    def __init__(self, name, method, code=INTERNAL[0], message=INTERNAL[1], when=lambda p: True):
        self.inner, self.method, self.err, self.when = replay(name), method, (code, message), when
        self.lanes = 1

    def _fails(self, m, p):
        return m == self.method and self.when(p)

    def call(self, method, params=()):
        if self._fails(method, params):
            raise RpcError(f"{method}: {self.err[1]}", self.err[0])
        return self.inner.call(method, params)

    def batch(self, requests, lane=0):
        out = self.inner.batch(requests, lane)
        return [RpcError(f"{m}: {self.err[1]}", self.err[0]) if self._fails(m, p) else r
                for (m, p), r in zip(requests, out)]


class ProbeErrors(unittest.TestCase):
    def test_probe_error_stops_the_check(self):
        rpc = Failing("gas.json", "invokescript")
        with self.assertRaises(RpcError):
            check_deployed(rpc, "gas")

    def test_findstorage_error_is_not_a_note(self):
        # Any findstorage error other than "method not found" is a node failure, not a missing feature.
        rpc = Failing("gas.json", "findstorage", -32602, "Invalid params invalid start: illegal base64 data")
        with self.assertRaises(RpcError):
            Prober(rpc, GAS, {}).find_holder()

    def test_findstorage_missing_on_the_node_is_a_note(self):
        rpc = Failing("gas.json", "findstorage", -32601, "Method not found")
        p = Prober(rpc, GAS, {})
        self.assertEqual(p.find_holder(), (None, 0))
        self.assertTrue(any("findstorage not available" in n and "--holder" in n for n in p.notes), p.notes)


class LookupErrors(unittest.TestCase):
    def test_unknown_contract_is_none(self):
        rpc = Failing("gas.json", "getcontractstate", -102, "Unknown contract")
        self.assertIsNone(manifest_lookup(rpc)("0x" + "00" * 20))

    def test_node_error_is_raised(self):
        # 0.3.0 read a failed lookup as "not deployed": a call to a safe method then became WARN permission.missing.
        rpc = Failing("gas.json", "getcontractstate")
        with self.assertRaises(RpcError):
            manifest_lookup(rpc)("0x" + "00" * 20)


class ScanErrors(unittest.TestCase):
    def tape(self, code, message):
        with open(fixture_path("scan_1_60.json"), encoding="utf-8") as fh:
            tape = json.load(fh)
        key = json.dumps(["getcontractstate", [5]], sort_keys=True, separators=(",", ":"))
        tape[key] = {"__error__": f"getcontractstate: {message}", "code": code}
        return ReplayRpc(tape)

    def run_scan(self, rpc):
        import n3conform.cli as cli
        orig = cli._rpc
        cli._rpc = lambda args: rpc
        try:
            return run_cli("scan", "--ids", "1-60")
        finally:
            cli._rpc = orig

    def test_node_error_is_not_counted_as_missing(self):
        code, out, err = self.run_scan(self.tape(*INTERNAL))
        self.assertEqual(code, 2)
        self.assertIn("Internal error", err)
        self.assertNotIn("not found", out)

    def test_unknown_contract_is_counted_as_missing(self):
        code, out, _ = self.run_scan(self.tape(-102, "Unknown contract"))
        self.assertEqual(code, 0)
        self.assertIn("3 id(s) not found", out)

    def test_probe_error_fails_the_scan(self):
        code, _, err = run_cli("scan", "--ids", "-6", "--probe", "--replay", fixture_path("gas.json"))
        self.assertEqual(code, 0, err)
        import n3conform.cli as cli
        orig = cli._rpc
        cli._rpc = lambda args: Failing("gas.json", "invokescript")
        try:
            code, out, err = run_cli("scan", "--ids", "-6", "--probe")
        finally:
            cli._rpc = orig
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


class CliErrors(unittest.TestCase):
    def test_check_exits_2_on_a_probe_error(self):
        import n3conform.cli as cli
        orig = cli._rpc
        cli._rpc = lambda args: Failing("gas.json", "invokefunction")
        try:
            code, out, err = run_cli("check", "gas")
        finally:
            cli._rpc = orig
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("Internal error", err)


if __name__ == "__main__":
    unittest.main()
