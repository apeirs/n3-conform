"""A node error must never turn into a skipped check, a note or a different finding: the run stops with exit 2.

0.2.1 hid a real bug this way: neo-go 0.124 refused its findstorage start ("illegal base64"), the error became the
note "findstorage not available", and every signed transfer probe was skipped while the verdict still printed.
"""

import http.client
import io
import json
import tempfile
import unittest
from unittest import mock

from helpers import fixture_path, replay, run_cli

from n3conform.conform import check_deployed, manifest_lookup
from n3conform.probes import Prober
from n3conform.rpc import ReplayRpc, Rpc, RpcError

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


class AbsentAnswers(unittest.TestCase):
    def test_lookup_without_manifest(self):
        for answer in (None, {}, {"id": 5}):
            class Node:
                def call(self, method, params=(), answer=answer):
                    return answer
            with self.assertRaisesRegex(RpcError, "has no manifest"):
                manifest_lookup(Node())("0x" + "00" * 20)

    def test_check_and_scan_without_a_part_of_the_state(self):
        with open(fixture_path("gas.json"), encoding="utf-8") as fh:
            tape = json.load(fh)
        for part in (None, "manifest", "nef"):
            broken = {k: ((None if part is None else {x: y for x, y in v.items() if x != part})
                          if "getcontractstate" in k else v) for k, v in tape.items()}
            with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as fh:
                json.dump(broken, fh)
                fh.flush()
                for argv in (("check", "gas"), ("scan", "--ids", "-6")):
                    code, out, err = run_cli(*argv, "--replay", fh.name)
                    self.assertEqual((code, out), (2, ""), argv)
                    self.assertIn(f"has no {part or 'manifest'}", err)

    def test_findstorage_without_results(self):
        rpc = Failing("gas.json", "none")
        call = rpc.call
        rpc.call = lambda m, p=(): {"truncated": False} if m == "findstorage" else call(m, p)
        with self.assertRaisesRegex(RpcError, "no list of results"):
            check_deployed(rpc, "gas")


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

    def test_null_state_is_not_counted_as_missing(self):
        rpc = self.tape(*INTERNAL)
        rpc.tape[json.dumps(["getcontractstate", [5]], sort_keys=True, separators=(",", ":"))] = None
        code, out, err = self.run_scan(rpc)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("the node's answer has no manifest", err)

    def test_skipped_probes_are_named(self):
        import n3conform.cli as cli
        orig, inner = cli._rpc, Failing("gas.json", "none")
        call = inner.call

        def no_holder(m, p=()):
            if m == "findstorage":
                return {"results": [], "truncated": False}
            try:
                return call(m, p)
            except KeyError:  # transfers from an account without a balance are not in the recording
                return {"state": "HALT", "gasconsumed": "1", "exception": None, "notifications": [],
                        "stack": [{"type": "Boolean", "value": False}]}
        inner.call = no_holder
        cli._rpc = lambda args: inner
        try:
            code, out, _ = run_cli("scan", "--ids", "-6", "--probe")
            as_json = json.loads(run_cli("scan", "--ids", "-6", "--probe", "--json")[1])
        finally:
            cli._rpc = orig
        self.assertEqual(code, 0)
        self.assertIn("1 token(s) without transfer probes", out)
        self.assertIn("skipped", json.dumps(as_json))
        self.assertNotIn("without transfer probes",
                         run_cli("scan", "--ids", "-6", "--probe", "--replay", fixture_path("gas.json"))[1])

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


class CutOffAnswer(unittest.TestCase):
    def test_next_node_is_tried(self):
        def urlopen(req, timeout):
            if req.full_url == "http://a":
                raise http.client.IncompleteRead(b"{")
            return io.BytesIO(b'{"jsonrpc":"2.0","id":1,"result":5}')

        with mock.patch("urllib.request.urlopen", urlopen):
            self.assertEqual(Rpc(["http://a", "http://b"]).call("getblockcount"), 5)


if __name__ == "__main__":
    unittest.main()
