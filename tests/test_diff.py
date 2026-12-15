"""n3-conform diff: NEP-23 code rules, pair classification, and a recorded testnet run (C# 3.11.3 vs NeoGo 0.124.0)."""

import json
import os
import re
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from helpers import fixture_path, read_fixture, run_cli

from n3conform import diff
from n3conform.diff import DIVERGENCE, SAME, VARIANCE, classify, code_problem, read

RUN = fixture_path("diff_testnet.json")  # recorded 2026-12-15 against seed1t5.neo.org and rpc.t5.n3.nspcc.ru
MAINNET = fixture_path("diff_mainnet.json")  # recorded 2026-12-15 against seed1.neo.org and rpc10.n3.nspcc.ru
# The mainnet recording covers the 0.7.0 cases and the 0.8.0 ones that can run on mainnet (recorded 2026-12-15 15:00,
# same nodes; C# 3.10.2 there, 3.11.3 on testnet). N7 and N8 name a testnet block, so N7m and N8m stand in.
OLD_IDS = ["A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "B", "C1", "C2", "D1", "D2", "E1", "E2", "F", "G", "H"]
NEW_IDS = ['N1', 'N2', 'N3', 'N4', 'N5', 'N6', 'N7m', 'N8m', 'N9', 'N10', 'N11', 'N12', 'N13', 'N14', 'N15', 'N16', 'N17', 'S1', 'S2', 'S3', 'S4', 'S5', 'T1', 'T2', 'T3', 'T4', 'T5', 'T6', 'T7', 'T8', 'T9', 'T10', 'T11', 'I1', 'I2', 'I3', 'I4', 'I5', 'I6', 'I7', 'I8', 'I9', 'I10', 'I11', 'I12', 'I13', 'I14', 'I15', 'I16', 'I17', 'I18', 'I19', 'I20', 'I21', 'V1', 'V2', 'F1', 'F2', 'K1', 'K2', 'K3', 'K4', 'U1', 'U2', 'U3', 'L1', 'L2', 'L3', 'L4', 'L5', 'L6', 'L7', 'L8', 'S6', 'J1', 'J2', 'J3', 'J4', 'J5', 'J6', 'J7']
MAINNET_CASES = ",".join(OLD_IDS + [f"m{i}" for i in range(1, 18)] + NEW_IDS)


def reply(**body):
    return {"http": 200, "body": {"jsonrpc": "2.0", "id": 1, **body}}


def error(code, message="m"):
    return read(reply(error={"code": code, "message": message}))


def result(value):
    return read(reply(result=value))


class Codes(unittest.TestCase):
    def test_allowed(self):
        for code in (-32700, -32600, -32601, -32602, -32603, -32000, -32099, -101, -109, -302, -500, -513, -600,
                     -608, -10000, -15000):
            self.assertIsNone(code_problem(code), code)

    def test_hresult_is_outside_the_range(self):
        self.assertEqual(code_problem(-2147024809), "outside NEP-23's -1..-65536")
        self.assertEqual(code_problem(5), "outside NEP-23's -1..-65536")

    def test_undefined_code_in_a_group_is_reserved(self):
        for code in (-100, -110, -150, -400, -514, -609, -32604, -32100):
            self.assertEqual(code_problem(code), "not defined by NEP-23 or JSON-RPC (reserved)", code)

    def test_not_an_integer(self):
        self.assertIn("not an integer", code_problem("-32602"))
        self.assertIn("not an integer", code_problem(True))


class Read(unittest.TestCase):
    def test_proxy_error_page(self):
        ans = read({"http": 502, "text": "<html><head><title>502 Bad Gateway</title></head><body>nginx</body>"})
        self.assertEqual((ans.kind, ans.message), ("broken", "HTTP 502, not JSON (502 Bad Gateway)"))
        self.assertEqual(ans.problems, ["no JSON-RPC answer"])

    def test_no_answer(self):
        ans = read({"fail": "timed out"})
        self.assertEqual((ans.kind, ans.message, ans.problems), ("broken", "no answer: timed out", []))

    def test_neither_result_nor_error(self):
        self.assertEqual(read({"http": 200, "body": {"id": 1}}).kind, "broken")
        self.assertEqual(read({"http": 200, "body": [1]}).kind, "broken")

    def test_error_shape(self):
        ans = read(reply(error={"code": -32602, "message": 5, "data": {"x": 1}}))
        self.assertEqual(ans.problems, ["message is not a string", "data is not a string"])
        self.assertEqual(read(reply(error={"code": -32602, "message": "m", "data": "trace"})).problems, [])


class Classify(unittest.TestCase):
    def cls(self, a, b, method="getblock", **case):
        return classify({"method": method, **case}, a, b)[0]

    def test_same(self):
        self.assertEqual(self.cls(result({"a": [1, 2]}), result({"a": [1, 2]})), SAME)
        self.assertEqual(self.cls(error(-101), error(-101)), SAME)

    def test_different_results(self):
        got = classify({"method": "findstates"}, result({"results": [1, 2], "truncated": True}),
                       result({"results": [], "truncated": True}))
        self.assertEqual(got, (DIVERGENCE, "results differ at .results: 2 items vs 0 items"))

    def test_ignore(self):
        self.assertEqual(self.cls(result({"a": 1, "t": 5}), result({"a": 1, "t": 6}), ignore=["t"]), SAME)

    def test_codes_nep23_lists_for_the_method(self):
        self.assertEqual(self.cls(error(-101), error(-109)), VARIANCE)
        self.assertEqual(self.cls(error(-101), error(-109), method="getblockhash"), DIVERGENCE)

    def test_generic_code_against_a_specific_one(self):
        self.assertEqual(self.cls(error(-32602), error(-106), method="getstateroot"), DIVERGENCE)
        self.assertEqual(self.cls(error(-32602), error(-109), allow=[-32602, -109]), VARIANCE)

    def test_result_against_error(self):
        self.assertEqual(self.cls(result(False), error(-601), method="terminatesession"), DIVERGENCE)
        self.assertEqual(self.cls(result(False), error(-601), allow=["result", -601]), VARIANCE)
        self.assertEqual(self.cls(result(False), error(-602), allow=["result", -601]), DIVERGENCE)

    def test_code_outside_nep23_on_both_sides_is_flagged(self):
        a, b = error(-2146233033), error(-2146233033)
        cls, why = classify({"method": "getcontractstate"}, a, b)
        self.assertEqual(cls, DIVERGENCE)
        self.assertIn("a and b", why)

    def test_expect(self):
        a, b = error(-32602), error(-105)
        self.assertEqual(classify({"method": "getapplicationlog", "expect": [-105]}, a, b)[0], DIVERGENCE)
        self.assertEqual(a.problems, ["NEP-23 expects -105"])
        self.assertEqual(b.problems, [])
        a, b = result({}), error(-608)
        classify({"method": "getnep11properties", "expect": [-608]}, a, b)
        self.assertEqual(a.problems, ["NEP-23 expects -608"])
        a = error(-1)
        classify({"method": "m", "expect": "result"}, a, result(1))
        self.assertIn("a result is expected", a.problems)

    def test_broken_answer(self):
        broken = read({"http": 502, "text": "<title>502 Bad Gateway</title>"})
        self.assertEqual(self.cls(result({}), broken, method="findstates", expect=[-32602]), DIVERGENCE)
        self.assertEqual(broken.problems, ["no JSON-RPC answer"])  # no "expects" on top of it
        self.assertEqual(classify({"method": "m"}, read({"fail": "timed out"}), result(1)),
                         (DIVERGENCE, "a returns no answer, b a result"))


class RawRequests(unittest.TestCase):
    """Raw request bodies: no reply, batches, the "jsonrpc" member, and the "reply" rule."""

    def test_no_body_is_no_reply(self):
        ans = diff.read_raw({"http": 200, "text": ""})
        self.assertEqual((ans.kind, ans.ids, ans.problems), ("none", [], []))
        self.assertEqual(read({"http": 200, "text": ""}).kind, "broken")  # a built request must get an answer

    def test_batch(self):
        ans = diff.read_raw({"http": 200, "body": [{"jsonrpc": "2.0", "id": None, "result": 1},
                                                   {"jsonrpc": "2.0", "id": 2, "error": {"code": -2146233033,
                                                                                         "message": "m"}}]})
        self.assertEqual((ans.kind, ans.ids), ("batch", [None, 2]))
        self.assertEqual(ans.problems, ["outside NEP-23's -1..-65536"])
        self.assertEqual(diff.read_raw({"http": 200, "body": []}).kind, "broken")  # never an empty array

    def test_response_version(self):
        ans = diff.read_raw({"http": 200, "body": {"jsonrpc": "1.0", "id": 1, "error": {"code": -32602,
                                                                                         "message": "m"}}})
        self.assertEqual((ans.ids, ans.problems), ([1], ['response "jsonrpc" is "1.0", not "2.0"']))

    def test_reply_rule(self):
        none = lambda: diff.read_raw({"http": 200, "text": ""})
        answered = lambda i: diff.read_raw({"http": 200, "body": {"jsonrpc": "2.0", "id": i, "result": 1}})
        case = {"method": "getblockhash", "raw": "{}", "reply": []}
        self.assertEqual(classify(case, none(), none()), (SAME, "no reply from either"))
        a, b = none(), answered(None)
        self.assertEqual(classify(case, a, b)[0], DIVERGENCE)
        self.assertEqual((a.problems, b.problems),
                         ([], ["responses for ids [null], JSON-RPC wants no reply (notifications)"]))
        batch = lambda *ids: diff.read_raw({"http": 200, "body": [{"jsonrpc": "2.0", "id": i, "result": 1}
                                                                  for i in ids]})
        case = {"method": "getblockhash", "raw": "[]", "reply": [2]}
        self.assertEqual(classify(case, batch(2), batch(2))[0], SAME)
        a, b = batch(2), batch(None, 2)
        self.assertEqual(classify(case, a, b)[0], DIVERGENCE)
        self.assertEqual(b.problems, ["responses for ids [null, 2], JSON-RPC wants [2]"])

    def test_expect_may_accept_a_result(self):
        case = {"method": "getblockhash", "raw": "{}", "expect": ["result", -32600]}
        a, b = result(1), error(-32602)
        self.assertEqual(classify(case, a, b)[0], DIVERGENCE)
        self.assertEqual((a.problems, b.problems), ([], ["JSON-RPC expects result, -32600"]))
        self.assertEqual(classify(case, error(-32600), result(1))[0], DIVERGENCE)  # a result vs an error
        self.assertEqual(classify(case | {"allow": ["result", -32600]}, error(-32600), result(1))[0], VARIANCE)

    def test_case_file_needs_a_string_body(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "cases.json")
            with open(bad, "w") as fh:
                json.dump({"cases": [{"method": "m", "raw": {"jsonrpc": "2.0"}}]}, fh)
            code, _, err = run_cli("diff", "--replay", RUN, "--cases", bad)
        self.assertEqual(code, 2)
        self.assertIn("raw", err)


class Placeholders(unittest.TestCase):
    def test_filled_from_node_a_once(self):
        asked = []

        def ask(side, method, params):
            asked.append((side, method, params))
            if method == "getstateroot":
                return reply(result={"index": params[0], "roothash": "0xroot"})
            return reply(result="0xblock")

        fill = diff.resolver(ask)
        self.assertEqual(fill(["{stateroot:7}", "x", "{blockhash:7}", "{stateroot:7}", 1]),
                         ["0xroot", "x", "0xblock", "0xroot", 1])
        self.assertEqual(asked, [("a", "getstateroot", [7]), ("a", "getblockhash", [7])])

    def test_unanswered(self):
        fill = diff.resolver(lambda s, m, p: reply(error={"code": -106, "message": "Unknown state root"}))
        with self.assertRaises(LookupError):
            fill(["{stateroot:7}"])


class BuiltinCases(unittest.TestCase):
    def test_every_case_is_read_only_and_unique(self):
        cases = diff.load_cases()["cases"]
        ids = [c["id"] for c in cases]
        self.assertEqual(len(ids), len(set(ids)))
        # calculatenetworkfee only prices the transaction it is given: no wallet, nothing relayed (F1, F2).
        writes = {"sendrawtransaction", "submitblock", "sendfrom", "sendmany", "sendtoaddress", "openwallet",
                  "importprivkey", "submitoracleresponse", "dumpprivkey", "getnewaddress"}
        self.assertFalse({c["method"] for c in cases} & writes)
        raw = [c for c in cases if "raw" in c]
        self.assertEqual({m for c in raw for m in re.findall(r'"method":"(\w+)"', c["raw"])}, {"getblockhash"})
        self.assertTrue(all(c["method"] == "getblockhash" for c in raw))
        for want in ("A1", "A7", "B", "C1", "D1", "D2", "E1", "E2", "F", "G", "H", "N1", "S6", "T11", "I21", "L8",
                     "J1", "J7"):
            self.assertIn(want, ids)
        self.assertEqual(len(cases), 118)
        self.assertEqual({c["network"] for c in cases if "network" in c}, {"mainnet", "testnet"})


class RecordedRun(unittest.TestCase):
    """The built-in cases against C# 3.11.3 (a) and NeoGo 0.124.0 (b) on testnet, replayed."""

    def test_output(self):
        code, out, err = run_cli("diff", "--replay", RUN)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, read_fixture("diff_testnet.out.txt"))

    def test_classes(self):
        code, out, _ = run_cli("diff", "--replay", RUN, "--json")
        self.assertEqual(code, 1)
        doc = json.loads(out)
        self.assertEqual((doc["a"]["useragent"], doc["b"]["useragent"]), ("/Neo:3.11.3/", "/NEO-GO:0.124.0/"))
        by = {c: [x["id"] for x in doc["cases"] if x["class"] == c] for c in (SAME, VARIANCE, DIVERGENCE)}
        hresults = ["A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "N11", "S1", "S5", "T10", "I2", "I3", "I4", "I7",
                    "I12", "I14", "I17", "I19", "I21", "F2", "K3", "U3"]
        self.assertEqual(by[DIVERGENCE], ["A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "B", "C1", "C2", "D1",
                                          "D2", "E1", "E2", "G", "N11", "S1", "S3", "S5", "T10", "I2", "I3", "I4",
                                          "I7", "I12", "I14", "I16", "I17", "I19", "I21", "F2", "K3", "K4", "U3",
                                          "L6", "L8", "J1", "J2", "J3", "J4", "J5", "J6"])
        self.assertEqual(doc["skipped"], ["F", "H", "N7m", "N8m"])  # fixed mainnet accounts and blocks, mainnet hashes
        self.assertEqual(by[VARIANCE], ["m12", "m13", "m14", "m15", "m17", "N6", "N8", "I10"])
        self.assertEqual(len(by[SAME]), 63)
        cases = {x["id"]: x for x in doc["cases"]}
        for cid in hresults:  # .NET HRESULTs from the C# node
            self.assertEqual(cases[cid]["a"]["problems"], ["outside NEP-23's -1..-65536"], cid)
            self.assertLess(cases[cid]["a"]["code"], -65536)
        self.assertEqual(cases["B"]["a"]["code"], -32602)
        self.assertEqual(cases["B"]["b"]["code"], -105)
        self.assertEqual(cases["C1"]["a"]["result"], {})
        self.assertEqual(cases["D1"]["b"]["kind"], "broken")
        self.assertEqual(cases["D1"]["b"]["message"], "HTTP 502, not JSON (502 Bad Gateway)")
        self.assertEqual(len(cases["D2"]["a"]["result"]["results"]), 100)
        self.assertEqual(cases["D2"]["b"]["result"], {"results": [], "truncated": True})
        self.assertEqual(cases["E1"]["b"]["code"], -106)
        self.assertEqual(cases["E2"]["b"]["result"]["index"], 1000000)
        self.assertEqual(cases["G"]["a"]["result"]["executions"], [])
        self.assertEqual([x["trigger"] for x in cases["G"]["b"]["result"]["executions"]], ["OnPersist", "PostPersist"])
        self.assertEqual(cases["S3"]["why"], 'results differ at .next: "Cg==" vs ""')
        self.assertIsInstance(cases["I16"]["a"]["result"]["diagnostics"]["invokedcontracts"], dict)
        self.assertIsInstance(cases["I16"]["b"]["result"]["diagnostics"]["invokedcontracts"], list)
        self.assertEqual((cases["L6"]["a"]["result"]["executions"], len(cases["L6"]["b"]["result"]["executions"])),
                         ([], 2))
        self.assertEqual((cases["L8"]["a"]["kind"], cases["L8"]["b"]["code"]), ("result", -32602))

    def test_envelope(self):
        """J1-J7, raw bodies: the C# node keeps the JSON-RPC 2.0 envelope rules, NeoGo does not."""
        code, out, _ = run_cli("diff", "--replay", RUN, "--only", "J1,J2,J3,J4,J5,J6,J7", "--json")
        self.assertEqual(code, 1)
        cases = {x["id"]: x for x in json.loads(out)["cases"]}
        self.assertEqual({c: x["a"]["problems"] for c, x in cases.items()}, {c: [] for c in cases})
        self.assertEqual(cases["J7"]["class"], SAME)
        self.assertEqual((cases["J1"]["a"]["kind"], cases["J3"]["a"]["kind"]), ("none", "none"))
        self.assertEqual([r["id"] for r in cases["J2"]["a"]["result"]], [2])
        self.assertEqual([r["id"] for r in cases["J2"]["b"]["result"]], [None, 2])
        b = {c: x["b"]["problems"] for c, x in cases.items()}
        self.assertEqual(b["J1"], ["responses for ids [null], JSON-RPC wants no reply (notifications)"])
        self.assertEqual(b["J3"], ["responses for ids [null, null], JSON-RPC wants no reply (notifications)"])
        self.assertEqual(b["J4"], ['response "jsonrpc" is "", not "2.0"', "JSON-RPC expects result, -32600"])
        self.assertEqual(b["J5"], ['response "jsonrpc" is "1.0", not "2.0"', "JSON-RPC expects result, -32600"])
        self.assertEqual((cases["J6"]["a"]["code"], cases["J6"]["b"]["kind"], b["J6"]),
                         (-32700, "result", ["JSON-RPC expects -32700"]))

    def test_only_and_quiet(self):
        code, out, _ = run_cli("diff", "--replay", RUN, "--only", "m1,B", "-q")
        self.assertEqual(code, 1)
        self.assertIn("DIVERGENCE  B ", out)
        self.assertNotIn("m1", out.split("\n\n")[1])
        self.assertIn("2 requests: 1 same, 0 NEP-23 variance, 1 divergence", out)
        code, out, _ = run_cli("diff", "--replay", RUN, "--only", "m2,m12")
        self.assertEqual(code, 0)

    def test_usage_errors(self):
        self.assertEqual(run_cli("diff", "--replay", RUN, "--only", "Z9")[0], 2)
        self.assertEqual(run_cli("diff", "--a", "http://x")[0], 2)
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "cases.json")
            with open(bad, "w") as fh:
                json.dump({"cases": [{"params": []}]}, fh)
            code, _, err = run_cli("diff", "--replay", RUN, "--cases", bad)
        self.assertEqual(code, 2)
        self.assertIn("--cases", err)

    def test_missing_answer_in_the_tape(self):
        with tempfile.TemporaryDirectory() as d:
            cases = os.path.join(d, "cases.json")
            with open(cases, "w") as fh:
                json.dump({"cases": [{"id": "x", "method": "getpeers", "params": []}]}, fh)
            code, out, err = run_cli("diff", "--replay", RUN, "--cases", cases)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("not in fixture", err)


class MainnetRun(unittest.TestCase):
    """The built-in cases against C# 3.10.2 (a) and NeoGo 0.124.0 (b) on mainnet, replayed."""

    def test_output(self):
        code, out, err = run_cli("diff", "--replay", MAINNET, "--only", MAINNET_CASES)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, read_fixture("diff_mainnet.out.txt"))

    def test_rpc_cases(self):
        code, out, _ = run_cli("diff", "--replay", MAINNET, "--only", "F,G,H", "--json")
        self.assertEqual(code, 1)
        doc = json.loads(out)
        self.assertEqual((doc["a"]["useragent"], doc["b"]["useragent"], doc["skipped"]),
                         ("/Neo:3.10.2/", "/NEO-GO:0.124.0/", []))
        cases = {x["id"]: x for x in doc["cases"]}
        for cid in "FGH":  # both nodes answer; the results differ
            self.assertEqual((cases[cid]["class"], cases[cid]["a"]["kind"], cases[cid]["b"]["kind"]),
                             (DIVERGENCE, "result", "result"), cid)
        burn = "0x04f1f5385ca398b044fdd1982b250faff522ae0e5979900674e13c44b61e01fb"  # block 15730669
        f = cases["F"]
        self.assertEqual(f["why"], "results differ at .sent: 1 items vs 2 items")
        self.assertEqual([t["txhash"] for t in f["b"]["result"]["sent"]][1:], [burn])
        self.assertEqual(f["b"]["result"]["sent"][1]["amount"], "320944")  # sysfee 215925 + netfee 105019
        g = cases["G"]
        self.assertEqual((g["params"], g["why"]), ([burn, "All"], "results differ at .executions: 0 items vs 2 items"))
        h = cases["H"]
        self.assertEqual(h["why"], "results differ at .received: 2 items vs 0 items")
        self.assertEqual({bytes.fromhex(t["tokenid"]).decode() for t in h["a"]["result"]["received"]},
                         {"neo.neo", "ngd.neo"})


class Node(BaseHTTPRequestHandler):
    """A local stand-in node: getversion, one JSON-RPC error and one proxy error page."""

    agent = "/Test:1/"

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if req["method"] == "boom":
            self.send_response(502)
            body = b"<html><head><title>502 Bad Gateway</title></head></html>"
        else:
            self.send_response(200)
            res = {"getversion": {"result": {"useragent": self.agent}}}.get(
                req["method"], {"error": {"code": -2146233033, "message": "bad"}})
            body = json.dumps({"jsonrpc": "2.0", "id": req["id"], **res}).encode()
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class StrictNode(Node):
    """A stand-in that follows the JSON-RPC 2.0 envelope rules: no reply to notifications, -32700 for bad JSON."""

    agent = "/Strict:1/"

    def do_POST(self):
        text = self.rfile.read(int(self.headers["content-length"]))
        try:
            req = json.loads(text)
        except ValueError:
            req, out = None, [{"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}]
        else:
            res = lambda r: {"result": {"useragent": self.agent}} if r["method"] == "getversion" else {"result": 0}
            out = [{"jsonrpc": "2.0", "id": r["id"], **res(r)} for r in (req if isinstance(req, list) else [req])
                   if "id" in r]
        body = b"" if not out else json.dumps(out if isinstance(req, list) else out[0]).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Transport(unittest.TestCase):
    def test_record_then_replay(self):
        server = HTTPServer(("127.0.0.1", 0), Node)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        try:
            with tempfile.TemporaryDirectory() as d:
                cases, tape = os.path.join(d, "cases.json"), os.path.join(d, "tape.json")
                with open(cases, "w") as fh:
                    json.dump({"cases": [{"id": "x", "method": "getthing", "params": [1]},
                                         {"id": "y", "method": "boom", "params": []}]}, fh)
                live = run_cli("diff", "--a", url, "--b", url, "--cases", cases, "--record", tape)
                again = run_cli("diff", "--replay", tape, "--cases", cases)
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(live[0], 1)
        self.assertEqual(live, again)
        out = live[1]
        self.assertIn("a: error -2146233033 \"bad\"  <- outside NEP-23's -1..-65536", out)
        self.assertIn("a: HTTP 502, not JSON (502 Bad Gateway)  <- no JSON-RPC answer", out)
        self.assertIn("/Test:1/", out)

    def test_raw_requests_record_then_replay(self):
        server = HTTPServer(("127.0.0.1", 0), StrictNode)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}"
        n = '{"jsonrpc":"2.0","method":"getblockcount","params":[]}'
        cases = [{"id": "n", "method": "getblockcount", "raw": n, "reply": []},
                 {"id": "b", "method": "getblockcount", "raw": f'[{n},{n[:-1]},"id":2}}]', "reply": [2]},
                 {"id": "t", "method": "getblockcount", "raw": n[:-1] + ',"id":1} x', "expect": [-32700]},
                 {"id": "w", "method": "getblockcount", "raw": n, "reply": [1]}]
        try:
            with tempfile.TemporaryDirectory() as d:
                path, tape = os.path.join(d, "cases.json"), os.path.join(d, "tape.json")
                with open(path, "w") as fh:
                    json.dump({"cases": cases}, fh)
                live = run_cli("diff", "--a", url, "--b", url, "--cases", path, "--record", tape, "--json")
                again = run_cli("diff", "--replay", tape, "--cases", path, "--json")
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual((live[0], live[2]), (1, ""))
        self.assertEqual(json.loads(live[1]), json.loads(again[1]))
        got = {x["id"]: x for x in json.loads(live[1])["cases"]}
        self.assertEqual({k: v["class"] for k, v in got.items()},
                         {"n": SAME, "b": SAME, "t": SAME, "w": DIVERGENCE})
        self.assertEqual(got["n"]["raw"], n)
        self.assertEqual(got["b"]["a"]["result"], [{"jsonrpc": "2.0", "id": 2, "result": 0}])
        self.assertEqual(got["w"]["a"]["problems"], ["responses for ids [], JSON-RPC wants [1]"])

    def test_unreachable_node_is_an_error(self):
        code, out, err = run_cli("diff", "--a", "http://127.0.0.1:9", "--b", "http://127.0.0.1:9", "--timeout", "2")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("no getversion answer from a and b", err)


if __name__ == "__main__":
    unittest.main()
