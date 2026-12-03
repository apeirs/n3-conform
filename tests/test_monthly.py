"""The monthly report: diff against the previous report, file naming, the upper id, and no report on a bad scan."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from helpers import replay

from n3conform import monthly
from n3conform.rpc import RpcError

DNC, OK, WARN = "DOES NOT CONFORM", "CONFORMS", "CONFORMS WITH WARNINGS"


def row(cid, verdict, fail=(), name="T", tokens=("NEP-17",)):
    return {"id": cid, "name": name, "tokens": list(tokens), "verdict": verdict, "fail": list(fail), "warn": []}


def doc(rows, tool="n3-conform 9.9.9"):
    verdicts = {}
    for r in rows:
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
    return {"tool": tool, "network": "mainnet", "ids": "1-200", "missing": 200 - len(rows), "height": 1234567,
            "contracts": rows, "verdicts": verdicts, "fail_codes": {"nep17.method.safe": 1}, "warn_codes": {}}


PREV = doc([row(1, DNC, ["nep17.method.safe"]), row(2, DNC, ["nep17.event.type"]), row(3, OK),
            row(4, WARN, name="Old|Token"), row(6, WARN)])
CUR = doc([row(1, DNC, ["nep17.method.safe"]), row(2, WARN), row(3, DNC, ["nep17.param.type"]),
           row(5, DNC, ["nep11.method.safe"], tokens=("NEP-11",)), row(6, OK)])


class Diff(unittest.TestCase):
    def test_categories(self):
        d = monthly.diff(PREV, CUR)
        ids = {k: [(b or a)["id"] for a, b in v] for k, v in d.items()}
        self.assertEqual(ids, {"new": [5], "fixed": [2], "regressed": [3], "gone": [4]})
        self.assertEqual(monthly.summary(d), "1 new, 1 fixed, 1 regressed, 1 gone")

    def test_same_scan_has_no_changes(self):
        self.assertEqual(monthly.summary(monthly.diff(CUR, CUR)), "0 new, 0 fixed, 0 regressed, 0 gone")

    def test_render(self):
        md = monthly.render("2027-01", CUR, "2026-12-03", PREV)
        self.assertIn("ids 1-200 at block ~1,234,567", md)
        self.assertIn("Against [2026-12-03](2026-12-03.md) (5 checked, 2 did not conform): "
                      "**1 new, 1 fixed, 1 regressed, 1 gone**.", md)
        self.assertIn("| 2 | T | NEP-17 | `nep17.event.type` | CONFORMS WITH WARNINGS |", md)  # fixed: codes before
        self.assertIn("| 3 | T | NEP-17 | CONFORMS | `nep17.param.type` |", md)  # regressed: codes now
        self.assertIn("| 5 | T | NEP-11 | DOES NOT CONFORM | `nep11.method.safe` |", md)  # new
        self.assertIn("| 4 | Old\\|Token | NEP-17 | CONFORMS WITH WARNINGS | - |", md)  # gone, pipe escaped
        self.assertNotIn("a changed check", md)  # same tool version
        self.assertIn("Tokens (NEP-17 or NEP-11 by ABI): 5. 3 have at least one hard failure", md)

    def test_render_notes_a_new_tool_version(self):
        md = monthly.render("2027-01", CUR, "2026-12-03", {**PREV, "tool": "n3-conform 0.2.1"})
        self.assertIn("2026-12-03 was made with n3-conform 0.2.1, this report with n3-conform 9.9.9", md)

    def test_render_baseline(self):
        md = monthly.render("2027-01", CUR, None, None)
        self.assertIn("No earlier report: this one is the baseline.", md)
        self.assertNotIn("### New contracts", md)


class Names(unittest.TestCase):
    def test_previous_and_free_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            for n in ("2026-12-03.json", "2026-12-03.md", "2027-01.json", "notes.txt"):
                open(os.path.join(tmp, n), "w").close()
            self.assertEqual(monthly.previous(tmp, "2027-02"), "2027-01")
            self.assertEqual(monthly.previous(tmp, "2027-01-15"), "2027-01")
            self.assertEqual(monthly.previous(tmp, "2027-01"), "2026-12-03")
            self.assertEqual(monthly.previous(tmp, "2026-12-03-2"), "2026-12-03")
            self.assertIsNone(monthly.previous(tmp, "2026-12-03"))
            self.assertEqual(monthly.free_name(tmp, "2026-12-03"), "2026-12-03-2")
            self.assertEqual(monthly.free_name(tmp, "2027-02"), "2027-02")


class Chain:
    """The recorded scan of ids 1-60; every other id is not deployed, as a node answers it."""

    lanes = 1

    def __init__(self, fail=False):
        self.inner, self.fail = replay("scan_1_60.json"), fail

    def call(self, method, params=()):
        if method == "getblockcount":
            return 15000000
        return self.inner.call(method, params)

    def batch(self, requests, lane=0):
        if self.fail and requests[0][1][0] > 40:
            raise RpcError("no RPC endpoint answered (https://mainnet1.neo.coz.io:443): timed out")
        return [self.inner._get(m, p) if p[0] <= 60 else RpcError("Unknown contract", -102) for m, p in requests]


class Run(unittest.TestCase):
    def test_scan_stops_after_an_empty_block(self):
        rows, missing, hi = monthly.scan_all(Chain(), block=40)
        self.assertEqual(hi, 120)  # 1-40, 41-80 (41-60 deployed), 81-120 empty
        self.assertEqual(len(rows) + missing, 120)

    def run_main(self, tmp, *argv, chain=None):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(monthly.Rpc, "for_network", return_value=chain or Chain()), \
                mock.patch.object(monthly, "BLOCK", 40), \
                redirect_stdout(out), redirect_stderr(err):
            code = monthly.main(["--dir", tmp, *argv])
        return code, out.getvalue(), err.getvalue()

    def test_writes_report_and_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_main(tmp, "--name", "2026-12")
            self.assertEqual(code, 0)
            self.assertIn("baseline", out)
            with open(os.path.join(tmp, "2026-12.json"), encoding="utf-8") as fh:
                base = json.load(fh)
            self.assertEqual((base["ids"], base["height"]), ("1-120", 15000000))
            # Make the baseline differ: id 7 did not exist, and id 50 (Panda Kisses, fails) conformed.
            base["contracts"] = [dict(r, verdict=OK) if r["id"] == 50 else r for r in base["contracts"] if r["id"] != 7]
            with open(os.path.join(tmp, "2026-12.json"), "w", encoding="utf-8") as fh:
                json.dump(base, fh)
            code, out, _ = self.run_main(tmp, "--name", "2027-01")
            self.assertEqual(code, 0)
            self.assertIn("against 2026-12: 1 new, 0 fixed, 1 regressed, 0 gone", out)
            with open(os.path.join(tmp, "2027-01.md"), encoding="utf-8") as fh:
                md = fh.read()
            self.assertIn("### Regressed (conformed, now does not): 1", md)
            self.assertIn("| 50 | Panda Kisses | NEP-17 | CONFORMS |", md)
            code, out, _ = self.run_main(tmp, "--name", "2027-01")  # a re-run never overwrites
            self.assertIn("2027-01-2.md", out)

    def test_node_error_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = self.run_main(tmp, "--name", "2027-01", chain=Chain(fail=True))
            self.assertEqual(code, 2)
            self.assertIn("no report written", err)
            self.assertEqual(os.listdir(tmp), [])

    def test_partial_scan_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "2026-12.json"), "w", encoding="utf-8") as fh:
                json.dump(doc([row(i, OK) for i in range(1, 201)]), fh)
            code, _, err = self.run_main(tmp, "--name", "2027-01")
            self.assertEqual(code, 2)
            self.assertIn("the node looks partial", err)
            self.assertEqual(os.listdir(tmp), ["2026-12.json"])


if __name__ == "__main__":
    unittest.main()
