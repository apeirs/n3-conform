"""Live checks against public RPC nodes. Skipped unless N3_LIVE=1 (they need the network)."""

import os
import unittest

from n3conform.conform import check_deployed
from n3conform.report import FAIL, INFO, verdict
from n3conform.rpc import Rpc

LIVE = os.environ.get("N3_LIVE") == "1"


@unittest.skipUnless(LIVE, "set N3_LIVE=1 to run live checks")
class Mainnet(unittest.TestCase):
    def setUp(self):
        self.rpc = Rpc.for_network("mainnet", [], timeout=30)

    def test_gas_conforms(self):
        res = check_deployed(self.rpc, "gas")
        self.assertEqual(res.probed, ["NEP-17"])
        self.assertEqual([f.message for f in res.findings if f.level == FAIL], [])

    def test_known_bad_token_still_fails(self):
        # id 5 throws where NEP-17 says return false; immutable (no one has updated it since 2021)
        res = check_deployed(self.rpc, "5")
        self.assertEqual(verdict(res.findings), "DOES NOT CONFORM")
        self.assertIn("transfer.insufficient", {f.code for f in res.findings if f.level == FAIL})

    def test_nft_probes(self):
        res = check_deployed(self.rpc, "7")
        self.assertEqual(res.probed, ["NEP-11"])
        self.assertIn("transfer.ok", {f.code for f in res.findings})


    def test_assert_and_abort_helpers_get_strings(self):
        # GhostMarket NFT asserts through a helper, FlamingoSwapRouter (437) aborts through one: no Null message
        for ref in ("7", "437"):
            res = check_deployed(self.rpc, ref, probe=False)
            self.assertNotIn("msg.null", {f.code for f in res.findings}, ref)

    def test_remove_under_try_catch(self):
        # TTMTokenMigration (477): testSuite() catches around cancelMigration(), which reaches List.Remove's REMOVE
        res = check_deployed(self.rpc, "477", probe=False)
        self.assertIn("remove.try", {f.code for f in res.findings if f.level == INFO})

@unittest.skipUnless(LIVE, "set N3_LIVE=1 to run live checks")
class Testnet(unittest.TestCase):
    def test_diff_controls_match(self):
        # C# and NeoGo testnet nodes: block hash, state root and an unknown contract agree; beyond the tip is variance
        from helpers import run_cli
        code, out, err = run_cli("diff", "--a", "http://seed1t5.neo.org:20332", "--b",
                                 "https://rpc.t5.n3.nspcc.ru:20331", "--only", "m2,m3,m6,m12")
        self.assertEqual((code, err), (0, ""), out)

    def test_gas_on_testnet(self):
        res = check_deployed(Rpc.for_network("testnet", [], timeout=30), "gas", probe=False)
        self.assertEqual(res.name, "GasToken")
        self.assertEqual([f.message for f in res.findings if f.level == FAIL], [])
