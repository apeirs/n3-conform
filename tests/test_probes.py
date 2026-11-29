"""Behaviour probes replayed from recorded mainnet simulations (invokefunction / invokescript answers)."""

import unittest

from helpers import replay

from n3conform.conform import check_deployed, resolve
from n3conform.probes import FRESH_A, FRESH_B, probe_account
from n3conform.report import FAIL, PASS, WARN


def probe_codes(res, level):
    return sorted(f.code for f in res.findings if f.area == "probe" and f.level == level)


class Nep17Probes(unittest.TestCase):
    def test_gas_passes_every_probe(self):
        res = check_deployed(replay("gas.json"), "gas")
        self.assertEqual(res.probed, ["NEP-17"])
        self.assertEqual(probe_codes(res, FAIL) + probe_codes(res, WARN), [])
        self.assertEqual(probe_codes(res, PASS), sorted([
            "symbol", "decimals", "totalsupply", "balanceof.unused", "balanceof.short", "transfer.nowitness",
            "transfer.ok", "transfer.balances", "transfer.supply", "transfer.zero", "transfer.self",
            "transfer.insufficient", "transfer.negative", "transfer.callback"]))
        self.assertTrue(any("holder used for simulated transfers: N" in n for n in res.notes))

    def test_neo_passes_too(self):
        res = check_deployed(replay("neo.json"), "neo")
        self.assertEqual(probe_codes(res, FAIL), [])
        self.assertIn("transfer.callback", probe_codes(res, PASS))

    def test_token_that_throws_instead_of_returning_false(self):
        # id 5 "Nep17Contract": throws "No authorization." / "Insufficient balance." where NEP-17 says return false,
        # rejects amount 0, and emits no Transfer for a self-transfer.
        res = check_deployed(replay("nep17_unsafe_throws.json"), "5")
        self.assertEqual(probe_codes(res, FAIL), ["transfer.insufficient", "transfer.nowitness", "transfer.self",
                                                  "transfer.zero"])
        self.assertEqual(probe_codes(res, WARN), ["balanceof.short"])
        msg = next(f.message for f in res.findings if f.code == "transfer.insufficient")
        self.assertIn("Insufficient balance.", msg)
        self.assertIn("MUST return false", msg)
        self.assertIn("transfer.ok", probe_codes(res, PASS))

    def test_no_probe(self):
        res = check_deployed(replay("panda_kisses.json"), "50", probe=False)
        self.assertEqual([f for f in res.findings if f.area == "probe"], [])
        self.assertEqual(res.probed, [])


class Nep11Probes(unittest.TestCase):
    def test_ghostmarket(self):
        res = check_deployed(replay("ghostmarket_nft.json"), "7")
        self.assertEqual(res.probed, ["NEP-11"])
        self.assertEqual(probe_codes(res, FAIL) + probe_codes(res, WARN), [])
        for code in ("ownerof", "balanceof.owner", "tokensof", "properties", "transfer.nowitness", "transfer.ok",
                     "transfer.owner", "transfer.callback"):
            self.assertIn(code, probe_codes(res, PASS))
        self.assertIn("token id used: 0x0001", res.notes)

    def test_empty_tokens_iterator(self):
        res = check_deployed(replay("lizard_nft.json"), "334")
        self.assertEqual(probe_codes(res, WARN), ["tokens.empty"])
        self.assertIn("totalSupply() = 795", next(f.message for f in res.findings if f.code == "tokens.empty"))


class Helpers(unittest.TestCase):
    def test_probe_accounts_are_fixed_and_distinct(self):
        self.assertEqual(probe_account("A"), FRESH_A)
        self.assertNotEqual(FRESH_A, FRESH_B)
        self.assertTrue(FRESH_A.startswith("0x") and len(FRESH_A) == 42)

    def test_resolve(self):
        self.assertEqual(resolve("GAS"), -6)
        self.assertEqual(resolve("50"), 50)
        self.assertEqual(resolve("-5"), -5)
        self.assertEqual(resolve("d2a4cff31913016155e38e474a2c06d08be276cf"),
                         "0xd2a4cff31913016155e38e474a2c06d08be276cf")
        self.assertEqual(resolve("NepwUjd9GhqgNkrfXaxj9mmsFhFzGoFuWM"),
                         "0xd2a4cff31913016155e38e474a2c06d08be276cf")


if __name__ == "__main__":
    unittest.main()
