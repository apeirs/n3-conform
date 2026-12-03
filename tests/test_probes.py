"""Behaviour probes replayed from recorded mainnet simulations (invokefunction / invokescript answers)."""

import base64
import unittest

from helpers import CNEO, FUSD, GAS, GHOST, replay

from n3conform.conform import check_deployed, resolve
from n3conform.probes import FRESH_A, FRESH_B, Prober, probe_account
from n3conform.vm import disassemble
from n3conform.report import FAIL, PASS, WARN
from n3conform.rpc import RpcError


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

    def test_neow3j_integer_results(self):
        # neow3j compiles `return true` to PUSH1, so FUSD (id 293) and cNEO (id 312) return Integer 1/0 from transfer.
        # NeoVM treats that as true/false: one WARN, and every behaviour check runs (0.3.1: 5 FAILs, checks skipped).
        for fixture, ref in (("fusd_neow3j.json", FUSD), ("cneo_neow3j.json", CNEO)):
            with self.subTest(fixture):
                res = check_deployed(replay(fixture), ref)
                self.assertEqual(probe_codes(res, FAIL), [])
                self.assertEqual(probe_codes(res, WARN), ["transfer.type"])
                for code in ("transfer.nowitness", "transfer.ok", "transfer.balances", "transfer.supply",
                             "transfer.zero", "transfer.self", "transfer.insufficient", "transfer.callback"):
                    self.assertIn(code, probe_codes(res, PASS))

    def test_other_integer_results_still_fail(self):
        # The same tape with transfer answering Integer 2: not a Boolean and not 0/1, so each check still FAILs.
        class Two:
            def __init__(self):
                self.inner = replay("fusd_neow3j.json")

            def call(self, method, params=()):
                res = self.inner.call(method, params)
                if method == "invokefunction" and params[1] == "transfer" and res.get("state") == "HALT":
                    res = {**res, "stack": [{"type": "Integer", "value": "2"}]}
                return res

        res = check_deployed(Two(), FUSD)
        self.assertEqual(probe_codes(res, FAIL), ["transfer.insufficient", "transfer.nowitness", "transfer.self",
                                                  "transfer.zero"])
        msg = next(f.message for f in res.findings if f.code == "transfer.nowitness")
        self.assertIn("returned Integer 2, not the Boolean", msg)

    def test_holder_found_on_neo_go_nodes(self):
        # neo-go 0.124 (every mainnet seed since 2026-12) rejects an integer findstorage start with "illegal base64";
        # 0.2.1 sent start 0, so FlamingoSwapPair (id 30) lost its holder and every signed transfer probe.
        res = check_deployed(replay("flamingo_swap_pair.json"), "30")
        self.assertFalse(any("findstorage not available" in n for n in res.notes), res.notes)
        self.assertTrue(any(n.startswith("holder used for simulated transfers: N") for n in res.notes))
        self.assertIn("transfer.balances", probe_codes(res, PASS))

    def test_findstorage_pages_follow_next_as_given(self):
        # neo-go pages with a base64 key in "next"; the C# node with an index. Both go back unchanged.
        class NeoGo:
            def __init__(self):
                self.starts = []

            def call(self, method, params):
                if method == "findstorage":
                    self.starts.append(params[2:])
                    if params[2:] and not isinstance(params[2], str):
                        raise RpcError("findstorage: Invalid params invalid start: illegal base64 data", -32602)
                    page = len(self.starts)
                    key = b"\x01" + bytes([page]) * 20
                    return {"results": [{"key": base64.b64encode(key).decode(), "value": ""}],
                            "truncated": page < 3, "next": base64.b64encode(key).decode()}
                return {"state": "HALT", "stack": [{"type": "Integer", "value": "5"}] * 40}

        rpc = NeoGo()
        holder, bal = Prober(rpc, GAS, {}).find_holder()
        self.assertEqual(rpc.starts, [[], ["AQEBAQEBAQEBAQEBAQEBAQEBAQEB"], ["AQICAgICAgICAgICAgICAgICAgIC"]])
        self.assertEqual(bal, 5)
        self.assertIsNotNone(holder)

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

    def test_ghostmarket_royalty_and_iterators(self):
        # NEP-24: royaltyInfo(0x0001, GAS, 1 GAS) = [[NMV6PX…, 10000000]], a 10% royalty.
        res = check_deployed(replay("ghostmarket_nft.json"), "7")
        for code in ("royalty.halt", "royalty.shape", "royalty.recipient", "royalty.amount",
                     "tokensof.ownerof", "tokensof.subset"):
            self.assertIn(code, probe_codes(res, PASS))
        msg = next(f.message for f in res.findings if f.code == "royalty.amount")
        self.assertIn("10000000 of 100000000", msg)
        self.assertIn("(16)", next(f.message for f in res.findings if f.code == "tokensof.subset"))

    def test_tokensof_yields_storage_pairs(self):
        # id 95 ALKS (neo3-boa 0.10.1): tokensOf yields [storage key, token id] structs, so the ids a wallet reads
        # ("ACC" + owner + 0x01) are rejected by ownerOf and absent from tokens().
        res = check_deployed(replay("alks_tokensof_pairs.json"), "95")
        self.assertIn("tokensof", probe_codes(res, PASS))
        self.assertIn("tokensof.ownerof", probe_codes(res, FAIL))
        self.assertIn("tokensof.subset", probe_codes(res, WARN))
        msg = next(f.message for f in res.findings if f.code == "tokensof.ownerof")
        self.assertIn("[key, value] pairs, not token ids", msg)
        self.assertIn("0x414343fa814ee297b4860ab9d9397af20886f8db59b98f01", msg)

    def test_integer_transfer_result_is_one_warning(self):
        # ALKS returns Integer 1/0 from transfer where NEP-11 returns a Boolean: one WARN, then the transfer checks
        # run on the value (0.3.1 reported a FAIL and a WARN and skipped the event and owner checks).
        res = check_deployed(replay("alks_tokensof_pairs.json"), "95")
        self.assertEqual([f.code for f in res.findings if f.code == "transfer.type"], ["transfer.type"])
        self.assertIn("NEP-11 says Boolean", next(f.message for f in res.findings if f.code == "transfer.type"))
        for code in ("transfer.nowitness", "transfer.ok", "transfer.owner"):
            self.assertIn(code, probe_codes(res, PASS))

    def test_empty_tokens_iterator(self):
        res = check_deployed(replay("lizard_nft.json"), "334")
        self.assertEqual(probe_codes(res, WARN), ["tokens.empty"])
        self.assertIn("totalSupply() = 795", next(f.message for f in res.findings if f.code == "tokens.empty"))


class Nep11DivisibleProbes(unittest.TestCase):
    def test_mainnet_divisible_has_no_tokens_yet(self):
        # id 264 ForeL∞K is the only divisible NEP-11 among mainnet ids 1-1000 (2026-12-03), and nothing is minted.
        res = check_deployed(replay("forelook_divisible.json"), "264")
        self.assertEqual(res.probed, ["NEP-11"])
        self.assertIn("totalsupply", probe_codes(res, PASS))
        self.assertTrue(any(n.startswith("no token id found") for n in res.notes))

    def test_neofs_object_nft_passes(self):
        # testnet: NeoFS Object NFT (neo-go), a divisible NEP-11 with decimals 2 and one token owned 100/100.
        res = check_deployed(replay("testnet_neofs_object_nft.json"), "0xc8eb9fb6ea68798a7bc473f3b8bcb3555d6f5da7")
        self.assertEqual(probe_codes(res, FAIL) + probe_codes(res, WARN), [])
        for code in ("ownerof.coowners", "balanceof.token", "tokensof", "tokensof.subset", "transfer.nowitness",
                     "transfer.partial", "transfer.partial.deltas", "transfer.partial.owners"):
            self.assertIn(code, probe_codes(res, PASS))
        self.assertNotIn("tokensof.ownerof", probe_codes(res, PASS))  # ownerOf is an iterator here
        self.assertIn("(+1 / -1)", next(f.message for f in res.findings if f.code == "transfer.partial.deltas"))
        self.assertIn("still lists the sender", next(f.message for f in res.findings
                                                      if f.code == "transfer.partial.owners"))

    def test_owner_iterator_empty(self):
        # testnet ForeL∞K id 1114: tokens() lists 0x01 and totalSupply is 4.2e18, but ownerOf(0x01) yields no one.
        res = check_deployed(replay("testnet_forelook_no_owners.json"), "0x4569e04baed358ae4e4f8f01ba7f6792cf4c3048")
        self.assertEqual(probe_codes(res, FAIL), ["ownerof.coowners"])
        self.assertIn("yields no co-owner", next(f.message for f in res.findings if f.code == "ownerof.coowners"))


class RoyaltyProbes(unittest.TestCase):
    def test_royalty_pairs_returned_as_maps(self):
        # testnet SampleRoyaltyNEP11Token: royaltyInfo returns an Array of Maps, not of [recipient, amount] pairs.
        res = check_deployed(replay("testnet_sample_royalty.json"), "0x09a1a5ffa2581bc14bcd1c46075cbf6225015680")
        self.assertIn("royalty.halt", probe_codes(res, PASS))
        self.assertIn("royalty.shape", probe_codes(res, FAIL))
        self.assertIn("returned Array[Map]", next(f.message for f in res.findings if f.code == "royalty.shape"))
        self.assertFalse({"royalty.recipient", "royalty.amount"} & {f.code for f in res.findings})


class Helpers(unittest.TestCase):
    def test_iterator_scripts_jump_inside_the_script(self):
        p = Prober(None, GHOST, {})
        for body in (p.collect_code("tokens", []), p.collect_code("ownerOf", [b"\x01"], 16)):
            ins = disassemble(body)
            starts = {i.offset for i in ins}
            jumps = [i.jump_target() for i in ins if i.name.startswith("JMP")]
            self.assertTrue(jumps)
            for target in jumps:
                self.assertIn(target, starts)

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
