"""Manifest ABI against the NEP tables, on synthetic and real manifests."""

import json
import unittest

from helpers import ANY, BOOL, BYTES, H160, INT, STR, event, fixture_path, manifest, method, nep17_manifest

from n3conform import standards
from n3conform.report import FAIL, INFO, PASS, WARN


def codes(findings, level=None):
    return sorted(f.code for f in findings if level is None or f.level == level)


def nep11_manifest(**changes):
    ms = [
        method("symbol", 0, [], STR, True), method("decimals", 0, [], INT, True),
        method("totalSupply", 0, [], INT, True), method("balanceOf", 0, [("owner", H160)], INT, True),
        method("tokensOf", 0, [("owner", H160)], "InteropInterface", True),
        method("ownerOf", 0, [("tokenId", BYTES)], H160, True),
        method("transfer", 0, [("to", H160), ("tokenId", BYTES), ("data", ANY)], BOOL),
    ]
    for m in ms:
        m.update(changes.get(m["name"], {}))
    ev = event("Transfer", [("from", H160), ("to", H160), ("amount", INT), ("tokenId", BYTES)])
    return manifest(ms, [ev], ["NEP-11"])


class Nep17(unittest.TestCase):
    def test_clean_manifest_passes(self):
        findings, probe = standards.check_manifest(nep17_manifest())
        self.assertEqual(codes(findings, FAIL), [])
        self.assertEqual(codes(findings, WARN), [])
        self.assertIn("nep17.abi", codes(findings, PASS))
        self.assertEqual(probe, ["NEP-17"])

    def test_unsafe_read_method(self):
        findings, _ = standards.check_manifest(nep17_manifest(decimals={"safe": False}))
        self.assertEqual(codes(findings, FAIL), ["nep17.method.safe"])
        self.assertIn("decimals/0 is not marked safe", findings[0].message)

    def test_safe_transfer_can_never_succeed(self):
        findings, _ = standards.check_manifest(nep17_manifest(transfer={"safe": True}))
        msg = next(f.message for f in findings if f.code == "nep17.method.safe")
        self.assertIn("cannot write storage", msg)

    def test_parameter_name_is_a_warning(self):
        p = [{"name": "owner", "type": H160}]
        findings, _ = standards.check_manifest(nep17_manifest(balanceOf={"parameters": p}))
        self.assertEqual(codes(findings, FAIL), [])
        self.assertEqual(codes(findings, WARN), ["nep17.param.name"])

    def test_parameter_type(self):
        p = [{"name": "from", "type": H160}, {"name": "to", "type": H160}, {"name": "amount", "type": INT},
             {"name": "data", "type": "Array"}]
        findings, _ = standards.check_manifest(nep17_manifest(transfer={"parameters": p}))
        self.assertEqual(codes(findings, FAIL), ["nep17.param.type"])

    def test_return_type(self):
        findings, _ = standards.check_manifest(nep17_manifest(transfer={"returntype": INT}))
        self.assertEqual(codes(findings, FAIL), ["nep17.method.return"])

    def test_missing_method_mentions_other_arity(self):
        p = [{"name": "from", "type": H160}, {"name": "to", "type": H160}, {"name": "amount", "type": INT}]
        findings, _ = standards.check_manifest(nep17_manifest(transfer={"parameters": p}))
        f = next(f for f in findings if f.code == "nep17.method.missing")
        self.assertEqual(f.level, FAIL)
        self.assertIn("found transfer/3", f.message)

    def test_event_type_and_missing(self):
        m = nep17_manifest()
        m["abi"]["events"][0]["parameters"][0]["type"] = ANY
        self.assertIn("nep17.event.type", codes(standards.check_manifest(m)[0], FAIL))
        m["abi"]["events"] = []
        self.assertIn("nep17.event.missing", codes(standards.check_manifest(m)[0], FAIL))

    def test_undeclared_token_is_found_and_probed(self):
        m = nep17_manifest()
        m["supportedstandards"] = []
        findings, probe = standards.check_manifest(m)
        self.assertEqual(codes(findings, WARN), ["nep17.undeclared"])
        self.assertEqual(probe, ["NEP-17"])

    def test_standard_name_spelling(self):
        m = nep17_manifest()
        m["supportedstandards"] = ["NEP17", "ERC-20"]
        findings, probe = standards.check_manifest(m)
        self.assertIn("standards.format", codes(findings, WARN))
        self.assertIn("standards.unknown", codes(findings, INFO))
        self.assertEqual(probe, ["NEP-17"])

    def test_normalize(self):
        self.assertEqual(standards.normalize("nep17"), "NEP-17")
        self.assertEqual(standards.normalize("NEP-11"), "NEP-11")
        self.assertIsNone(standards.normalize("ERC-20"))


class Nep11(unittest.TestCase):
    def test_clean_non_divisible(self):
        findings, probe = standards.check_manifest(nep11_manifest())
        self.assertEqual(codes(findings, FAIL), [])
        self.assertEqual(probe, ["NEP-11"])

    def test_missing_decimals(self):
        m = nep11_manifest()
        m["abi"]["methods"] = [x for x in m["abi"]["methods"] if x["name"] != "decimals"]
        self.assertIn("nep11.method.missing", codes(standards.check_manifest(m)[0], FAIL))

    def test_divisible_variant(self):
        # NEP-11 divisible: the common transfer(to, tokenId, data) plus the 5-argument one, ownerOf -> iterator
        m = nep11_manifest()
        ms = m["abi"]["methods"]
        ms[:] = [x for x in ms if x["name"] != "ownerOf"]
        ms += [method("balanceOf", 0, [("owner", H160), ("tokenId", BYTES)], INT, True),
               method("ownerOf", 0, [("tokenId", BYTES)], "InteropInterface", True),
               method("transfer", 0, [("from", H160), ("to", H160), ("amount", INT), ("tokenId", BYTES),
                                      ("data", ANY)], BOOL)]
        findings, _ = standards.check_manifest(m)
        self.assertEqual(codes(findings, FAIL), [])
        self.assertIn("divisible", next(f.message for f in findings if f.code == "nep11.abi"))
        self.assertEqual(standards.variant(m["abi"]).title, "non-fungible token (divisible)")

    def test_nep24_requires_nep11(self):
        m = manifest([method("royaltyInfo", 0, [("tokenId", BYTES), ("royaltyToken", H160),
                                                ("salePrice", INT)], "Array", True)], standards=["NEP-24"])
        self.assertIn("nep24.requires", codes(standards.check_manifest(m)[0], FAIL))


class RealManifests(unittest.TestCase):
    def test_panda_kisses(self):
        with open(fixture_path("panda_kisses.manifest.json"), encoding="utf-8") as fh:
            m = json.load(fh)
        findings, probe = standards.check_manifest(m)
        self.assertEqual(codes(findings, FAIL), ["nep17.method.safe"])
        self.assertEqual(codes(findings, WARN), ["nep17.param.name"])
        self.assertIn("nep27.undeclared", codes(findings, INFO))
        self.assertEqual(probe, ["NEP-17"])


if __name__ == "__main__":
    unittest.main()
