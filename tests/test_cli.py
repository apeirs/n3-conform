"""The command line, end to end, against recorded mainnet answers (no network)."""

import json
import os
import shutil
import tempfile
import unittest

from helpers import fixture_path, read_fixture, run_cli

from n3conform import __version__
from n3conform.cli import _parse_ids

GOLDEN = [  # (contract ref, fixture, exit code): the README output, replayed byte for byte
    ("gas", "gas", 0),
    ("neo", "neo", 0),
    ("5", "nep17_unsafe_throws", 1),
    ("50", "panda_kisses", 1),
    ("7", "ghostmarket_nft", 0),
    ("334", "lizard_nft", 1),
    ("324", "neogo_nex_swap", 0),
    ("27", "flamingo_factory", 1),
    ("264", "forelook_divisible", 1),
    ("30", "flamingo_swap_pair", 1),
    ("95", "alks_tokensof_pairs", 1),
    ("0x1005d400bcc2a56b7352f09e273be3f9933a5fb1", "fusd_neow3j", 1),
    ("0x38bcb5d4802964e595786d2621dbac9cb6949f6d", "cneo_neow3j", 0),
    ("477", "ttm_migration_remove_try", 0),
    ("0xc8eb9fb6ea68798a7bc473f3b8bcb3555d6f5da7 --network testnet", "testnet_neofs_object_nft", 0),
    ("0x4569e04baed358ae4e4f8f01ba7f6792cf4c3048 --network testnet", "testnet_forelook_no_owners", 1),
    ("0x09a1a5ffa2581bc14bcd1c46075cbf6225015680 --network testnet", "testnet_sample_royalty", 1),
]


class Check(unittest.TestCase):
    def test_golden_outputs(self):
        for ref, name, code in GOLDEN:
            with self.subTest(name):
                got_code, out, err = run_cli("check", *ref.split(), "--replay", fixture_path(name + ".json"))
                self.assertEqual(err, "")
                self.assertEqual(got_code, code)
                self.assertEqual(out, read_fixture(name + ".out.txt"))

    def test_json(self):
        code, out, _ = run_cli("check", "50", "--replay", fixture_path("panda_kisses.json"), "--json")
        self.assertEqual(code, 1)
        d = json.loads(out)
        self.assertEqual(d["tool"], f"n3-conform {__version__}")
        self.assertEqual(d["name"], "Panda Kisses")
        self.assertEqual(d["verdict"], "DOES NOT CONFORM")
        self.assertEqual(d["counts"]["FAIL"], 1)
        self.assertEqual(d["supportedstandards"], ["NEP-17"])
        self.assertEqual(d["probed"], ["NEP-17"])
        f = next(x for x in d["findings"] if x["level"] == "FAIL")
        self.assertEqual(f["code"], "nep17.method.safe")

    def test_quiet_hides_pass_lines(self):
        _, out, _ = run_cli("check", "gas", "--replay", fixture_path("gas.json"), "-q")
        self.assertNotIn("PASS", out.split("\n", 3)[3])
        self.assertIn("verdict: CONFORMS", out)

    def test_strict_fails_on_warnings(self):
        args = ("check", "7", "--replay", fixture_path("ghostmarket_nft.json"))
        self.assertEqual(run_cli(*args)[0], 0)
        self.assertEqual(run_cli(*args, "--strict")[0], 1)

    def test_no_probe(self):
        code, out, _ = run_cli("check", "gas", "--replay", fixture_path("gas.json"), "--no-probe")
        self.assertEqual(code, 0)
        self.assertNotIn("Behaviour probes", out)

    def test_unknown_contract(self):
        code, _, err = run_cli("check", "999999", "--replay", fixture_path("unknown_contract.json"))
        self.assertEqual(code, 2)
        self.assertIn("Unknown contract", err)

    def test_bad_reference(self):
        code, _, err = run_cli("check", "not-a-hash", "--replay", fixture_path("gas.json"))
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


class Local(unittest.TestCase):
    def files(self):
        return ("--nef", fixture_path("panda_kisses.nef"), "--manifest", fixture_path("panda_kisses.manifest.json"))

    def test_local_files(self):
        code, out, _ = run_cli("check", *self.files())
        self.assertEqual(code, 1)
        self.assertIn("Panda Kisses  (local files)", out)
        self.assertIn("FAIL  NEP-17: decimals/0 is not marked safe", out)
        self.assertIn("behaviour probes need a deployed contract", out)

    def test_local_fixed_manifest_conforms(self):
        with open(fixture_path("panda_kisses.manifest.json"), encoding="utf-8") as fh:
            m = json.load(fh)
        for x in m["abi"]["methods"]:
            if x["name"] == "decimals":
                x["safe"] = True
            if x["name"] == "balanceOf":
                x["parameters"][0]["name"] = "account"
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "fixed.manifest.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(m, fh)
            code, out, _ = run_cli("check", "--nef", fixture_path("panda_kisses.nef"), "--manifest", path, "--strict")
            self.assertEqual(code, 0, out)
            self.assertIn("verdict: CONFORMS", out)
            nef = os.path.join(d, "broken.nef")
            shutil.copy(fixture_path("panda_kisses.nef"), nef)
            with open(nef, "r+b") as fh:
                fh.seek(-10, os.SEEK_END)
                b = fh.read(1)
                fh.seek(-10, os.SEEK_END)
                fh.write(bytes([b[0] ^ 0xFF]))
            code, out, _ = run_cli("check", "--nef", nef, "--manifest", path)
            self.assertEqual(code, 1)
            self.assertIn("NEF checksum", out)
        finally:
            shutil.rmtree(d)

    def test_local_needs_both_files(self):
        code, _, err = run_cli("check", "--nef", fixture_path("panda_kisses.nef"))
        self.assertEqual(code, 2)
        self.assertIn("--manifest", err)

    def test_missing_file(self):
        code, _, err = run_cli("check", "--nef", "/nonexistent.nef", "--manifest", "/nonexistent.json")
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


class Scan(unittest.TestCase):
    def test_scan_text(self):
        code, out, _ = run_cli("scan", "--ids", "1-60", "--replay", fixture_path("scan_1_60.json"))
        self.assertEqual(code, 0)
        self.assertEqual(out, read_fixture("scan_1_60.out.txt"))

    def test_scan_json_tokens_only(self):
        code, out, _ = run_cli("scan", "--ids", "1-60", "--tokens", "--json", "--replay",
                               fixture_path("scan_1_60.json"))
        self.assertEqual(code, 0)
        d = json.loads(out)
        self.assertTrue(d["contracts"])
        self.assertTrue(all(r["tokens"] for r in d["contracts"]))
        self.assertEqual(sum(d["verdicts"].values()), len(d["contracts"]))
        ids = [r["id"] for r in d["contracts"]]
        self.assertIn(7, ids)
        self.assertIn(50, ids)

    def test_parse_ids(self):
        self.assertEqual(_parse_ids("1-3,7"), [1, 2, 3, 7])
        self.assertEqual(_parse_ids("-3--1"), [-3, -2, -1])
        for bad in ("a-b", "5-1", "1-999999"):
            with self.assertRaises(ValueError):
                _parse_ids(bad)

    def test_bad_ids(self):
        code, _, err = run_cli("scan", "--ids", "x", "--replay", fixture_path("scan_1_60.json"))
        self.assertEqual(code, 2)
        self.assertIn("bad --ids", err)


class Version(unittest.TestCase):
    def test_version(self):
        with self.assertRaises(SystemExit) as cm:
            run_cli("--version")
        self.assertEqual(cm.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
