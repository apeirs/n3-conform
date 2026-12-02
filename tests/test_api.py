"""The library API: check compiled artifacts in memory (e.g. straight from neo-mamba's compiler), no network."""

import json
import unittest

from helpers import fixture_path, read_fixture, run_cli

from n3conform import check_artifacts, check_local, implemented_standards
from n3conform.nef import Nef, NefError

PANDA_NEF, PANDA_MANIFEST = fixture_path("panda_kisses.nef"), fixture_path("panda_kisses.manifest.json")
MAMBA_NEF, MAMBA_MANIFEST = fixture_path("mamba_token.nef"), fixture_path("mamba_token.manifest.json")


def load(nef_path, manifest_path):
    with open(nef_path, "rb") as fh:
        nef = fh.read()
    with open(manifest_path, encoding="utf-8") as fh:
        return nef, json.load(fh)


class MambaLike:
    """What neo-mamba's compile_source_to_nef returns: a NEF with to_array(), a manifest with to_json()."""

    def __init__(self, nef: bytes, manifest: dict):
        self.nef, self.manifest = nef, manifest

    def to_array(self) -> bytes:
        return self.nef

    def to_json(self) -> dict:
        return self.manifest


def codes(res):
    return [(f.level, f.code) for f in res.findings]


class CheckArtifacts(unittest.TestCase):
    def test_same_result_as_local_files(self):
        nef, manifest = load(PANDA_NEF, PANDA_MANIFEST)
        want = check_local(PANDA_NEF, PANDA_MANIFEST).to_json()
        self.assertEqual(check_artifacts(nef, manifest).to_json(), want)
        self.assertEqual(check_artifacts(Nef.from_bytes(nef), json.dumps(manifest)).to_json(), want)
        self.assertEqual(check_artifacts(bytearray(nef), json.dumps(manifest).encode()).to_json(), want)

    def test_accepts_compiler_objects(self):
        nef, manifest = load(PANDA_NEF, PANDA_MANIFEST)
        obj = MambaLike(nef, manifest)
        self.assertEqual(check_artifacts(obj, obj).to_json(), check_local(PANDA_NEF, PANDA_MANIFEST).to_json())

    def test_failed_follows_cli_exit_rule(self):
        nef, manifest = load(PANDA_NEF, PANDA_MANIFEST)
        self.assertTrue(check_artifacts(nef, manifest).failed())  # decimals not safe: FAIL
        nef, manifest = load(MAMBA_NEF, MAMBA_MANIFEST)
        res = check_artifacts(nef, manifest)
        self.assertFalse(res.failed())
        self.assertTrue(res.failed(strict=True))  # the 'from_' parameter name is a WARN

    def test_bad_nef_raises(self):
        _, manifest = load(PANDA_NEF, PANDA_MANIFEST)
        with self.assertRaises(NefError):
            check_artifacts(b"not a nef", manifest)


class NeoMambaOutput(unittest.TestCase):
    """examples/neo-mamba/mamba_token.py compiled by neo-mamba 3.3.0 (the fixture is its real output)."""

    def test_golden(self):
        code, out, err = run_cli("check", "--nef", MAMBA_NEF, "--manifest", MAMBA_MANIFEST)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, read_fixture("mamba_token.out.txt"))

    def test_findings(self):
        res = check_artifacts(*load(MAMBA_NEF, MAMBA_MANIFEST))
        self.assertEqual(res.compiler, "neo-mamba")
        self.assertIn(("PASS", "nep17.abi"), codes(res))
        self.assertIn(("WARN", "nep17.param.name"), codes(res))
        self.assertFalse([c for lvl, c in codes(res) if lvl == "FAIL"])

    def test_breaking_it_fails(self):
        nef, manifest = load(MAMBA_NEF, MAMBA_MANIFEST)
        for m in manifest["abi"]["methods"]:
            if m["name"] == "decimals":
                m["safe"] = False
        res = check_artifacts(nef, manifest)
        self.assertTrue(res.failed())
        self.assertIn(("FAIL", "nep17.method.safe"), codes(res))


class ImplementedStandards(unittest.TestCase):
    def test_declared_and_undeclared(self):
        self.assertEqual(implemented_standards(load(MAMBA_NEF, MAMBA_MANIFEST)[1]), ["NEP-17", "NEP-29"])

    def test_failing_signature_is_not_offered(self):
        # Panda Kisses declares NEP-17 but decimals/symbol are not safe: not offered for supportedstandards
        self.assertEqual(implemented_standards(load(PANDA_NEF, PANDA_MANIFEST)[1]), ["NEP-27", "NEP-29"])

    def test_requires(self):
        royalty = {"name": "royaltyInfo", "parameters": [{"name": "tokenId", "type": "ByteArray"},
                   {"name": "royaltyToken", "type": "Hash160"}, {"name": "salePrice", "type": "Integer"}],
                   "returntype": "Array", "offset": 0, "safe": True}
        manifest = {"abi": {"methods": [royalty], "events": []}}
        self.assertNotIn("NEP-24", implemented_standards(manifest))  # NEP-24 needs NEP-11

    def test_accepts_manifest_object(self):
        manifest = load(MAMBA_NEF, MAMBA_MANIFEST)[1]
        self.assertEqual(implemented_standards(MambaLike(b"", manifest)), ["NEP-17", "NEP-29"])


if __name__ == "__main__":
    unittest.main()
