"""The README's output blocks, replayed from the recorded fixtures: every line it shows must still be printed."""

import json
import os
import re
import unittest
from collections import Counter

from helpers import HERE, fixture_path, run_cli

from n3conform import check_artifacts
from n3conform.cli import render, scan_totals

ROOT = os.path.dirname(HERE)


def readme() -> str:
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fh:
        return fh.read()


def block(first: str) -> list[str]:
    """The fenced block whose first line starts with `first`, without that line, blanks and "..." elisions."""
    blocks, cur = [], None
    for ln in readme().splitlines():
        if ln.startswith("```"):
            cur = [] if cur is None else blocks.append(cur)
        elif cur is not None:
            cur.append(ln)
    for lines in blocks:
        if lines and lines[0].startswith(first):
            start = 1 if first.startswith("$ ") else 0
            return [ln for ln in lines[start:] if ln.strip() not in ("", "...")]
    raise AssertionError(f"no README block starts with {first!r}")


class ReadmeOutput(unittest.TestCase):
    def assert_shown(self, shown: list[str], out: str) -> None:
        """The README lines appear in the output, in order (the README may leave lines out)."""
        got = out.splitlines()
        i = 0
        for line in shown:
            self.assertIn(line, got[i:], "README line not printed (in this order)")
            i = got.index(line, i) + 1

    def check(self, title: str, *argv: str, code: int) -> None:
        got, out, err = run_cli("check", *argv)
        self.assertEqual((got, err), (code, ""))
        self.assert_shown(block(title), out)

    def test_nep17_that_throws(self):
        self.check("Nep17Contract (id 5)", "5", "--replay", fixture_path("nep17_unsafe_throws.json"), code=1)

    def test_lizard(self):
        self.check("lizard (id 334)", "334", "--replay", fixture_path("lizard_nft.json"), code=1)

    def test_gas_quiet(self):
        self.check("GasToken (id -6)", "gas", "-q", "--replay", fixture_path("gas.json"), code=0)

    def test_ghostmarket(self):
        self.check("GhostMarket.NFT (id 7)", "7", "--replay", fixture_path("ghostmarket_nft.json"), code=0)

    def test_remove_try(self):
        self.check("$ n3-conform check 477", "477", "--replay", fixture_path("ttm_migration_remove_try.json"), code=0)

    def test_diff(self):
        got, out, err = run_cli("diff", "--replay", fixture_path("diff_testnet.json"))
        self.assertEqual((got, err), (1, ""))
        self.assert_shown(block("$ n3-conform diff --a"), out)
        got, out, err = run_cli("diff", "--replay", fixture_path("diff_mainnet.json"), "--only", "F,G,H")
        self.assertEqual((got, err), (1, ""))
        self.assert_shown(block("$ n3-conform diff --a http://seed1.neo.org"), out)
        got, out, err = run_cli("diff", "--replay", fixture_path("diff_testnet.json"), "--only", "J1,J2,J4,J6,J7")
        self.assertEqual((got, err), (1, ""))
        self.assert_shown(block("$ n3-conform diff --a http://seed1t5.neo.org:20332 --b https://rpc.t5.n3.nspcc.ru"
                                ":20331 --only J"), out)

    def test_neo_mamba_gate(self):
        with open(fixture_path("mamba_token.nef"), "rb") as fh:
            nef = fh.read()
        with open(fixture_path("mamba_token.manifest.json"), encoding="utf-8") as fh:
            manifest = json.load(fh)
        self.assert_shown(block("$ python gate.py mamba_token.py"), render(check_artifacts(nef, manifest), "local"))

    def test_mainnet_scan_totals(self):
        # The scan block is rebuilt from the committed raw results of that scan.
        with open(os.path.join(ROOT, "reports", "2026-12-03.json"), encoding="utf-8") as fh:
            scan = json.load(fh)
        self.assertEqual(scan["ids"], "1-1000")
        self.assert_shown(block("$ n3-conform scan --ids 1-1000"), scan_totals(scan["contracts"], scan["missing"]))
        tokens = [r for r in scan["contracts"] if r["tokens"]]
        v = Counter(r["verdict"] for r in tokens)
        line = (f"That scan covers {len(tokens)} NEP-17/NEP-11 tokens. {v['DOES NOT CONFORM']} of them have at least "
                f"one hard failure, and only {v['CONFORMS']} pass with no\nwarning at all.")
        self.assertTrue(line in readme(), line)

    def test_code_table_names_real_codes(self):
        with open(os.path.join(ROOT, "src", "n3conform", "probes.py"), encoding="utf-8") as fh:
            src = fh.read()
        codes = re.findall(r"^\| `([a-z0-9_.]+)` \|", readme(), re.M)
        self.assertGreaterEqual(len(codes), 13)
        for code in codes:
            self.assertIn(f'"{code}"', src, code)

    def test_action_version_is_the_package_version(self):
        from n3conform import __version__
        self.assertTrue(f"uses: apeirs/n3-conform@v{__version__}" in readme(), __version__)


if __name__ == "__main__":
    unittest.main()
