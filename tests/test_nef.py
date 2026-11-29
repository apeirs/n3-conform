"""NEF parsing, serialisation and checksum, on a real mainnet NEF (Panda Kisses, id 50)."""

import json
import unittest

from helpers import fixture_path, replay

from n3conform.nef import MAGIC, Nef, NefError, flags_from_text, flags_text


def panda_bytes() -> bytes:
    with open(fixture_path("panda_kisses.nef"), "rb") as fh:
        return fh.read()


class NefFile(unittest.TestCase):
    def test_parse_real_nef(self):
        nef = Nef.from_bytes(panda_bytes())
        self.assertEqual(nef.magic, MAGIC)
        self.assertEqual(nef.compiler, "Neo.Compiler.CSharp 3.0.3")
        self.assertEqual(len(nef.script), 2258)
        self.assertTrue(nef.checksum_ok())

    def test_round_trip(self):
        raw = panda_bytes()
        self.assertEqual(Nef.from_bytes(raw).to_bytes(), raw)

    def test_rpc_json_matches_file(self):
        st = replay("panda_kisses.json").call("getcontractstate", [50])
        from_json = Nef.from_json(st["nef"])
        self.assertEqual(from_json.to_bytes(), panda_bytes())
        self.assertEqual(from_json.checksum, st["nef"]["checksum"])

    def test_corrupt_script_breaks_checksum(self):
        raw = bytearray(panda_bytes())
        raw[-10] ^= 0xFF  # inside the script, before the 4 checksum bytes
        nef = Nef.from_bytes(bytes(raw))
        self.assertFalse(nef.checksum_ok())
        self.assertNotEqual(nef.computed_checksum(), nef.checksum)

    def test_bad_magic(self):
        raw = bytearray(panda_bytes())
        raw[0] ^= 1
        with self.assertRaises(NefError):
            Nef.from_bytes(bytes(raw))

    def test_truncated(self):
        with self.assertRaises(NefError):
            Nef.from_bytes(panda_bytes()[:100])

    def test_trailing_garbage(self):
        with self.assertRaises(NefError):
            Nef.from_bytes(panda_bytes() + b"\x00")

    def test_tokens_from_neogo_contract(self):
        st = replay("neogo_nex_swap.json").call("getcontractstate", [324])
        nef = Nef.from_json(st["nef"])
        self.assertTrue(nef.checksum_ok())
        self.assertTrue(nef.compiler.startswith("neo-go-"))
        self.assertGreater(len(nef.tokens), 0)
        again = Nef.from_bytes(nef.to_bytes())
        self.assertEqual([t.method for t in again.tokens], [t.method for t in nef.tokens])
        self.assertEqual(json.dumps(st["nef"]["tokens"][0]["hash"]).strip('"'), nef.tokens[0].hash)

    def test_call_flags(self):
        self.assertEqual(flags_from_text("All"), 0x0F)
        self.assertEqual(flags_from_text("ReadStates, AllowCall"), 0x05)
        self.assertEqual(flags_from_text(7), 7)
        self.assertEqual(flags_text(0x0F), "All")


if __name__ == "__main__":
    unittest.main()
