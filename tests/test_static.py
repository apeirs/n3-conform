"""Bytecode checks on small hand-assembled contracts and on recorded mainnet contracts."""

import unittest

from helpers import BOOL, H160, INT, asm, event, manifest, method, replay

from n3conform.codec import hash_to_le
from n3conform.nef import MethodToken, Nef
from n3conform.report import FAIL, INFO, PASS, WARN
from n3conform import static
from n3conform.vm import emit_contract_call

GAS = "0xd2a4cff31913016155e38e474a2c06d08be276cf"
STDLIB = "0xacce6fd80d44e1796aa0c2c625e9e4e0ce39efc0"
CM = static.CONTRACT_MANAGEMENT
OTHER = "0x1111111111111111111111111111111111111111"
NOTIFY = ("SYSCALL", "System.Runtime.Notify")
WITNESS = (("push", b"\x01" * 20), ("SYSCALL", "System.Runtime.CheckWitness"), "DROP")


def build(script, methods, events=(), permissions=None, tokens=()):
    nef = Nef("test-compiler", "", list(tokens), script)
    nef.checksum = nef.computed_checksum()
    return nef, manifest(methods, events, permissions=permissions)


def run(script, methods, events=(), permissions=None, lookup=None, tokens=()):
    nef, m = build(script, methods, events, permissions, tokens)
    findings, analysis = static.check(nef, m, local=True, lookup=lookup)
    return findings, analysis


def codes(findings, level=None):
    return sorted(f.code for f in findings if level is None or f.level == level)


TRANSFER_EVENT = event("Transfer", [("from", H160), ("to", H160), ("amount", INT)])


class Events(unittest.TestCase):
    def test_declared_event_with_right_arity(self):
        s = asm(("push", [1, 2, 3]), ("push", "Transfer"), NOTIFY, "PUSHT", "RET")
        f, a = run(s, [method("go", 0, [], BOOL)], [TRANSFER_EVENT])
        self.assertEqual(codes(f, FAIL), [])
        n = a.method("go").notifies[0]
        self.assertEqual((n.event, n.nargs), ("Transfer", 3))

    def test_wrong_arity_faults_since_basilisk(self):
        s = asm(("push", [1, 2]), ("push", "Transfer"), NOTIFY, "RET")
        f, _ = run(s, [method("go", 0)], [TRANSFER_EVENT])
        self.assertEqual(codes(f, FAIL), ["event.arity"])
        self.assertIn("passes 2 argument(s); the manifest declares 3", f[-1].message if f[-1].code == "event.arity"
                      else next(x.message for x in f if x.code == "event.arity"))

    def test_undeclared_event(self):
        s = asm(("push", [1]), ("push", "Minted"), NOTIFY, "RET")
        f, _ = run(s, [method("go", 0)], [TRANSFER_EVENT])
        self.assertEqual(codes(f, FAIL), ["event.undeclared"])
        self.assertIn("event.unused", codes(f, INFO))  # Transfer is never emitted

    def test_older_csharp_append_chain(self):
        # NEWARRAY0 (DUP <arg> APPEND)* PUSHDATA name SYSCALL
        s = asm("NEWARRAY0", "DUP", "PUSH1", "APPEND", "DUP", "PUSH2", "APPEND", ("push", "Fault"), NOTIFY, "RET")
        f, a = run(s, [method("go", 0)], [event("Fault", [("a", "String"), ("b", "Array")])])
        self.assertEqual(a.method("go").notifies[0].nargs, 2)
        self.assertEqual(codes(f, FAIL), [])

    def test_neogo_shape(self):
        # <args> PUSHn PACK STLOC0 PUSHDATA name LDLOC0 SWAP SYSCALL
        s = asm(("INITSLOT", b"\x01\x00"), ("push", [7]), "STLOC0", ("push", "Ping"), "LDLOC0", "SWAP", NOTIFY, "RET")
        f, a = run(s, [method("go", 0)], [event("Ping", [("a", INT), ("b", INT)])])
        self.assertEqual(a.method("go").notifies[0].event, "Ping")
        self.assertEqual(a.method("go").notifies[0].nargs, 1)
        self.assertEqual(codes(f, FAIL), ["event.arity"])

    def test_only_reachable_code_counts(self):
        # the bad Notify sits after RET: no ABI method reaches it
        s = asm("RET", ("push", [1]), ("push", "Minted"), NOTIFY, "RET")
        f, _ = run(s, [method("go", 0)], [])
        self.assertEqual(codes(f, FAIL), [])

    def test_branches_are_followed(self):
        body = asm(("push", [1]), ("push", "Minted"), NOTIFY, "RET")
        s = asm("PUSHT", ("JMPIF", bytes([3])), "RET") + body  # JMPIF +3 skips the RET
        f, _ = run(s, [method("go", 0)], [])
        self.assertEqual(codes(f, FAIL), ["event.undeclared"])


class SafeAndPermissions(unittest.TestCase):
    def test_safe_method_writing_storage(self):
        s = asm(("SYSCALL", "System.Storage.GetContext"), ("push", b"k"), ("push", b"v"),
                ("SYSCALL", "System.Storage.Put"), "RET")
        f, _ = run(s, [method("peek", 0, safe=True)])
        self.assertEqual(codes(f, WARN), ["safe.writes"])
        f, _ = run(s, [method("poke", 0, safe=False)])
        self.assertEqual(codes(f, WARN), [])

    def test_unsafe_call_without_permission(self):
        s = emit_contract_call(hash_to_le(GAS), "transfer", [1, 2, 3, None]) + asm("RET")
        f, _ = run(s, [method("pay", 0)], permissions=[])
        self.assertEqual(codes(f, FAIL), ["permission.missing"])
        f, _ = run(s, [method("pay", 0)], permissions=[{"contract": GAS, "methods": ["transfer"]}])
        self.assertEqual(codes(f, FAIL), [])

    def test_safe_native_needs_no_permission(self):
        s = emit_contract_call(hash_to_le(STDLIB), "serialize", [1]) + asm("RET")
        f, _ = run(s, [method("ser", 0)], permissions=[])
        self.assertEqual(codes(f), ["nef.compiler"])

    def test_unknown_target_is_a_warning_until_resolved(self):
        s = emit_contract_call(hash_to_le(OTHER), "price", []) + asm("RET")
        f, _ = run(s, [method("q", 0)], permissions=[])
        self.assertEqual(codes(f, WARN), ["permission.missing"])
        target = manifest([method("price", 0, [], INT, safe=True)])
        f, _ = run(s, [method("q", 0)], permissions=[], lookup=lambda h: target)
        self.assertEqual(codes(f, WARN), [])
        target["abi"]["methods"][0]["safe"] = False
        f, _ = run(s, [method("q", 0)], permissions=[], lookup=lambda h: target)
        self.assertEqual(codes(f, FAIL), ["permission.missing"])

    def test_group_permission(self):
        key = "02" + "ab" * 32
        s = emit_contract_call(hash_to_le(OTHER), "act", []) + asm("RET")
        target = manifest([method("act", 0)])
        target["groups"] = [{"pubkey": key, "signature": ""}]
        f, _ = run(s, [method("q", 0)], permissions=[{"contract": key, "methods": "*"}], lookup=lambda h: target)
        self.assertEqual(codes(f, FAIL) + codes(f, WARN), [])

    def test_permitted_rules(self):
        m = manifest([], permissions=[{"contract": GAS, "methods": ["balanceOf"]}])
        self.assertTrue(static.permitted(m, GAS, "balanceOf"))
        self.assertFalse(static.permitted(m, GAS, "transfer"))
        self.assertFalse(static.permitted(m, OTHER, "balanceOf"))

    def test_method_token_calls_count(self):
        tok = MethodToken(GAS, "transfer", 4, True, 0x0F)
        s = asm(("CALLT", b"\x00\x00"), "RET")
        f, a = run(s, [method("pay", 0)], permissions=[], tokens=[tok])
        self.assertEqual(a.method("pay").calls[0].method, "transfer")
        self.assertEqual(codes(f, FAIL), ["permission.missing"])


class UpdateAndShape(unittest.TestCase):
    def test_update_with_and_without_witness(self):
        upd = emit_contract_call(hash_to_le(CM), "update", [b"n", b"m", None]) + asm("RET")
        f, _ = run(upd, [method("update", 0)])
        self.assertEqual(codes(f, WARN), ["update.unguarded"])
        guarded = asm(*WITNESS) + upd
        f, _ = run(guarded, [method("update", 0)])
        self.assertEqual(codes(f, WARN), [])
        self.assertIn("update.guarded", codes(f, INFO))

    def test_witness_in_a_called_function_counts(self):
        # update: CALL +5 (the helper), then the update call; the helper does CheckWitness and returns
        upd = emit_contract_call(hash_to_le(CM), "update", [b"n", b"m", None]) + asm("RET")
        helper = asm(*WITNESS, "RET")
        s = asm(("CALL", bytes([2 + len(upd)]))) + upd + helper
        f, _ = run(s, [method("update", 0)])
        self.assertIn("update.guarded", codes(f, INFO))

    def test_offset_not_an_instruction(self):
        s = asm(("push", b"abc"), "RET")  # PUSHDATA1 is 5 bytes: offset 1 is inside it
        f, _ = run(s, [method("bad", 1)])
        self.assertEqual(codes(f, FAIL), ["abi.offset"])

    def test_bad_checksum(self):
        nef, m = build(asm("RET"), [method("go", 0)])
        nef.checksum ^= 1
        f, _ = static.check(nef, m, local=True)
        self.assertEqual(codes(f, FAIL), ["nef.checksum"])

    def test_transfer_without_event_or_witness(self):
        s = asm("PUSHT", "RET")
        tr = method("transfer", 0, [("from", H160), ("to", H160), ("amount", INT), ("data", "Any")], BOOL)
        f, _ = run(s, [tr], [TRANSFER_EVENT])
        self.assertIn("transfer.no_event", codes(f, WARN))
        self.assertIn("transfer.no_witness", codes(f, WARN))


class RealContracts(unittest.TestCase):
    def state(self, fixture, ref):
        st = replay(fixture).call("getcontractstate", [ref])
        return Nef.from_json(st["nef"]), st["manifest"]

    def test_flamingo_factory_fault_event(self):
        # C# 3.1: NEWARRAY0 DUP LDARG1 APPEND PUSHDATA 'Fault' SYSCALL, but Fault is declared with 2 parameters
        nef, m = self.state("flamingo_factory.json", 27)
        f, _ = static.check(nef, m)
        bad = [x for x in f if x.code == "event.arity"]
        self.assertEqual(len(bad), 1)
        self.assertEqual(bad[0].detail, {"offset": 226, "event": "Fault"})

    def test_lizard_calls_it_may_not_make(self):
        nef, m = self.state("lizard_nft.json", 334)
        rpc = replay("lizard_nft.json")
        lookup = lambda h: rpc.call("getcontractstate", [h])["manifest"]  # noqa: E731
        f, _ = static.check(nef, m, lookup=lookup)
        missing = sorted(x.message.split(" calls ")[1].split(" (")[0] for x in f if x.code == "permission.missing")
        self.assertEqual(missing, [
            "0x4380f2c1de98bb267d3ea821897ec571a04fe3e0.rand_between",
            "0x904deb56fdd9a87b48d89e0cc0ac3415f9207840.auth",
            "0x904deb56fdd9a87b48d89e0cc0ac3415f9207840.getAssetItemJSON",
            "0x904deb56fdd9a87b48d89e0cc0ac3415f9207840.offlineMint",
        ])
        self.assertTrue(all(x.level == FAIL for x in f if x.code == "permission.missing"))
        undeclared = {x.detail["event"] for x in f if x.code == "event.undeclared"}
        self.assertEqual(undeclared, {"Update"})

    def test_neogo_contract_is_clean(self):
        nef, m = self.state("neogo_nex_swap.json", 324)
        f, a = static.check(nef, m, lookup=lambda h: None)
        self.assertEqual(codes(f, FAIL), [])
        self.assertIn("bytecode.walk", codes(f, PASS))
        self.assertEqual(sorted(static.describe_calls(a))[0].split()[0], "ContractManagement.destroy")


if __name__ == "__main__":
    unittest.main()
