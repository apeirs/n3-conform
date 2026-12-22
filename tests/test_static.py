"""Bytecode checks on small hand-assembled contracts and on recorded mainnet contracts."""

import unittest

from helpers import BOOL, CNEO, FUSD, H160, INT, asm, event, manifest, method, replay

from n3conform.codec import hash_to_le
from n3conform.nef import MethodToken, Nef
from n3conform.report import FAIL, INFO, PASS, WARN
from n3conform import static
from n3conform.vm import SYSCALLS, emit_contract_call

GAS = "0xd2a4cff31913016155e38e474a2c06d08be276cf"
STDLIB = "0xacce6fd80d44e1796aa0c2c625e9e4e0ce39efc0"
NEO = "0xef4073a0f2b305a38ec4050e4d3d28bc40ea63f5"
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

    def test_huyao_native_methods(self):
        policy, temporary = "0xcc5e4edd9f5f8dba8bb65734541df7a1c081c67b", "0x93463501fc72d6a55ba38ead9c8b1ae91b15c2bb"
        for target, name, safe in ((policy, "getHardforkActivationHeight", True), (policy, "getTemporaryStorageMaxTTL", True),
                                   (policy, "activateHardfork", False), (temporary, "get", True), (temporary, "find", True),
                                   (temporary, "getExpiration", True), (temporary, "put", False)):
            with self.subTest(name):
                s = emit_contract_call(hash_to_le(target), name, [1]) + asm("RET")
                f, _ = run(s, [method("q", 0)], permissions=[])
                self.assertEqual(codes(f, FAIL) + codes(f, WARN), [] if safe else ["permission.missing"])
                self.assertEqual(codes(f, FAIL), [] if safe else ["permission.missing"])
        self.assertEqual(static.native_name(temporary), "TemporaryStorage")

    def test_huyao_syscalls_are_named(self):
        self.assertEqual(SYSCALLS.get(bytes.fromhex("50b33294")), "System.Storage.FindWithStart")
        self.assertEqual(SYSCALLS.get(bytes.fromhex("a48b8008")), "System.Storage.Local.FindWithStart")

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


class ContractCalls(unittest.TestCase):
    def test_neow3j_call_shape(self):
        # neow3j: PUSHDATA hash <args array> SWAP PUSH15 SWAP PUSHDATA method SWAP SYSCALL (FUSD update, offset 148)
        s = asm(("push", hash_to_le(CM)), "LDARG0", "LDARG1", "PUSH2", "NEWARRAY", "DUP", "ROT", "PUSH1", "SWAP",
                "SETITEM", "DUP", "ROT", "PUSH0", "SWAP", "SETITEM", "SWAP", "PUSH15", "SWAP", ("push", b"update"),
                "SWAP", ("SYSCALL", "System.Contract.Call"), "RET")
        f, a = run(s, [method("update", 0, [("nef", "ByteArray"), ("manifest", "String")])])
        self.assertEqual([(c.contract, c.method) for c in a.method("update").calls], [(CM, "update")])
        self.assertEqual(codes(f, WARN), ["update.unguarded"])

    def test_hash_through_a_local(self):
        # cNEO: PUSHDATA GAS STLOC0 SYSCALL ... STLOC1 LDLOC0 LDLOC1 <args> ... SYSCALL Contract.Call
        s = asm(("INITSLOT", b"\x02\x00"), ("push", hash_to_le(GAS)), "STLOC0",
                ("SYSCALL", "System.Runtime.GetExecutingScriptHash"), "STLOC1", "LDLOC0", "LDLOC1", "PUSH1", "NEWARRAY",
                "DUP", "ROT", "PUSH0", "SWAP", "SETITEM", "SWAP", "PUSH15", "SWAP", ("push", b"balanceOf"), "SWAP",
                ("SYSCALL", "System.Contract.Call"), "RET")
        _, a = run(s, [method("bal", 0)])
        self.assertEqual([(c.contract, c.method) for c in a.method("bal").calls], [(GAS, "balanceOf")])

    def test_dynamic_or_joined_values_are_not_resolved(self):
        call = asm("SWAP", "PUSH15", "SWAP", ("push", b"transfer"), "SWAP", ("SYSCALL", "System.Contract.Call"), "RET")
        _, a = run(asm("LDARG0", "NEWARRAY0") + call, [method("go", 0)])  # hash is an argument
        self.assertEqual(a.method("go").calls, [])
        # hash pushed on one branch only: JMPIF over it joins two paths before the call
        s = asm("LDARG0", ("JMPIF", bytes([2 + 22])), ("push", hash_to_le(GAS)), "NEWARRAY0") + call
        _, a = run(s, [method("go", 0)])
        self.assertEqual(a.method("go").calls, [])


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


class NullMessages(unittest.TestCase):
    """ABORTMSG/ASSERTMSG with a Null message (neo-vm#620, neo-vm#622)."""

    def test_assert_with_pushnull(self):
        f, _ = run(asm("PUSHT", "PUSHNULL", "ASSERTMSG", "RET"), [method("go", 0)])
        hit = [x for x in f if x.code == "msg.null"]
        self.assertEqual([(x.level, x.detail) for x in hit], [(WARN, {"offset": 2, "null_at": 1, "call_at": None})])
        self.assertIn("neo-vm#622", hit[0].message)

    def test_abort_with_pushnull_is_info(self):
        f, _ = run(asm("PUSHNULL", "ABORTMSG"), [method("go", 0)])
        self.assertEqual([(x.level, x.code) for x in f if x.code == "msg.null"], [(INFO, "msg.null")])

    def test_null_through_a_local(self):
        s = asm(("INITSLOT", b"\x01\x01"), "PUSHNULL", "STLOC0", "LDARG0", "LDLOC0", "ASSERTMSG", "RET")
        f, _ = run(s, [method("go", 0, [("x", "Boolean")])])
        self.assertEqual(codes(f, WARN), ["msg.null"])

    def test_walk_steps_over_a_method_token_call(self):
        # PUSHT PUSHNULL LDARG0 CALLT #0 ASSERTMSG: the token (1 parameter, no return value) leaves the Null on top
        tok = MethodToken(OTHER, "log", 1, False, 15)
        f, _ = run(asm("PUSHT", "PUSHNULL", "LDARG0", ("CALLT", b"\x00\x00"), "ASSERTMSG", "RET"),
                   [method("go", 0, [("x", "Integer")])], tokens=[tok])
        self.assertEqual(codes(f, WARN), ["msg.null"])

    def test_null_passed_to_an_assert_helper(self):
        # C#-style helper: assert(cond, msg) { LDARG0 LDARG1 ASSERTMSG }, called with a string and with Null
        helper = asm(("INITSLOT", b"\x00\x02"), "LDARG0", "LDARG1", "ASSERTMSG", "RET")  # 7 bytes
        good = asm(("push", b"no"), "PUSHT", ("CALL", bytes([256 - 12])), "RET")  # CALL at 12 -> 0
        f, _ = run(helper + good, [method("good", 7)])
        self.assertNotIn("msg.null", codes(f))
        bad = asm("PUSHNULL", "PUSHT", ("CALL", bytes([256 - 9])), "RET")  # CALL at 9 -> 0
        f, _ = run(helper + bad, [method("bad", 7)])
        hit = [x for x in f if x.code == "msg.null"]
        self.assertEqual([(x.level, x.detail) for x in hit], [(WARN, {"offset": 5, "null_at": 7, "call_at": 9})])
        self.assertIn("passed by the call at 9", hit[0].message)

    def test_string_unknown_or_joined_messages_are_not_flagged(self):
        for s in (asm("PUSHT", ("push", b"why"), "ASSERTMSG", "RET"),  # a string
                  asm("PUSHT", ("push", b"\x01"), "PUSH0", "PICKITEM", "ASSERTMSG", "RET"),  # computed
                  asm("LDARG0", ("JMPIF", bytes([3])), "PUSHNULL", "PUSHT", "SWAP", "ASSERTMSG", "RET")):  # join
            f, _ = run(s, [method("go", 0, [("x", "Boolean")])])
            self.assertNotIn("msg.null", codes(f))

    def test_unreachable_code_is_not_flagged(self):
        f, _ = run(asm("RET", "PUSHT", "PUSHNULL", "ASSERTMSG", "RET"), [method("go", 0)])
        self.assertNotIn("msg.null", codes(f))

    def test_real_contracts_have_string_messages(self):
        # GhostMarket NFT (id 7, C# 3.7.4) asserts through a helper (ASSERTMSG at 3695) called with strings
        st = replay("ghostmarket_nft.json").call("getcontractstate", [7])
        f, a = static.check(Nef.from_json(st["nef"]), st["manifest"])
        self.assertNotIn("msg.null", codes(f))
        self.assertIn(3695, [i.offset for i in a.instrs if i.name == "ASSERTMSG"])


class RemoveInTry(unittest.TestCase):
    """REMOVE that a catch block of the same contract could catch (neo-vm#618)."""

    def hits(self, script):
        f, _ = run(script, [method("go", 0)])
        return [(x.level, x.detail) for x in f if x.code == "remove.try"]

    def test_remove_inside_try(self):
        s = asm(("TRY", b"\x08\x00"), "NEWARRAY0", "PUSH5", "REMOVE", ("ENDTRY", b"\x05"),  # 0 3 4 5 6
                "DROP", ("ENDTRY", b"\x02"), "RET")  # catch 8, 9, 11
        self.assertEqual(self.hits(s), [(INFO, {"offset": 5, "try_at": 0, "catch_at": 8})])
        f, _ = run(s, [method("go", 0)])
        self.assertIn("neo-vm#618", next(x.message for x in f if x.code == "remove.try"))

    def test_remove_in_a_function_called_from_try(self):
        s = asm(("TRY", b"\x08\x00"), ("CALL", b"\x09"), "NOP", ("ENDTRY", b"\x05"),  # 0 3(->12) 5 6
                "DROP", ("ENDTRY", b"\x02"), "RET",  # catch 8, 9, 11
                "NEWARRAY0", "PUSH5", "REMOVE", "RET")  # 12 13 14 15
        self.assertEqual(self.hits(s), [(INFO, {"offset": 14, "try_at": 0, "catch_at": 8})])

    def test_innermost_try_is_named(self):
        s = asm(("TRY", b"\x14\x00"), ("TRY", b"\x0b\x00"), "NEWARRAY0", "PUSH5", "REMOVE",  # 0 3 6 7 8
                ("ENDTRY", b"\x08"), "NOP", "NOP", "NOP", "DROP", ("ENDTRY", b"\x02"),  # 9 11-13 catch 14, 15
                ("ENDTRY", b"\x06"), "NOP", "DROP", ("ENDTRY", b"\x02"), "RET")  # 17 19 catch 20, 21, 23
        self.assertEqual(self.hits(s), [(INFO, {"offset": 8, "try_at": 3, "catch_at": 14})])

    def test_not_flagged(self):
        for s in (asm(("TRY", b"\x06\x00"), "NOP", ("ENDTRY", b"\x07"),  # in the catch block itself
                      "NEWARRAY0", "PUSH5", "REMOVE", ("ENDTRY", b"\x02"), "RET"),
                  asm(("TRY", b"\x00\x08"), "NEWARRAY0", "PUSH5", "REMOVE",  # finally only: it rethrows
                      ("ENDTRY", b"\x03"), "ENDFINALLY", "RET"),
                  asm(("TRY", b"\x05\x00"), ("ENDTRY", b"\x04"), ("ENDTRY", b"\x02"),  # after the TRY
                      "NEWARRAY0", "PUSH5", "REMOVE", "RET"),
                  asm("RET", ("TRY", b"\x08\x00"), "NEWARRAY0", "PUSH5", "REMOVE",  # unreachable
                      ("ENDTRY", b"\x05"), "DROP", ("ENDTRY", b"\x02"), "RET")):
            self.assertEqual(self.hits(s), [])

    def test_real_contract(self):
        # TTMTokenMigration (id 477, C# 3.3.0): testSuite() wraps cancelMigration() in try/catch, and that reaches the
        # compiled List.Remove helper (REMOVE at 2095); its index is a loop counter below SIZE, so it stays in range
        st = replay("ttm_migration_remove_try.json").call("getcontractstate", [477])
        f, _ = static.check(Nef.from_json(st["nef"]), st["manifest"])
        hit = [x for x in f if x.code == "remove.try"]
        self.assertEqual([(x.level, x.detail) for x in hit], [(INFO, {"offset": 2095, "try_at": 8166, "catch_at": 8190})])
        self.assertIn("reachable from testSuite/0", hit[0].message)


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

    def test_neow3j_calls_resolved(self):
        # 0.3.1 resolved none of these: neow3j pushes the hash before the arguments.
        for fixture, ref, want in (
            ("fusd_neow3j.json", FUSD, {(CM, "update"), (CM, "destroy"), (CM, "getContract")}),
            ("cneo_neow3j.json", CNEO, {(CM, "update"), (CM, "destroy"), (CM, "getContract"), (GAS, "balanceOf"),
                                        (GAS, "transfer"), (NEO, "balanceOf"), (NEO, "transfer")}),
        ):
            with self.subTest(fixture):
                nef, m = self.state(fixture, ref)
                f, a = static.check(nef, m, lookup=lambda h: None)
                self.assertEqual({(c.contract, c.method) for mf in a.methods for c in mf.calls}, want)
                self.assertEqual(codes(f, FAIL), [])
                self.assertIn("update.guarded", codes(f, INFO))
                self.assertIn("destroy.guarded", codes(f, INFO))

    def test_neogo_contract_is_clean(self):
        nef, m = self.state("neogo_nex_swap.json", 324)
        f, a = static.check(nef, m, lookup=lambda h: None)
        self.assertEqual(codes(f, FAIL), [])
        self.assertIn("bytecode.walk", codes(f, PASS))
        self.assertEqual(sorted(static.describe_calls(a))[0].split()[0], "ContractManagement.destroy")


if __name__ == "__main__":
    unittest.main()
