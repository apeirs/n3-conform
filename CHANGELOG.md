# Changelog

## 0.8.3 (2026-12-24)

- `diff` (since 0.6.0): when neither node answered a request (two timeouts), the pair was counted as `same` and the run
  could exit 0. It is now a divergence, "neither node gave an answer", exit 1.
- `scan`: a node that answered `null` for a contract id had it counted as "not found (destroyed or not yet deployed)", exit 0.
  That is now an error (exit 2).
- `scan --probe`: a token for which no holder or token id was found kept its verdict without a hint that its transfer probes
  were skipped (`check` did say so). The totals now list those ids, and the JSON rows have `probes_skipped`.
- `check` and `scan` stop with an error (exit 2) when the node's answer lacks the contract state, the manifest or the NEF,
  also for a contract named in a permission, or when a `findstorage` answer has no result list. A permission target
  without a manifest was read as "not deployed"; the other cases ended in a traceback.
- C# nodes on neo-cli 3.11.6 refuse JSON-RPC batches of more than 10 requests, so `scan` over more than 10 ids stopped with
  "batch refused" there. The batch is now sent again in the size the node names. NeoGo nodes are not affected, and
  `check` and `diff` send no such batches.

## 0.8.2 (2026-12-22)

- `check` knows what the Huyao hardfork adds: the safe PolicyContract methods `getHardforkActivationHeight` and
  `getTemporaryStorageMaxTTL` no longer give a wrong `permission.missing` FAIL, the native `TemporaryStorage` is named and
  its safe methods need no permission, and `System.Storage.FindWithStart` and `System.Storage.Local.FindWithStart`
  are named in listings. Checked against the neo v3.11.6 source, not on a chain with Huyao active.

## 0.8.1 (2026-12-16)

- `diff`: raw requests. A case with `raw` sends that exact request body, so the JSON-RPC 2.0 envelope can be
  checked: notifications, batches, the `jsonrpc` member, bodies that are not valid JSON. For raw cases an empty
  body is read as "no reply", a batch reply response by response, and a response `jsonrpc` other than `"2.0"` is
  flagged. `reply` lists the ids the answer must carry responses for (`[]`: no reply at all). `expect` may now
  list `"result"` next to error codes.
- 83 new built-in cases (118 in all): 76 read-only edge cases (block/header lookups, storage and state, invoke
  arguments and signers, NEP-11/NEP-17 trackers, `validateaddress`, `getapplicationlog` trigger filters) and J1-J7,
  raw envelope cases. Known, harmless differences are classed with `allow`/`ignore`: `confirmations` read a block
  apart, FAULT `exception` text and stack, applog `exception`/`invocations` keys, `getblockhash -1`, an uppercase
  `0X` hash, an `InteropInterface` argument, the echoed type in `validateaddress [123]`. N7 and N8 name a testnet
  block (`network: testnet`); N7m and N8m are their mainnet twins at block 1,000,000.
- Testnet, 2026-12-15, C# neo-cli 3.11.3 against NeoGo 0.124.0, the new cases: 51 same, 3 variance, 27 divergences.
  16 are more .NET HRESULT error codes from the C# node. New: NeoGo returns diagnostics `invokedcontracts` as an
  array where C# returns the tree object (I16, https://github.com/nspcc-dev/neo-go/issues/4591); NeoGo replies to notifications, alone and in a batch (J1-J3), returns
  -32602 for a missing or non-"2.0" `jsonrpc` and echoes it back (J4, J5), and executes a body with trailing bytes
  instead of returning -32700 (J6); J1-J6: https://github.com/nspcc-dev/neo-go/issues/4592. Also: `findstorage` with `start` equal to the prefix (S3), `{}` from C# for
  `getnep11properties` on NEO (K4, as C1), and trigger `All`/`System` on C# (L6, L8, as G); NeoGo rejects `System` (L8, https://github.com/nspcc-dev/neo-go/issues/4593).
- The testnet recording (`tests/fixtures/diff_testnet.json`) gains the new answers; the mainnet recording
  (`diff_mainnet.json`, C# 3.10.2 against NeoGo 0.124.0) now holds the 0.7.0 cases and 81 of the new ones, N7m and N8m
  among them (N7 and N8 are testnet-only). One more divergence there than on testnet: L2, an unknown trigger filter,
  which C# 3.10.2 answers with a result and NeoGo (and C# 3.11.3) with -32602.

## 0.7.0 (2026-12-15)

- `diff`: three new built-in cases at fixed mainnet blocks, where the C# and NeoGo nodes disagree outside consensus:
  - F, `getnep17transfers`: neo-cli's TokensTracker records balance changes from OnPersist and PostPersist (fee
    burns, GAS rewards) but not their history, so a sender's GAS history is short by its fees. Block 15,730,669:
    1 transfer on neo-cli, 2 on NeoGo (the 320944 fee burn under the block hash). https://github.com/neo-project/neo-node/issues/1196
  - G, `getapplicationlog` with trigger `All`: neo-cli 3.10.2 and 3.11.3 return no executions (the filter compares
    names, not flags); NeoGo returns OnPersist and PostPersist. https://github.com/neo-project/neo-node/issues/1197
  - H, `getnep11transfers`: NeoGo leaves out transfers by a contract deployed in the same block. NNS mints
    `neo.neo` and `ngd.neo` in its deploy transaction at block 2,256,086; neo-cli lists both. https://github.com/nspcc-dev/neo-go/issues/4583
- A case can name a `network` (`mainnet` or `testnet`); it is skipped, and listed as skipped, when node a is on
  another network. F and H are mainnet-only; G takes its block hash from node a and also diverges on testnet.
- Mainnet, 2026-12-15, C# neo-cli 3.10.2 against NeoGo 0.124.0: 35 requests, 12 same, 5 variance, 18 divergences;
  A-E unchanged from 0.6.0. Recorded in `tests/fixtures/diff_mainnet.json` with its expected output; the testnet
  recording gains G (testnet: 33 requests, 16 divergences).

## 0.6.0 (2026-12-15)

- New command `diff --a URL --b URL [--cases FILE]`: sends the same JSON-RPC requests to two nodes and classes each
  pair of answers as same, NEP-23 variance or divergence. Error codes are checked against NEP-23 on both sides
  (outside -1..-65536, or reserved and undefined), a non-JSON-RPC answer such as a proxy's HTTP 502 page counts as a
  divergence, and a case can state the code NEP-23 calls for (`expect`), accepted alternatives (`allow`) and result
  fields to skip (`ignore`). `--only`, `-q`, `--json`, `--record` and `--replay` work as in `check`.
- 32 built-in read-only cases (`src/n3conform/diff_cases.json`): bad parameters, unknown hashes, contracts, state
  roots and sessions, `findstates` with `count` 0 and -1, `getstateroot` with a hash, heights beyond the tip, and
  controls. `{stateroot:N}`/`{blockhash:N}` are filled from node a, so the file runs on mainnet and testnet.
- Testnet, 2026-12-15, C# neo-cli 3.11.3 against NeoGo 0.124.0: 12 same, 5 variance, 15 divergences. The C# node
  returns .NET HRESULTs as error codes for 8 requests, -32602 instead of -105 for an unknown `getapplicationlog`
  hash, and `{}` instead of -608 for a faulting `getnep11properties`. NeoGo answers `findstates` with `count` -1 with
  an HTTP 502 and with `count` 0 with an empty truncated page, and `getstateroot` takes a block hash, not a state
  root hash. The run is recorded in `tests/fixtures/diff_testnet.json` with its expected output.
- Tests: NEP-23 code rules, classification, placeholders, a record/replay round trip against a local HTTP node, and
  the recorded testnet run.

## 0.5.0 (2026-12-12)

- Bytecode: new finding `remove.try` (INFO), a reachable `REMOVE` between a `TRY` and its catch handler, or in a
  function called from there. An out-of-range `REMOVE` index FAULTs past the catch today; neo-vm#618 (open)
  proposes making it catchable at a future hardfork, so such a catch block would start to run. The innermost
  `TRY` is named; finally-only `TRY`s and handlers in other contracts are not counted.
- Mainnet, ids 1-1000 (758 contracts; the highest deployed id is 765) at block 15,653,568: 35 can reach `REMOVE` (40
  sites), 181 have a `TRY` with a catch, and 1 gets `remove.try`: TTMTokenMigration (id 477), whose `REMOVE` is the
  compiled `List.Remove(item)` helper with an in-range loop index, so its behaviour would not change.
- Tests: assembled TRY/CALL/nested/finally-only cases and a recorded fixture and CLI golden output for id 477.

## 0.4.0 (2026-12-04)

- Bytecode: new finding `msg.null`, an `ASSERTMSG` or `ABORTMSG` whose message is a constant Null. A passing
  `ASSERTMSG` with a Null message FAULTs on Neo.VM builds without neo-vm#620, and neo-vm#622 (open) proposes that any
  Null message FAULT from the Iara hardfork; its discussion turns on whether deployed contracts rely on Null. WARN
  for `ASSERTMSG`, INFO for `ABORTMSG` (it FAULTs either way). The message is followed back to its push over
  straight-line code, through locals and method-token calls (CALLT), and into every call of an `assert(cond, msg)`
  helper when the message is one of the helper's arguments. Joined paths and computed messages are not judged.
- Mainnet, ids 1-1000 at block 15,429,389: no contract gets `msg.null`. 403 of the 621 reachable `ASSERTMSG` sites
  and 6,373 of the 6,493 `ABORTMSG` sites take a constant string; the rest compute the message (README).
- CI: NeoGo (Go) compiler gate. `examples/neo-go` is a NEP-17 token built with the NeoGo 0.124.0 release binary
  (checksum pinned, Go 1.26). The `neo-go` job requires `--strict` CONFORMS, deploys the `.nef` on a neotest chain
  and transfers, and requires a copy without `balanceOf` in `safemethods` to be refused: NeoGo itself refuses it
  while NEP-17 is declared, and n3-conform refuses it once the declaration is removed and NeoGo compiles it.
- CI: nccs (C#) compiler gate. `examples/nccs` is a NEP-17 token on the framework's `Nep17Token`, compiled by
  nccs 3.11.3 (the `Neo.Compiler.CSharp` dotnet tool, .NET SDK 10.0.404) with Neo.SmartContract.Framework pinned to
  3.11.3. The `nccs` job requires CONFORMS WITH WARNINGS (`balanceOf` parameter `owner`, the standard says
  `account`; it comes from `Nep17Token`), deploys the `.nef` on a neo-go test node and transfers, and requires a
  copy whose `_deploy` notifies an undeclared event to be refused (exit 1, DOES NOT CONFORM). nccs itself refuses
  a copy whose `symbol` lacks `[Safe]` (NC3006), even without `[SupportedStandards]`: `Nep17Token` declares NEP-17.

## 0.3.2 (2026-12-03)

Found by running 0.3.1 on neow3j contracts (Flamingo FUSD, id 293; NeoCompounder cNEO, id 312).

- Probes: neow3j compiles `return true` to `PUSH1`, so its tokens return Integer 1/0 from `transfer` (as do the old
  neo3-boa NFTs such as ALKS). NeoVM treats 1/0 as true/false, so the transfer checks now do too, and the event,
  balance and supply checks that follow run; the type difference is one WARN `transfer.type` per contract. 0.3.1
  reported every transfer check as FAIL and skipped the rest: FUSD went from 6 FAIL to 1 (its `data` parameter is
  an Array), cNEO from 5 FAIL to 0 (CONFORMS WITH WARNINGS), and ALKS (NEP-11) loses its transfer FAIL. Any other
  Integer, or any other type, still FAILs.
- Bytecode: the target of a `System.Contract.Call` is found by a short walk back over the stack instead of one fixed
  pattern. neow3j pushes the hash before the arguments (`PUSHDATA hash <args> SWAP PUSH15 SWAP PUSHDATA method SWAP`),
  and some neow3j and NeoGo code keeps the hash or the arguments in a local; 0.3.1 listed those calls as dynamic.
  They now count for `upgradeable`/`destroyable` and `permission.missing` and appear under "Calls out". The walk
  stops where another path joins.
- The mainnet scan is unchanged by these fixes: the static scan of ids 1-1000 at block ~15,416,138 gives the same
  totals and failure codes as `reports/2026-12-03-2.json` (470 / 131 / 157); 19 contracts, 17 of them neow3j, gain an
  update/destroy INFO.
- The same 272 tokens scanned with `--probe` (0.3.1 against 0.3.2, run side by side on 3 December): 15 tokens returned Integer
  from `transfer` (5 neow3j, 10 neo3-boa 0.9-0.11) and lose 1 to 5 transfer FAILs each; 2 change verdict, LollipopNFT
  (200) and cNEO (312), from DOES NOT CONFORM to CONFORMS WITH WARNINGS. No FAIL was added.
- Tests: recorded mainnet fixtures for FUSD and cNEO (CLI golden outputs, probe and call-site tests), a tape whose
  transfer returns Integer 2 (still FAIL), and assembled neow3j call sites.

### Also in 0.3.2 (merged after 0.3.1)

- Monthly mainnet report: `python -m n3conform.monthly` scans ids 1..N (N found by scanning in blocks of 200 until a
  whole block is not deployed), writes `reports/NAME.md` and `.json`, and diffs against the newest earlier report
  (new, fixed, regressed, gone). A node error, or fewer than 90% of the previous report's contracts, writes nothing
  and exits 2. `.github/workflows/monthly-report.yml` runs it on the 1st of each month and commits the result.
- `cli.scan_ids()` and `cli.scan_doc()`: the `scan` loop and its JSON document, shared with the monthly report.

## 0.3.1 (2026-12-03)

Found by running every README example live on mainnet with a fresh install of 0.3.0.

- A node error no longer becomes a note, a skipped check or a different finding; the run stops with exit code 2
  and the error. Before: an error during the probes left them out of the verdict with a note (`check` could print
  CONFORMS with probes missing); any `findstorage` error became "findstorage not available" (only "method not
  found" still does, with the `--holder` hint); a failed lookup of a called contract was read as "not deployed",
  which turns a call to a safe method into WARN `permission.missing`; `scan` counted any `getcontractstate` error
  as "not found" and `scan --probe` fell back to the static verdict. Only "Unknown contract" (-100/-102) means not
  deployed.
- Transfer findings name an Integer result: "returned Integer 1, not the Boolean the standard's transfer
  returns" instead of "returned 1" (old neo3-boa NFTs such as ALKS, ids 95, 96, 102, 118 and 200).
- `scan --probe` shows which id it is probing on a terminal; the README says the 87-contract probe scan takes about
  5 minutes.
- README: the mainnet scan block is today's (ids 1-1000, block ~15,410,207: 131 with warnings, 157 do not conform;
  the 29 November numbers were 128/160) and is rebuilt from `reports/2026-12-03.json` by a test; a venv/pipx hint;
  the neo-mamba install command. `examples/neo-mamba/gate.py` installed `n3-conform` from PyPI, where it is not
  published: it now installs from GitHub, with neo-mamba pinned to `dbdd4fa` as in CI.
- Tests replay every README output block from the recorded fixtures (`tests/test_readme.py`) and inject node
  errors into recorded tapes (`tests/test_rpc_errors.py`).

## 0.3.0 (2026-12-03)

- Divisible NEP-11 probes: the `ownerOf` co-owner iterator, `balanceOf(owner, tokenId)`, and a partial
  `transfer(from, to, 1, tokenId, data)` with exact balance deltas, the `Transfer` event and the co-owner list
  afterwards (`ownerof.coowners`, `balanceof.token`, `transfer.partial`, `transfer.partial.deltas`,
  `transfer.partial.owners`).
- NEP-24 `royaltyInfo` probes: HALT, the `[recipient, amount]` pair shape, 20-byte recipients and amounts within the
  sale price (`royalty.halt`, `royalty.shape`, `royalty.recipient`, `royalty.amount`).
- `tokens()`/`tokensOf()` consistency: `ownerOf` agrees for every id `tokensOf(owner)` yields, and each of them is in
  `tokens()` (`tokensof.ownerof`, `tokensof.subset`). On mainnet this finds 8 neo3-boa NFTs whose `tokensOf` yields
  storage pairs or empty ids.
- Fix: the NEP-17 holder lookup failed on neo-go 0.124 nodes (now every public mainnet seed) with "invalid start:
  illegal base64", because 0.2.1 sent an integer `findstorage` start. The first page now sends no start and later
  pages send back the node's `next` unchanged. Live runs of tokens such as FlamingoSwapPair (id 30) get their
  transfer probes back.
