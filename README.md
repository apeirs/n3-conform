# n3-conform

Does a Neo N3 contract really conform to the NEP standards it claims? Check any deployed contract, or a `.nef` +
manifest before you deploy it, from public RPC only.

```
pip install git+https://github.com/apeirs/n3-conform   # in a venv, or: pipx install git+https://github.com/apeirs/n3-conform
n3-conform check gas                       # a deployed contract: hash, N… address, id or native name
n3-conform check --nef out/Token.nef --manifest out/Token.manifest.json --strict   # before deploy, in CI
n3-conform scan --ids 1-900 --tokens       # NEP-17/NEP-11 contracts among ids 1-900, one line each, plus totals
n3-conform diff --a URL --b URL            # the same RPC requests to two nodes, answers compared against NEP-23
```

It checks three things:

1. **The manifest against the NEP interfaces.** NEP-17, NEP-11 (both variants), NEP-22, NEP-24, NEP-26, NEP-27,
   NEP-29, NEP-30 and NEP-31: every method, parameter type, return type, `safe` flag and event. It reports every
   mismatch, not only the first, and it also finds standards a contract implements without declaring them.
2. **The bytecode, path by path.** From each ABI method it walks every instruction reachable through constant
   jump and call targets, including try/catch (see [Limits](#limits)). It reports:
   - every `Runtime.Notify` with a constant event name whose event is undeclared or has the wrong number of arguments. These FAULT since the
     Basilisk hardfork.
   - calls to other contracts that the manifest `permissions` do not allow. Called contracts are resolved over RPC,
     so calls to safe methods are not flagged.
   - `safe` methods that can write storage.
   - an `ASSERTMSG` or `ABORTMSG` whose message is a constant Null (see [Null messages](#null-messages-in-assertmsg-and-abortmsg)).
   - a `REMOVE` that a catch block of the same contract could catch (see [REMOVE inside TRY](#remove-inside-try)).
   - `update`/`destroy` paths with no witness or caller check.
   - a NEF checksum that ContractManagement would reject, and ABI offsets that are not instructions.
3. **Behaviour, simulated on the live chain.** For NEP-17 and NEP-11 tokens it runs real transfers with
   `invokefunction`/`invokescript`. A signer without a signature makes `CheckWitness` pass, so it can transfer
   from a real holder. Nothing is signed and nothing is sent. The probes test these MUSTs and SHOULDs of the standards:
   - `false` (not a FAULT) for an unauthorised transfer or one over the balance;
   - `true` and a `Transfer` event for an amount of 0 and for a self-transfer;
   - exact balance deltas;
   - `onNEP17Payment`/`onNEP11Payment` called on contract receivers;
   - `ownerOf`, `tokensOf` and `properties` for NFTs, and that the first 16 tokens `tokensOf(owner)` yields are
     owned by that owner and listed by `tokens()`;
   - for divisible NFTs: the `ownerOf` co-owner iterator, `balanceOf(owner, tokenId)`, and a partial
     `transfer(from, to, amount, tokenId, data)` with exact per-token balance deltas;
   - NEP-24 `royaltyInfo(tokenId, GAS, 1 GAS)`: it must HALT and return an Array of `[recipient, amount]` pairs with
     20-byte recipients.

No keys, no indexer, no dependencies beyond the Python standard library (3.10+). Exit code 0 means it conforms and
1 means it does not (with `--strict`, warnings count too). Exit code 2 is an error. `--json` gives machine-readable
output.

## Why

Conformance checks for NEP standards exist only inside compilers, and only for the manifest:

- NeoGo (`pkg/smartcontract/manifest/standard`) checks the manifest of a Go contract it is compiling. Since
  June 2026 the C# compiler does the same
  ([neo-devpack-dotnet#1751](https://github.com/neo-project/neo-devpack-dotnet/pull/1751)). Both check only the
  standards the contract declares. Neither looks at the bytecode or at what the contract does.
- neo3-boa and neo-mamba's new Python compiler (`neo3.compiler`, on master) have no such check. Adding one is an open
  request: [CityOfZion/neo-mamba#372](https://github.com/CityOfZion/neo-mamba/issues/372), "compiler: check for
  known standards compliance". n3-conform does it today as a library call on the compiler's output; see
  [With neo-mamba](#with-neo-mamba-python-library).
- A deployed contract's manifest is a declaration. Explorers, wallets and integrators show what it declares and
  have to trust it, whichever compiler built it and whenever.
- A token that throws where NEP-17 says "MUST return false" breaks every caller that branches on the return value
  (routers, vaults, batch payers): the whole transaction FAULTs instead.
- Since the Basilisk hardfork, a `Runtime.Notify` with an undeclared event name, or with the wrong argument count
  or types, FAULTs the whole call. Older contracts can carry such a path without anyone noticing.

A scan of every deployed mainnet contract (ids 1–1000, around block 15,410,207, 3 December 2026; every result is
in [reports/2026-12-03.json](reports/2026-12-03.json)) found:

```
$ n3-conform scan --ids 1-1000
...
758 contract(s) checked, 242 id(s) not found (destroyed or not yet deployed)
  CONFORMS                470
  CONFORMS WITH WARNINGS  131
  DOES NOT CONFORM        157
most common failures:
    87  nep17.method.safe
    41  nep11.method.safe
    20  nep11.event.type
    10  nep17.event.type
     5  event.arity
     2  nep17.param.type
     2  nep11.method.missing
     2  event.undeclared
```

That scan covers 272 NEP-17/NEP-11 tokens. 152 of them have at least one hard failure, and only 13 pass with no
warning at all. The counts move as contracts are deployed, updated or destroyed (on 29 November, 160 contracts did
not conform), so a re-run shows the chain as it is that day. The scan takes about 20 seconds.

The [monthly-report workflow](.github/workflows/monthly-report.yml) repeats this scan on the 1st of each month and
commits `reports/YYYY-MM.md` with its raw `.json`, diffed against the previous report (new, fixed, regressed, gone).
Manual runs (`workflow_dispatch`, or `python -m n3conform.monthly` locally) write `reports/YYYY-MM-DD` instead, with
`-2`, `-3` for repeats; a report is never overwritten, and a node error commits nothing.

## Output (real, mainnet, 2026-11-29)

### A NEP-17 token that throws where it must return false

`n3-conform check 5` checks the first user contract on mainnet: a NEP-17 token deployed with the C# compiler 3.0.0
and never updated. Its manifest does not declare NEP-17, but the tool sees that it implements NEP-17. It then
simulates transfers from a real holder that it finds in the token's storage.

```
Nep17Contract (id 5)  0x1302152aa39cbe37048569b17fb50e5756fc54a4
  mainnet at block 15,311,879 · compiled by Neo.Compiler.CSharp 3.0.0 · declares nothing · update counter 0
  verdict: DOES NOT CONFORM  (8 fail, 2 warn, 8 info, 10 pass)

Standards (manifest against the NEP interfaces)
  FAIL  NEP-17: decimals/0 is not marked safe as the standard requires; every contract that calls it now needs a manifest permission for it, and tooling treats it as state-changing
  FAIL  NEP-17: symbol/0 is not marked safe as the standard requires; every contract that calls it now needs a manifest permission for it, and tooling treats it as state-changing
  FAIL  NEP-17: totalSupply/0 is not marked safe as the standard requires; every contract that calls it now needs a manifest permission for it, and tooling treats it as state-changing
  FAIL  NEP-17: balanceOf/1 is not marked safe as the standard requires; every contract that calls it now needs a manifest permission for it, and tooling treats it as state-changing
  WARN  NEP-17 (fungible token): implemented but not declared in supportedstandards (has 4 signature problem(s)); wallets and explorers that read supportedstandards will not list it as one
  INFO  NEP-22 (contract update): implemented but not declared in supportedstandards (has 1 signature problem(s))
  INFO  NEP-29 (_deploy callback): implemented but not declared in supportedstandards (matches it)
  INFO  NEP-30 (contract witness verification): implemented but not declared in supportedstandards (has 1 signature problem(s))
  INFO  NEP-31 (contract destroy): implemented but not declared in supportedstandards (matches it)

Manifest
  INFO  permissions: may call any method of any contract

NEF
  INFO  compiled by Neo.Compiler.CSharp 3.0.0, no source link in the NEF

Bytecode (every path from each ABI method)
  INFO  upgradeable: update/3 can call ContractManagement.update; a witness/caller check (CheckWitness) is on its paths
  INFO  destroyable: destroy/0 can call ContractManagement.destroy; a witness/caller check (CheckWitness) is on its paths
  PASS  walked 560 instructions from 14 ABI method(s); 5 method token(s), 8 distinct syscall(s)

Behaviour probes (simulated with invokefunction: nothing signed, nothing sent)
  PASS  symbol() = 'PMU'
  PASS  decimals() = 6
  PASS  totalSupply() = 1000000000000000
  PASS  balanceOf(unused account) = 0
  WARN  balanceOf(19-byte value) returned 0; NEP-17 says it SHOULD throw for anything but a 20-byte address
  FAIL  transfer without the sender's witness: FAULT (at instruction 695 (THROW): unhandled exception: "No authorization."); NEP-17: "If the transfer is not processed, the function MUST return false"
  PASS  transfer of 1 unit returns true and emits exactly Transfer(from, to, 1)
  PASS  balances move by exactly the amount (+1 / -1)
  PASS  totalSupply is unchanged by a transfer
  FAIL  transfer amount 0 signed by the holder: FAULT (at instruction 695 (THROW): unhandled exception: "The parameter amount must be greater than 0."); NEP-17 allows this transfer, and "if the transfer is not processed, the function MUST return false" (only a negative amount or a malformed address may throw)
  FAIL  transfer to itself returned true but emitted no Transfer event; NEP-17: it MUST fire Transfer "even if the amount is 0, or from and to are the same address"
  FAIL  transfer of balance+1 signed by the holder: FAULT (at instruction 695 (THROW): unhandled exception: "Insufficient balance."); NEP-17: it MUST return false
  PASS  transfer of a negative amount throws
  PASS  transfer to a contract calls its onNEP17Payment (it FAULTs when the receiver has none)

Calls out (constant targets found in the code)
  ContractManagement.destroy  <- destroy/0
  ContractManagement.getContract  <- transfer/4
  ContractManagement.update  <- update/3
  StdLib.deserialize  <- destroy/0, getOwner/0, init/2, mint/2 …
  StdLib.serialize  <- _deploy/2, transferOwnership/1

Notes
  - holder used for simulated transfers: NaXrdJ486bKWVHEazP6NPhYe7bg9G31RLG (balance 999000000000000)
```

### An NFT whose code calls contracts its manifest does not allow

`n3-conform check 334` checks a neo3-boa NFT. On two of its paths, the manifest is enough to make the call FAULT:

- four `Contract.Call` targets are missing from `permissions`. They are not safe methods, so a permission is
  required;
- one event is emitted but was never declared.

`tokens()` returns an empty iterator although 795 tokens exist.

```
lizard (id 334)  0xa6f144d552cc96103393b9ca4e34cc8fd384f4bf
  mainnet at block 15,311,881 · compiled by neo3-boa by COZ-0.12.3 · declares NEP-11 · update counter 1
  verdict: DOES NOT CONFORM  (7 fail, 6 warn, 5 info, 4 pass)

Standards (manifest against the NEP interfaces)
  FAIL  NEP-11: event Transfer parameter 0 (from_addr) is Any, the standard says Hash160
  FAIL  NEP-11: event Transfer parameter 1 (to_addr) is Any, the standard says Hash160
  WARN  NEP-11: transfer/3 parameter 1 is named 'token_id', the standard says 'tokenId'
  ...
Manifest
  FAIL  getLizardWithItem/1 calls 0x904deb56fdd9a87b48d89e0cc0ac3415f9207840.getAssetItemJSON (Contract.Call at 2008) but the manifest permissions do not allow it, so that call FAULTs
  FAIL  offlineMintBound/3 calls 0x904deb56fdd9a87b48d89e0cc0ac3415f9207840.offlineMint (Contract.Call at 2722) but the manifest permissions do not allow it, so that call FAULTs
  FAIL  sighting/3 calls 0x904deb56fdd9a87b48d89e0cc0ac3415f9207840.auth (Contract.Call at 2259) but the manifest permissions do not allow it, so that call FAULTs
  FAIL  sighting/3 calls 0x4380f2c1de98bb267d3ea821897ec571a04fe3e0.rand_between (Contract.Call at 7175) but the manifest permissions do not allow it, so that call FAULTs

Bytecode (every path from each ABI method)
  FAIL  Runtime.Notify('Update') at offset 2836 (reachable from sighting/3): 'Update' is not declared in the manifest, so that path FAULTs (enforced since the Basilisk hardfork)
  WARN  update/3 can call ContractManagement.update and no witness or caller check (CheckWitness, CheckSig, GetCallingScriptHash) is reachable from it: verify who can replace this contract
  PASS  walked 2911 instructions from 31 ABI method(s); 5 method token(s), 13 distinct syscall(s)

Behaviour probes (simulated with invokefunction: nothing signed, nothing sent)
  PASS  symbol() = 'LIZARD'
  PASS  decimals() = 0
  PASS  totalSupply() = 795
  WARN  tokens() yields nothing although totalSupply() = 795; NEP-11 says it returns every token minted, so indexers and marketplaces see no tokens
```

### GAS, and a well-formed NFT

`n3-conform check gas -q` (`-q` hides PASS lines) passes all 14 NEP-17 probes. For a native contract the
bytecode checks are skipped, because its code lives in the node:

```
GasToken (id -6)  0xd2a4cff31913016155e38e474a2c06d08be276cf
  mainnet at block 15,311,875 · compiled by neo-core-v3.0 · declares NEP-17 · update counter 0
  verdict: CONFORMS  (0 fail, 0 warn, 2 info, 15 pass)
```

`n3-conform check 7` checks GhostMarket's NFT contract. It passes every NEP-11 probe: it finds a token through
`tokens()` and checks its owner, its NEP-24 royalty, `balanceOf` and `tokensOf`. A simulated transfer by the owner
then moves it and calls `onNEP11Payment`. The only remarks are event parameter names (`from_addr`/`to_addr`):

```
GhostMarket.NFT (id 7)  0x577a51f7d39162c9de1db12a6b319c848e4c54e5
  mainnet at block 15,410,640 · compiled by neo3-boa by COZ-1.2.0 · declares NEP-24, NEP-11 · update counter 16
  verdict: CONFORMS WITH WARNINGS  (0 fail, 2 warn, 8 info, 20 pass)
...
Behaviour probes (simulated with invokefunction: nothing signed, nothing sent)
  PASS  ownerOf(first token) = Ndr9zZP9R2bzHN62skQMEpQufLYuGXBucV
  PASS  royaltyInfo(token, GAS, 100000000) returns an Array of 1 [recipient, amount] pair(s)
  PASS  each royaltyAmount is within 0..salePrice (10000000 of 100000000)
  PASS  ownerOf agrees for every token tokensOf(owner) yields (16)
  PASS  every token tokensOf(owner) yields (16) is also in tokens()
  PASS  transfer without the owner's witness returns false
  PASS  transfer by the owner returns true and emits exactly Transfer(owner, to, 1, tokenId)
  PASS  after the transfer ownerOf = receiver and balanceOf(receiver) = 1
  PASS  transfer to a contract calls its onNEP11Payment
```

## Before you deploy

Point `check` at the compiler's output to get the manifest and bytecode checks before the contract is on chain.
Use `--strict` to fail the build on warnings too:

```
n3-conform check --nef bin/sc/Token.nef --manifest bin/sc/Token.manifest.json --strict
```

Exit code 1 stops the pipeline.

### As a GitHub Action

```yaml
- uses: apeirs/n3-conform@v0.8.3
  with:
    nef: bin/sc/Token.nef
    manifest: bin/sc/Token.manifest.json
    strict: "false"          # "true": warnings fail the build too
```

The report goes to the job log and the run summary, and the step fails when the contract does not conform. The
`verdict` output holds `CONFORMS`, `CONFORMS WITH WARNINGS` or `DOES NOT CONFORM`. Give `contract: 0x…` (and
`network: testnet`) instead of `nef`/`manifest` to check a deployed contract, behaviour probes included. The action
installs n3-conform into its own venv and leaves the job's Python alone.

### With neo-mamba (Python library)

`check_artifacts` takes the compiler's output in memory: NEF bytes or any object with `to_array()`, and a manifest
dict, JSON text or any object with `to_json()`. neo-mamba's `compile_source_to_nef` returns exactly those, so no glue
is needed. `implemented_standards` lists the NEPs an ABI implements with no failing signature, declared or not:
what [neo-mamba#372](https://github.com/CityOfZion/neo-mamba/issues/372) wants added to `supportedstandards`.

```python
from neo3.compiler import compile_source_to_nef
from n3conform import check_artifacts, implemented_standards

nef, manifest = compile_source_to_nef(source, "MambaToken", search_path=".")  # "." resolves neo3.sc.contracts imports
res = check_artifacts(nef, manifest)
if res.failed(strict=False):                    # the CLI's exit-code rule
    raise SystemExit([f.message for f in res.findings if f.level == "FAIL"])
print(implemented_standards(manifest))          # ['NEP-17', 'NEP-29']
```

To run it, install both from GitHub (neo-mamba needs Python 3.13 or 3.14):

```
pip install "neo-mamba @ git+https://github.com/CityOfZion/neo-mamba@dbdd4fa32148327371513784270a234733fbc27e" \
            git+https://github.com/apeirs/n3-conform
```

[`examples/neo-mamba/`](examples/neo-mamba) has a NEP-17 token written for neo-mamba's compiler and `gate.py`,
which compiles it and refuses the build if it does not conform (`--strict`, and `--add-standards` to merge the
undeclared standards into the manifest). The compiler is on neo-mamba master and not in a PyPI release yet; CI
compiles the token with master at
[`dbdd4fa`](https://github.com/CityOfZion/neo-mamba/commit/dbdd4fa32148327371513784270a234733fbc27e) (2026-11-25)
on every push. Real output:

```
$ python gate.py mamba_token.py
MambaToken  (local files)
  local · compiled by neo-mamba · declares NEP-17
  verdict: CONFORMS WITH WARNINGS  (0 fail, 1 warn, 2 info, 1 pass)

Standards (manifest against the NEP interfaces)
  WARN  NEP-17: transfer/4 parameter 0 is named 'from_', the standard says 'from'
  INFO  NEP-29 (_deploy callback): implemented but not declared in supportedstandards (matches it)
  PASS  NEP-17: declared, every required method and event matches the standard
```

The warning is real for every neo-mamba token today: `@event` can rename a parameter to `from`, `@public` cannot,
so `transfer` ships with `from_` in its ABI. Calls still work (arguments are positional); tools that match the
standard's parameter names will not.

### With neow3j (Java)

[`examples/neow3j/`](examples/neow3j) is a NEP-17 token built with the neow3j 3.25.1 Gradle plugin; CI compiles it
(`gradle neow3jCompile`), requires `CONFORMS` with `--strict`, and requires a copy whose `balanceOf` lacks `@Safe` to
be refused. Name event parameters with `@EventParameterNames`, or neow3j writes `arg1`… and the gate warns.
neow3j compiles `return true` to `PUSH1`, so a deployed neow3j token returns Integer 1/0 from `transfer`: `check <hash>`
reports that once as WARN `transfer.type` and runs the transfer checks on the value (FUSD and cNEO on mainnet).

### With NeoGo (Go)

[`examples/neo-go/`](examples/neo-go) is a NEP-17 token compiled by the NeoGo 0.124.0 release binary
(`neo-go contract compile -i . -c neogo_token.yml`); CI requires `CONFORMS` with `--strict`, deploys the compiled
`.nef` on an in-memory NeoGo chain and transfers (`go test`, neotest), and requires a copy whose `balanceOf` is
missing from `safemethods` to be refused. NeoGo rejects that copy itself while the manifest declares NEP-17; once
`supportedstandards` is dropped it compiles it without a word, and the gate still fails it (`balanceOf/1 is not
marked safe`).

### With nccs (C#)

[`examples/nccs/`](examples/nccs) is a NEP-17 token on `Nep17Token`, compiled by nccs 3.11.3 (`dotnet tool install
--global Neo.Compiler.CSharp --version 3.11.3`, then `nccs NccsToken.csproj -o .`) against Neo.SmartContract.Framework
3.11.3. CI requires `CONFORMS WITH WARNINGS`, deploys the `.nef` on a neo-go test node and transfers
(`test_deploy.py`, neo-mamba's `sctesting`), and requires a copy that notifies an undeclared event to be refused. nccs
itself rejects a NEP-17 method without `[Safe]` (NC3006; `Nep17Token` declares NEP-17, so dropping
`[SupportedStandards]` does not get past it) and a `[Safe]` method that writes storage (NC3011), but it compiles a
`Runtime.Notify` of an event the manifest does not declare; the gate fails it (`'Minted' is not declared in the
manifest`, a FAULT since Basilisk). The warning is real for every token built on Framework 3.11.3's `Nep17Token`: its
`balanceOf` parameter is named `owner`, the standard says `account`.

### After deploy

The behaviour probes need a deployed contract. Run `check <hash> --network testnet` after a testnet deploy.
`--holder N…` picks the account used for the simulated transfers. By default the tool reads candidate accounts
from the keys in the first 3 pages of the token's storage (up to 120) and uses the one with the highest balance.

## Comparing two nodes: `diff`

`diff` sends the same JSON-RPC requests to two nodes, for example a C# node and a NeoGo node, and puts each pair
of answers in one of three classes:

- **same**: equal results, or errors with the same code. Two nodes that both give no answer are a divergence.
- **variance**: different error codes that NEP-23 allows. Either its table lists both codes for the method
  (`getblock` beyond the tip: -101 or -109), or the case lists them in `allow`.
- **divergence**: everything else. That covers a result against an error, results that differ (the first
  differing field is shown), and an answer that is not JSON-RPC (an HTTP 502 page, for example). It also covers an
  error code that breaks NEP-23 on either side: outside -1..-65536, or a reserved code that neither NEP-23 nor
  JSON-RPC defines. A case can also state the code NEP-23 calls for (`expect`).

The 118 built-in cases are read-only requests: error paths and edge values (bad parameters, unknown hashes, unknown
state roots, `count` 0 and -1, a hash where an index is expected, malformed invoke arguments and signers, trigger
filters), JSON-RPC envelope checks sent as raw bodies (J1-J7, below), plus controls that should match. Cases that need
a state root or a block hash take them from node a at height 1,000,000, so the same file runs on mainnet and
testnet. Exit code 1 means at least one divergence, and 2 means a node did not answer `getversion`. Testnet,
2026-12-15, C# neo-cli 3.11.3 against NeoGo 0.124.0 (`tests/fixtures/diff_testnet.out.txt` has the full output):

```
$ n3-conform diff --a http://seed1t5.neo.org:20332 --b https://rpc.t5.n3.nspcc.ru:20331
n3-conform 0.8.3 diff
  a: http://seed1t5.neo.org:20332  /Neo:3.11.3/
  b: https://rpc.t5.n3.nspcc.ru:20331  /NEO-GO:0.124.0/
  cases: built-in (114)
  skipped, node a is on another network: F, H, N7m, N8m

DIVERGENCE  A1    getunclaimedgas []
            missing parameter
            a: error -2147024809 "Required parameter 'address' is missing"  <- outside NEP-23's -1..-65536
            b: error -32602 "Invalid params"
...
DIVERGENCE  B     getapplicationlog ["0x0000000000000000000000000000000000000000000000000000000000000000"]
            unknown block or transaction hash
            a: error -32602 "Invalid params - Unknown transaction/blockhash"  <- NEP-23 expects -105
            b: error -105 "Unknown script container"
DIVERGENCE  C1    getnep11properties ["0xef4073a0f2b305a38ec4050e4d3d28bc40ea63f5","00"]
            not a NEP-11 contract (NEO): properties call faults
            a: result {}  <- NEP-23 expects -608
            b: error -608 "Execution failed"
...
DIVERGENCE  D1    findstates ["0x0adfcc46db9d6902f375f8f13cd8f49d456dc1929c85ac03399e6abcc97f35af","0xef4073a0f2b305a38ec4050e4d3d28bc40ea63f5","","",-1]
            count -1
            a: result {"firstProof":"Bfv///8BB/0SAgAD…","lastProof":"Gfv///8UMd1zf7k+…","results":<100 items>,"truncated":true}
            b: HTTP 502, not JSON (502 Bad Gateway)  <- no JSON-RPC answer
...
variance    m12   getblock [4000000000,true]
            far beyond the tip
            a: error -101 "Unknown block"
            b: error -109 "Unknown height"
            (-101 vs -109, NEP-23 lists both for getblock)
...
114 requests: 63 same, 8 NEP-23 variance, 43 divergence
divergent: A1, A2, A3, A4, A5, A6, A7, A8, B, C1, C2, D1, D2, E1, E2, G, N11, S1, S3, S5, T10, I2, I3, I4, I7, I12, I14, I16, I17, I19, I21, F2, K3, K4, U3, L6, L8, J1, J2, J3, J4, J5, J6
```

The same command on 2026-12-25, against C# neo-cli 3.11.6 and NeoGo 0.125.0, gave 92 same, 7 variance and 15 divergence.
One of the 15 (N16) was only a block arriving between the two requests. The .NET error codes and the empty
`getnep11properties` answers are gone from the C# node, apart from a new code in I3
(https://github.com/neo-project/neo-node/pull/1194), and NeoGo answers `findstates` with count 0 and -1
(https://github.com/nspcc-dev/neo-go/pull/4580). The remaining ones are E1, E2, G, S3, I3, I16, L6, L8 and J1-J6. The rest of
this section describes the versions of 2026-12-15 unless it says otherwise.

Of the 27 divergences in the cases added in 0.8.1, 16 are more .NET HRESULT codes from the C# node (missing
parameters, malformed invoke arguments and signers, bad base64 and keys). The others: `invokefunction` with
diagnostics on returns `invokedcontracts` as an object on C# and as a one-element array on NeoGo (I16, https://github.com/nspcc-dev/neo-go/issues/4591; the public C# testnet node now refuses diagnostics with -600), `findstorage`
with `start` equal to the prefix gives `next` `"Cg=="` against `""` (S3), `getnep11properties` on a non-NEP-11
contract is `{}` on C# (K4, as C1), trigger `All` and `System` filter out every execution on C# (L6, L8, as G) while NeoGo rejects `System` (https://github.com/nspcc-dev/neo-go/issues/4593), and
the JSON-RPC envelope cases J1-J6 (https://github.com/nspcc-dev/neo-go/issues/4592).

Cases F, G and H compare what indexers and wallets read, transfer history and application logs, at fixed mainnet
blocks. F and H are tied to mainnet accounts and are skipped on other networks; G takes its block hash from node a.

- **F**: neo-cli's TokensTracker leaves out transfers made outside a transaction (fees burnt in OnPersist, GAS
  rewards in PostPersist), so the `getnep17transfers` history does not add up to `getnep17balances` (https://github.com/neo-project/neo-node/issues/1196).
- **G**: neo-cli's `getapplicationlog` with trigger `All` or `System` returned no executions (https://github.com/neo-project/neo-node/issues/1197).
  Fixed in 3.11.6: both nodes return both executions, and G, L6 differ only because NeoGo adds `exception` and
  `invocations` as null.
- **H**: NeoGo's transfer logs leave out transfers by a contract deployed in the same block, such as the NNS mints
  in its deploy transaction (https://github.com/nspcc-dev/neo-go/issues/4583).

Mainnet, 2026-12-15, C# neo-cli 3.10.2 against NeoGo 0.124.0 (`tests/fixtures/diff_mainnet.out.txt` has the full
run; cases A-E give the same classes as on testnet):

```
$ n3-conform diff --a http://seed1.neo.org:10332 --b https://rpc10.n3.nspcc.ru:10331 --only F,G,H
...
DIVERGENCE  F     getnep17transfers ["Nc5V8hQzU7fNKkFcbVAeyho11jaTQWyeck",1797313572705,1797313692705]
            block 15,730,669: the GAS fees of tx 0x2861…8012, burnt in OnPersist, change the balance and belong in the history
            a: result {"address":"Nc5V8hQzU7fNKkFc…","received":<0 items>,"sent":<1 items>}
            b: result {"address":"Nc5V8hQzU7fNKkFc…","received":<0 items>,"sent":<2 items>}
            (results differ at .sent: 1 items vs 2 items)
DIVERGENCE  G     getapplicationlog ["0x04f1f5385ca398b044fdd1982b250faff522ae0e5979900674e13c44b61e01fb","All"]
            trigger "All": every execution of the block (OnPersist and PostPersist)
            (results differ at .executions: 0 items vs 2 items)
DIVERGENCE  H     getnep11transfers ["Nj39M97Rk2e23JiULBBMQmvpcnKaRHqxFf",1664372069690,1664372189690]
            block 2,256,086: NNS mints neo.neo and ngd.neo in the transaction that deploys NNS
            (results differ at .received: 2 items vs 0 items)

3 requests: 0 same, 0 NEP-23 variance, 3 divergence
```

`--only A1,D1` runs some cases, `-q` hides the `same` ones and `--json` gives every answer in full. `--cases FILE`
takes your own case file in the same format as the built-in
[`src/n3conform/diff_cases.json`](src/n3conform/diff_cases.json):

```json
{"cases": [
  {"id": "B", "method": "getapplicationlog", "params": ["0x00…00"], "note": "unknown hash", "expect": [-105]},
  {"id": "m14", "method": "getblock", "params": [-1, true], "allow": [-109, -32602]},
  {"id": "s1", "method": "findstates", "params": ["{stateroot:1000000}", "0xef40…63f5", "", "", 1],
   "ignore": ["truncated"]}
]}
```

`expect` lists the error codes NEP-23 calls for, or `"result"` (a list may also hold `"result"`). `allow` lists codes, and `"result"`, that count as
variance, and `ignore` names result fields left out of the comparison. `network` (`mainnet` or `testnet`) runs
a case only when node a is on that network. `{stateroot:N}` and `{blockhash:N}` are filled
from node a. `--record FILE` saves every answer, and `--replay FILE` runs offline from it.

### Raw requests: the JSON-RPC 2.0 envelope

A case with `raw` sends that string as the request body, byte for byte, instead of building
`{"jsonrpc":"2.0","id":1,...}` from `method` and `params`. That covers what a built request cannot: notifications
(no `id`), batches, a missing or wrong `jsonrpc` member, and a body that is not valid JSON. `method` still names the
method the body calls. For raw cases `diff` also accepts no reply at all (an empty body), reads a batch reply
response by response, and flags a response whose `jsonrpc` is not `"2.0"`. `reply` lists the ids the answer must
carry responses for: `[]` means no reply at all, as JSON-RPC 2.0 requires for a notification or a batch of only
notifications (never an empty array).

```json
{"id": "J2", "method": "getblockhash", "reply": [2],
 "raw": "[{\"jsonrpc\":\"2.0\",\"method\":\"getblockhash\",\"params\":[0]},{\"jsonrpc\":\"2.0\",\"method\":\"getblockhash\",\"params\":[0],\"id\":2}]"},
{"id": "J6", "method": "getblockhash", "expect": [-32700],
 "raw": "{\"jsonrpc\":\"2.0\",\"method\":\"getblockhash\",\"params\":[0],\"id\":1} trailing"}
```

The built-in J1-J7 are such cases. The C# node keeps these rules; NeoGo 0.124.0 answers notifications, also inside
a batch, returns -32602 for a missing or non-`"2.0"` `jsonrpc` and echoes the client's value back, and runs a body
with bytes after the JSON value instead of returning -32700 (https://github.com/nspcc-dev/neo-go/issues/4592). A C# node answers a request without `jsonrpc` as if it
were there; J4 and J5 accept that (`"expect": ["result", -32600]`). Testnet, 2026-12-15:

```
$ n3-conform diff --a http://seed1t5.neo.org:20332 --b https://rpc.t5.n3.nspcc.ru:20331 --only J1,J2,J4,J6,J7
DIVERGENCE  J1    getblockhash raw {"jsonrpc":"2.0","method":"getblockhash","params":[0]}
            notification (no id): no reply
            a: no reply (HTTP 200, empty body)
            b: result "0x9d3276785e7306daf59a3f3b9e31912c095598bbfb8a4476b821b0e59be4c57a"  <- responses for ids [null], JSON-RPC wants no reply (notifications)
DIVERGENCE  J2    getblockhash raw [{"jsonrpc":"2.0","method":"getblockhash","params":[0]},{"jsonrpc":"2.0","method":"getblockhash","params":[0],"id":2}]
            batch of a notification and a call: one response, for id 2
            a: batch [{"id":2,"jsonrpc":"2.0","result":"0x9d3276785e7306daf59a3f3b9e31912c095598bbfb8a4476b821b0e59be4c57a"}]
            b: batch [{"id":null,"jsonrpc":"2.0","result":"0x9d3276785e7306…"},{"id":2,"jsonrpc":"2.0","result":"0x9d3276785e7306……  <- responses for ids [null, 2], JSON-RPC wants [2]
DIVERGENCE  J4    getblockhash raw {"method":"getblockhash","params":[0],"id":1}
            no "jsonrpc" member: -32600 (a node that ignores the member may answer)
            a: result "0x9d3276785e7306daf59a3f3b9e31912c095598bbfb8a4476b821b0e59be4c57a"
            b: error -32602 "Invalid params"  <- response "jsonrpc" is "", not "2.0"; JSON-RPC expects result, -32600
DIVERGENCE  J6    getblockhash raw {"jsonrpc":"2.0","method":"getblockhash","params":[0],"id":1} trailing
            bytes after the JSON value: not valid JSON, -32700
            a: error -32700 "Bad request"
            b: result "0x9d3276785e7306daf59a3f3b9e31912c095598bbfb8a4476b821b0e59be4c57a"  <- JSON-RPC expects -32700
same        J7    getblockhash raw {"jsonrpc":"2.0","method":"getblockhash","params":[0],"id":7}
            control: a plain call sent raw
...
5 requests: 1 same, 0 NEP-23 variance, 4 divergence
```

The NEP-23 table is informative, and `diff` treats it that way: a code from the right group that the table does not
list for the method only counts against a different code from the other node. Error messages and `data` are not
compared; NEP-23 lets them differ.

## What each finding means

| Level | Meaning |
| --- | --- |
| FAIL | Breaks a MUST of the standard, or a call path that FAULTs on chain today |
| WARN | Breaks a SHOULD, or something you need to verify by hand (for example, an update with no visible witness check) |
| INFO | A fact worth knowing: undeclared standards it implements, wildcard permissions, who can update it |
| PASS | A check that ran and held |

Every finding has a stable code (`nep17.method.safe`, `event.arity`, `transfer.insufficient`, …) in `--json`
output, so CI can allow-list a known one. The NFT iterator, divisible NEP-11 and NEP-24 probes use these codes:

| Code | Level if broken | What was checked |
| --- | --- | --- |
| `tokensof.ownerof` | FAIL | `ownerOf(id)` returns the owner for every id `tokensOf(owner)` yields (non-divisible NFTs, first 16 ids) |
| `tokensof.subset` | WARN | every id `tokensOf(owner)` yields is also yielded by `tokens()`. The full `tokens()` iterator is walked inside the VM; if that runs out of GAS the check is noted, not judged |
| `ownerof.coowners` | FAIL | divisible NFTs: `ownerOf(id)` HALTs and yields at least one co-owner, each a 20-byte account |
| `balanceof.token` | FAIL / WARN | divisible NFTs: `balanceOf(co-owner, id)` is above 0 (FAIL if not), and `balanceOf(unused account, id)` is 0 (WARN if not) |
| `tokensof` | FAIL | `tokensOf(co-owner)` yields at least one token (also run for non-divisible NFTs) |
| `transfer.nowitness` | FAIL / WARN | a transfer without the sender's witness returns `false`; FAIL if it returns `true`, WARN if it FAULTs |
| `transfer.type` | WARN | `transfer` returns a Boolean. Integer 1/0 (neow3j, old neo3-boa) counts as true/false for the other transfer checks, as in NeoVM, and is warned once |
| `transfer.partial` | FAIL | divisible NFTs: a co-owner's `transfer(from, to, 1, id, null)` returns `true` and emits exactly one `Transfer(from, to, 1, id)` |
| `transfer.partial.deltas` | FAIL | after it, `balanceOf(to, id)` rose by exactly 1 and `balanceOf(from, id)` fell by exactly 1 |
| `transfer.partial.owners` | FAIL | after it, `ownerOf(id)` lists the receiver, and lists the sender only while the sender still holds a share |
| `royalty.halt` | FAIL | NEP-24 `royaltyInfo(id, GAS, 100000000)` HALTs for a token that exists |
| `royalty.shape` | FAIL | it returns an Array whose items are 2-item Arrays/Structs `[recipient, amount]`. An empty Array (no royalty) passes |
| `royalty.recipient` | FAIL | each recipient is a 20-byte account hash |
| `royalty.amount` | WARN | each amount is between 0 and the sale price. NEP-24 sets no cap, so a royalty above the price is a warning |

### These probes on mainnet

On 2026-12-03 (block ~15,410,700) the 87 contracts among mainnet ids 1-1000 that declare NEP-11 were re-scanned
with the probes. With `--probe`, each token's transfers are simulated one contract at a time, so this takes about
5 minutes (the progress shows on the terminal):

```
n3-conform scan --ids 7,14,15,44,47,54,57,82,83,89,92,93,95,96,99,100,101,102,103,112,113,114,118,153,159,160,161,162,164,171,172,183,189,194,200,208,209,210,215,219,220,222,223,240,243,245,246,248,249,253,255,264,278,280,281,283,291,303,304,311,333,334,335,348,351,362,363,365,367,369,371,375,378,395,429,430,467,468,476,481,521,523,535,578,581,647,653 --tokens --probe --json
```

| Code | Contracts | What was found |
| --- | --- | --- |
| `tokensof.ownerof` FAIL | 8 | ids 95, 96, 102, 118, 153, 291, 304, 348, all compiled by neo3-boa 0.10-1.0. Seven yield `[storage key, value]` structs from `tokensOf` instead of token ids (for ALKS, id 95: `"ACC" + owner + 0x01`), and one (348) yields an empty id. `ownerOf` rejects what they yield |
| `tokensof.subset` WARN | 8 | the same 8: what `tokensOf` yields is not in `tokens()` |
| `royalty.*` | 0 | 3 contracts implement `royaltyInfo`. GhostMarket (7) returns a 10% royalty and Pixudi (363) none, both well-formed; 535 has no token minted |
| divisible codes | 0 | the only divisible NEP-11 (264, ForeL∞K) has no token minted. The divisible fixtures come from testnet |

### Null messages in ASSERTMSG and ABORTMSG

A passing `ASSERTMSG` whose message is `Null` FAULTs on Neo.VM builds without
[neo-vm#620](https://github.com/neo-project/neo-vm/pull/620) (`PUSHT PUSHNULL ASSERTMSG`). The open proposal
[neo-vm#622](https://github.com/neo-project/neo-vm/issues/622) would make any Null message FAULT from the Iara
hardfork, and the question there is whether deployed contracts rely on Null. n3-conform follows each reachable
message back to the instruction that pushed it: over straight-line code, through locals and method-token calls,
and one call level up when the message is an argument of an `assert(cond, msg)` helper (every call into the helper
is checked). `msg.null` is a WARN for `ASSERTMSG` and an INFO for `ABORTMSG`, which FAULTs either way.

On mainnet (ids 1-1000, block 15,429,389, 4 December 2026), `n3-conform scan --ids 1-1000` reports `msg.null` for
none of the 758 contracts. 227 of them can reach one of the two opcodes. Of the 621 reachable `ASSERTMSG` sites
(53 contracts), 403 get a constant string and none a constant Null. 4 sit in assert helpers, whose 72 call sites
pass 25 constant strings, no Null and 47 computed values. 204 (10 contracts, neo3-boa 1.1-1.5) read the message
from a static field by index and 10 compute it otherwise; a static walk cannot judge those. Of the 6,493 reachable
`ABORTMSG` sites (178 contracts), 6,373 get a constant string and none a constant Null.

### REMOVE inside TRY

`REMOVE` with an out-of-range array index FAULTs the transaction even inside `TRY`: the catch block is skipped
(`PICKITEM` and `SETITEM` throw catchable exceptions instead). The open proposal
[neo-vm#618](https://github.com/neo-project/neo-vm/issues/618) would make it catchable at a future hardfork, so a
contract whose `REMOVE` runs under a `try`/`catch` would run its catch block where it FAULTs today. `remove.try`
(INFO) lists each reachable `REMOVE` that lies between a `TRY` and its catch handler, or in a function `CALL`ed
from there (followed through further calls), and names the innermost such `TRY`. A `TRY` with only a finally
block rethrows, so it is not counted.

On mainnet (ids 1-1000, block 15,653,568, 12 December 2026; the highest deployed id is 765), 35 of the 758 contracts
can reach `REMOVE` (40 sites) and 181 have a `TRY` with a catch handler. One contract gets `remove.try`:

```
$ n3-conform check 477
TTMTokenMigration (id 477)  0xc79f2ae2e512bb3709dbdf7cceed71bcf3c89834
...
  INFO  REMOVE at offset 2095 can run inside the TRY at 8166 (reachable from testSuite/0), whose catch is at 8190: an out-of-range array index FAULTs the transaction today, past the catch; neo-vm#618 proposes making it catchable at a future hardfork, so the catch block would run
```

Its `REMOVE` is the compiled `List.Remove(item)` helper (Neo.Compiler.CSharp 3.3.0), whose index is a loop
counter checked against `SIZE`, so it is never out of range there. Within the limits below, no contract deployed at that block
has a `REMOVE` that FAULTs today and that the proposal would let one of its own catch blocks handle.

## Requirements and limitations

`check` and `scan` use `getcontractstate`, `getblockcount`, `invokefunction`, `invokescript` and `findstorage`.
None is a NeoGo extension, and no RPC session is opened. Run on mainnet on 2026-12-12 against NeoGo 0.124.0
(`rpc10.n3.nspcc.ru`, `mainnet1.neo.coz.io`) and C# neo-cli 3.10.2 (`seed1.neo.org:10332`):

| Command | NeoGo 0.124.0 | neo-cli 3.10.2 |
|---|---|---|
| `check gas` | CONFORMS | same verdict and counts |
| `check 5` | DOES NOT CONFORM, holder `NaXrdJ48…` | same verdict, counts and holder; neo-cli's FAULT text has no instruction offset |
| `check 7` (GhostMarket NFT) | CONFORMS WITH WARNINGS | same verdict and counts |
| `check 334` | report | same report |
| `scan --ids 1-100 --tokens` | 2.0 s | same lines, 3.9 s |
| `check --nef … --manifest …` (`tests/fixtures/mamba_token`) | CONFORMS WITH WARNINGS | same output, and the same with no reachable node |

`diff` sends only the read-only requests in its case file, one at a time to each node.

`findstorage` pages differ (neo-cli sends an index as `next`, NeoGo a base64 key); both are handled. A node without
`findstorage` gets a note to pass `--holder`.

## Limits

- The bytecode analysis follows constant targets. A `Runtime.Notify` whose event name is computed at run time,
  or a `Contract.Call` whose target hash comes from storage, is listed as dynamic and not judged.
- "A witness check is reachable" means a `CheckWitness`/`CheckSig`/caller check is on some path from the method.
  It does not mean the check guards the right account.
- The probes need a holder with a balance (NEP-17) or a token found through `tokens()`/`tokensOf()` (NEP-11). If
  none is found, the tool says so and skips those probes; `scan --probe` lists the ids below its totals.
- Iterators are read inside the VM with `invokescript`, not through RPC sessions, so no node needs sessions enabled.
  `ownerOf` and `tokensOf` are read up to 16 items, and the co-owner check after a transfer up to 64.
- Native contracts are checked through their manifest and the probes only.
- `remove.try` follows `TRY` blocks in the contract itself. A caller in another contract can also catch an
  exception thrown inside this one; those callers are not searched.

## Development

```
PYTHONPATH=src:tests python -m unittest discover -s tests -t . -v      # offline, recorded mainnet fixtures
N3_LIVE=1 PYTHONPATH=src:tests python -m unittest tests.test_live -v   # live mainnet and testnet
```

`tests/fixtures/` holds the recorded RPC answers for thirteen mainnet contracts, three testnet contracts and a
60-id scan, plus a token compiled by neo-mamba and `diff` runs on testnet (C# 3.11.3) and mainnet (C# 3.10.2) against NeoGo 0.124.0,
together with the expected text output. Mainnet has no divisible
NEP-11 with a minted token and no NEP-24 contract that breaks the royalty shape, so those paths are recorded on
testnet: NeoFS Object NFT (divisible, passes), ForeL∞K `0x4569e0…` (divisible, `ownerOf` yields no co-owner) and
SampleRoyaltyNEP11Token (royalty pairs returned as Maps). The CLI tests replay them and compare the
output byte for byte. Record a new one with `--record FILE`, and replay it with `--replay FILE`.

Related tools from the same author: [n3-trace](https://github.com/apeirs/n3-trace) (transactions like a debugger),
[n3-lineage](https://github.com/apeirs/n3-lineage) and [n3-snapshot](https://github.com/apeirs/n3-snapshot).

## License

Apache-2.0
