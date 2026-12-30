# Codeless post-quantum EOA harness

Research harness for EIP-8585 (codeless post-quantum EOAs) and EIP-8586
(application code for keyed accounts). Code lives under `protocol/`.

This repository is a local model. It does not deploy contracts, send
transactions, or change any public network. Spending on mainnet is not
post-quantum. Foundry still runs Prague `ecrecover`, and Foundry cannot place
`0xef0102` code on an account.

## Sources

- EIP-8585, Kushal Babel and Jan Camenisch: https://eips.ethereum.org/EIPS/eip-8585
- Discussion thread, opened by Kushal on 24 Dec 2026: https://ethereum-magicians.org/t/eip-8585-codeless-post-quantum-eoas/30949/1
- CruzMolina review note, 25 Dec 2026: https://ethereum-magicians.org/t/eip-8585-codeless-post-quantum-eoas/30949/3
- andreolf note, 30 Dec 2026: https://ethereum-magicians.org/t/eip-8585-codeless-post-quantum-eoas/30949/9
- EIP-8586: https://eips.ethereum.org/EIPS/eip-8586
- EIP-8141 frame rules used for the prefix and the public mempool: https://eips.ethereum.org/EIPS/eip-8141

Where a research brief and a source disagree, this harness follows the source.

## Differences from the research brief

- The Magicians thread was opened on 24 Dec 2026. The brief dated it 29 Dec 2026.
- EIP-8585 binds the `r = 0` message to the account and the hash:
  `keccak256(0x1900 || account || hash)`. The brief also named `chainId`. The
  merged text does not put `chainId` in `ecrecover_msgs`.
- CruzMolina proposed refusing `ECRECOVER` with `r = 0` inside a `VERIFY` frame.
  The merged EIP-8585 text does not adopt that rule. The harness tests both the
  review rule and the merged text.
- The brief asked for a negative test that application code cannot overwrite the
  account key. EIP-8586 security considerations say application code can write
  `KEY_SLOT`. The test records that spec behavior.
- EIP-8585 social recovery is the owner key or a 2-of-3 guardian threshold, with
  three threshold proof frames in the recovery example. It is not a flat 2-of-3
  of four signers. The 4-signer row is the hypothetical andreolf priced.
- EIP-8585 and EIP-8586 are different account models. EIP-8585 stores a keystore
  record and treats empty code or `0xef0100` as an EOA. EIP-8586 stores the key
  at `KEY_SLOT` and uses `0xef0101` or `0xef0102`.
- EIP-8585 plain set-delegate uses selector `0xca5eb5e1` and writes `0xef0100`.
  EIP-8586 plain set-delegate uses selector `0x03`, data length 21, and writes
  `0xef0102`.
- The earlier `0x06` encoder in `siriusthemaster/hegota-8141-stealth-paymaster`
  carries a payer field. This harness encodes the current EIP-8141 payload.
- The brief said threshold examples need a public-mempool check. EIP-8141
  structural rule 1 admits only protocol verifiers in `PROOF` frames. A contract
  verifier is outside that rule.

## What is real

- leanSPHINCS signatures are produced by the vendored `ethereum/lean-sphincs`
  signer and checked by the vendored EVM verifier. The official vector `key0_0`
  is included. A mutated signature is rejected. Foundry tests read the
  precomputed signatures in `protocol/fixtures/sign_table.json`.
- secp256k1 signatures use Foundry `vm.sign` and the Prague `ecrecover`
  precompile.
- Address derivation is `keccak256(0x50 || verifier || key)[12:]`.
- The live check reads `https://rpc.hegota-devnet-1.ethpandaops.io/` and sends
  nothing.

## What is modeled

- `ecrecover` with `r = 0`, the keystore, `HASCLAIM`, frame modes, and
  `0xef0102` dispatch are Solidity models. Clients do not ship these rules yet.
- `KEYSTORE_ADDRESS` is TBD in EIP-8585, so the keystore is a test deployment.
- The threshold member encoding is the harness encoding. The plain verifier
  uses `t || n || n * (verifier || k || key)`. The optimized verifier uses
  `t || n || n * (verifier || key)`, with key length 40 for `0x81a3` and 32
  otherwise. The draft requires a uniquely decodable list and does not pin
  those bytes. The harness sets `virtual_key = keccak256(proof)`.
- Foundry has no `HASCLAIM` opcode. The pure verifiers write the claim in
  assembly and return true. Gas reports add the EIP-8141 opcode cost and
  also give a lower bound with that stand-in removed. Missing-claim
  rejection is tested on `PureThresholdChecked`, which calls the modeled
  `FrameContext` and is not valid in the pure context.
- Permit contracts in `protocol/src/permits/` are fixtures that call the shim.
  The mainnet Permit2 runtime is etched only to check its code hash. Prague
  `ecrecover` still returns zero for `r = 0`.
- The invariant handler records claims without signatures. That path is labeled
  in the test.

## Run

Needs Foundry, Node, Halmos, and Slither. `forge test` does not need
pycryptodome. Regenerating signatures or running recovery still uses the
vendored signer.

```
cd protocol
forge test
FOUNDRY_PROFILE=halmos halmos --contract HalmosChecks --loop 64
python3 scripts/halmos_mutation.py
slither . --filter-paths "lib/|vendor/|halmos-src/|test/|halmos-test/"
node sdk/derive.test.mjs
python3 scripts/test_frame_tx.py
python3 scripts/live_hegota.py
python3 scripts/recover_anvil.py
```

Fuzz runs use seed `0xe4a58fa5e6c4b1e1`, the first 16 hex digits of commit
`e4a58fa5e6c4b1e157b6085c947e18d25a0173d9`.

`foundry.toml` sets `isolate = false` and `ffi = false`. Gas figures below are
`lastFrameGas().gasTotalUsed` of the fallback call, plus the `HASCLAIM` opcode
cost. Isolated Foundry runs add transaction intrinsic gas and are not the
numbers in this README.

`live_hegota.py` is read-only. `recover_anvil.py` starts a local anvil on a
free port. If `https://ethereum-rpc.publicnode.com` answers, the node forks
mainnet. Neither script sends a public transaction.

The address helper shows an address only when the caller passes a verified
chain id and `deploymentVerified: true`. This prototype is not deployed, so the
helper is not a live receive address.

## Measured numbers

EIP-8141 `HASCLAIM` costs 3 gas and returns 0 when the slice length is outside
66 to 130. Otherwise it costs `3 + 3 * ceil(length / 32)` plus memory
expansion. A lean claim of length 82 costs 12. A 32-byte virtual-key claim of
length 74 also costs 12. The current EIP-8141 text states that formula.

Public mempool rule 1 still rejects a contract verifier in a `PROOF` frame.
That result does not depend on the Foundry stand-in.

A contract verifier runs in the EIP-8141 pure context. `SLOAD` and external
calls halt there. EIP-8585 allows `HASCLAIM` in a proof frame at the usual
cost, and only for preceding claims. `PureThresholdVerifier` and
`OptThresholdVerifier` use no storage and no calls. Their runtime bytecode
contains none of the pure-context halt opcodes. Foundry has no `HASCLAIM`, so
the measured contracts write the claim in assembly and the reports add the
opcode cost. A second column removes that stand-in and keeps only the opcode
cost. The lower bound omits the memory expansion of building the claim slice.

The fallback entry is the proof-frame entry: resolved claim followed by the
proof. Cold entry of a contract verifier is 3000, and it is added once in the
prefix sums. Protocol proof charges observed on hegota-devnet-1 match the
spec: leanSPHINCS 23600 and secp256k1 3100, each the native cost plus 100 warm
entry. `MAX_VERIFY_GAS` is 100000 and sums prefix `limits.execution`,
including proof frames and the sender `VERIFY` frame. Intrinsic gas is
excluded. A proof frame is charged its full execution limit. The sums below
use the minimum successful limits.

EIP-8585 charges default-code authentication for the keystore record reads.
A slot read costs `COLD_STORAGE_ACCESS` or `WARM_ACCESS`. EIP-8038 keeps
`COLD_STORAGE_ACCESS` at 2100 and `WARM_ACCESS` at 100. `record()` reads one
slot when the account has no keystore record, and two slots when the record
key is 43 bytes or less. The `VERIFY` frame also pays the warm entry of
`tx.sender`, which is 100. A default-code `VERIFY` is therefore 2200 with no
record and 4300 with a record of 43 bytes or less, on cold slots. The
two-factor later spend and the social recovery example both authenticate a
recorded 32-byte virtual key, so those sums use 4300.

The live `VERIFY` 100 is a hegota-devnet-1 default-code sender,
`0xef0101 || 0x8141`, on a client that does not charge the EIP-8585 keystore
reads. The live `VERIFY` 4443 is a contract-code sender. Neither figure is
the EIP-8585 default-code price.

| Item | Minimal stand-in | Stand-in removed | Kind |
| --- | ---: | ---: | --- |
| plain 1-of-1 fallback plus HASCLAIM | 3971 | 2631 | Foundry callee plus opcode |
| plain 2-of-2 | 5916 | 3978 | Foundry callee plus opcode |
| plain 2-of-3 | 8028 | 5468 | Foundry callee plus opcode |
| plain 3-of-4 and 4-of-4 | 10313 | 7099 | Foundry callee plus opcode |
| plain virtual 1-of-2 | 5907 | 3975 | Foundry callee plus opcode |
| optimized 1-of-1 | 2773 | 2602 | Foundry callee plus opcode |
| optimized 2-of-2 | 3866 | 3514 | Foundry callee plus opcode |
| optimized 2-of-3, first members present | 4820 | 4459 | Foundry callee plus opcode |
| optimized 2-of-3, first member missing | 5368 | 4790 | Foundry callee plus opcode |
| optimized 3-of-4 | 6198 | 5655 | Foundry callee plus opcode |
| optimized 4-of-4 | 6476 | 5764 | Foundry callee plus opcode |
| optimized virtual 1-of-2, worst order | 3993 | 3639 | Foundry callee plus opcode |
| four lean proofs, warm protocol charge | 94400 | 94400 | constant |
| left under the cap after four lean proofs | 5600 | 5600 | constant, before VERIFY |
| optimized 1-of-1 plus cold entry | 5773 | 5602 | constant plus Foundry |
| default-code VERIFY, recorded key of 32 bytes | 4300 | 4300 | EIP-8585 reads plus warm entry |
| two-factor later spend, plain 2-of-2, VERIFY 4300 | 60416 | 58478 | mixed |
| social recovery, plain thresholds, VERIFY 4300 | 103942 | 97518 | mixed |
| social recovery, optimized worst order, VERIFY 4300 | 97454 | 96168 | mixed |
| four lean proof bytes at 48 gas per byte | 1300224 | 1300224 | floor formula, proof bytes only |

3-of-4 and 4-of-4 cost the same on the plain verifier because both walk four
members. The optimized verifier stops `HASCLAIM` once `t` claims are found and
still parses the rest of the list. The miss-first rows use the same optimized
parser. The stand-in returns false when a member key starts with `0xff`, and
the proof puts that member first. Fixture keys do not start with `0xff`.

The two-factor later spend fits on both bounds. The optimized social recovery
sum fits on both bounds. The plain social recovery sum is 103942 with the
stand-in and 97518 with the stand-in removed, so that result is borderline
and implementation-dependent.

Four lean proofs leave 5600 before any threshold frame or `VERIFY`. Cold
entry 3000 plus the recorded-key `VERIFY` 4300 is 7300, which is already over
5600. That comparison uses the spec charges and does not depend on the
stand-in. For this implementation, optimized 1-of-1 plus cold entry is 5773
with the stand-in and 5602 with the stand-in removed. Both are over 5600
before `VERIFY`, and the lower figure is 2 gas over. That comparison is
marginal for this implementation.

The 48 gas per byte figure is the EIP-8141 proof-byte floor rate. It is not
part of `MAX_VERIFY_GAS`. The 1300224 figure prices only the four proof byte
strings. It is not a full transaction floor.

andreolf's 30 Dec 2026 table priced proofs only and left threshold code,
keystore reads, and `setKey` unmeasured. The Foundry numbers above are the
pure-context execution costs of these two contract verifiers.

## Live read

On 30 Dec 2026 the read-only check saw chain id 702633016, block 6069, hash
`0x475e79cd74ca6c90d79ab54a0d32d90470dae5abdbe1aa5a6a5f78868e9d36e3`, and 107
transactions. Code at `0x81a1`, `0x81a3`, and `0x8141` was empty.

SET_KEY transaction
`0x360bc21df9d25a47e598b20af250dba942dc7de89cc825e637da470d6eddf8a7` in block
5909 used secp256k1 proof 3100, leanSPHINCS proof 23600, `VERIFY` 100, and
`SENDER` frame 264330, which is 33300 execution plus 231030 state. The sender
code after that transaction is `0xef0101 || 0x8141`. Receipt `gasUsed` was
590726.

A lean spend in block 6069,
`0xf38da47f0ccb64d81c14e14b59947babd4a5fb17cb047a1da852a9a45daa4b0e`, used
proof 23600 and `VERIFY` 4443. The sender code is 66 bytes and reads two
storage slots, runs `HASCLAIM`, and calls `APPROVE`. The `VERIFY` limit on
that spend was 25000. Prefix accounting charges the limit the sender sets.
The live 4443 is the used cost of that contract-code sender. The EIP-8585
sums above use the spec default-code charge 4300.

The review note named spend `VERIFY` 4300. That live value was not observed
on this contract-code sender. 4300 is the EIP-8585 default-code charge for a
recorded key of 43 bytes or less: warm entry 100 plus two cold slot reads of
2100. The live contract-code spend used 4443.

23600 is 23500 plus 100. 3100 is 3000 plus 100. Those match EIP-8141.

The local encoder produced a type `0x06` payload of 6997 bytes and did not
send it. A contract verifier failed structural rule 1. Re-run
`scripts/live_hegota.py` for the current head. The script refuses to print
addresses if the chain id differs. Some RPC upstreams omit `frames` and
`frameReceipts`; the script retries until those fields appear.

## Recovery

`scripts/recover_anvil.py` derives the fixture address from the seed and the
verifier descriptor `0x81a3` after mining 2000 blocks from an empty local
state. A foreign seed must derive a different address. The recovered account
has no code and no balance. This recovers the codeless address. It does not
restore a funded account, because nothing was deployed. The script binds a
free local port.

The run on 30 Dec 2026 forked `https://ethereum-rpc.publicnode.com` at block
26742751, chain id 1, and mined 2000 blocks to 26744751 on local port 34477.
The recovered address matched the fixture. The foreign key derived a different
address. Recovered code length was 0 and the balance was 0.

## Credits

- Kushal Babel and Jan Camenisch, EIP-8585 and EIP-8586.
- CruzMolina, the 25 Dec 2026 review of `ecrecover` domain separation and
  `VERIFY`-frame isolation.
- andreolf, the 30 Dec 2026 mempool and `MAX_VERIFY_GAS` note, and the cost
  formula in `andreolf/mldsa-gas-bench`.
- `ethereum/lean-sphincs`, the signer, the EVM verifier, and vector `key0_0`.
- `siriusthemaster/ecrecover-lockout-harness`, the permit fixture shape and the
  Permit2 runtime bytes.
- `siriusthemaster/hegota-8141-stealth-paymaster`, the earlier frame-transaction
  work. Its payload shape is not the encoding used here.
- Foundry forge-std.

## What proofs and tests do not cover

- No client implements EIP-8585 `ecrecover` with `r = 0`, the keystore, or
  EIP-8586 `0xef0102` dispatch. Those paths are models.
- Foundry cannot etch `0xef0102`. The EOA predicate is tested on code bytes.
- Foundry cannot execute `HASCLAIM`. The gas subject adds the spec opcode
  cost to a stand-in that writes the claim in assembly. The lower bound
  removes that stand-in and omits claim-slice memory expansion. The
  miss-first rows also pay a one-byte stand-in check that the unmodified
  verifier does not.
- The live devnet check reads current EIP-8141 RPC and frame fields. It does
  not execute EIP-8585 or EIP-8586.
- Foundry gas is not native leanSPHINCS gas and not a Hegota client benchmark.
  The 23500 charge is an EIP-8141 constant.
- The prefix sums add protocol constants, cold entry, measured fallback gas,
  and the EIP-8585 default-code `VERIFY` charge for a recorded key. A sender
  who sets a higher frame limit pays that higher limit against
  `MAX_VERIFY_GAS`. The live 100 and 4443 observations are not that charge.
- The modeled keystore does not charge the native keystore access costs from
  EIP-8585. Live `setKey` cost is the SET_KEY receipt above.
- Halmos checks the modeled contracts, with a loop bound of 64. They are not a
  proof of a client implementation.
- Slither reported low and informational findings only: missing zero checks on
  modeled context setters, external calls in claim loops, timestamp checks in
  permit fixtures, assembly, cyclomatic complexity of the pure verifiers, a
  low-level verifier call, naming, unused stand-in expressions, and an uncached
  claim-array length. Contract logic was not changed to silence those findings.
- The invariant test uses a handler that records claims without signatures.
- Recovery restores a derived address from a seed. It does not recover funds.
- Off-chain signature checks, other chains, and ERC-1271 delegates are outside
  this harness.
- This harness is the first executable Foundry reference for these two drafts
  that we could find. That search is not a claim about unpublished work.
- A contract threshold verifier remains outside public mempool rule 1, even
  when both measured bounds of its prefix are under `MAX_VERIFY_GAS`.
