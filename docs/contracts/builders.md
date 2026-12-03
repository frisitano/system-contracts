# Builder deposit and exit contracts

These modules describe the deployed EIP-8282 runtime programs using EELS
state and types. They are grouped under `forks.amsterdam.builders` for explicit future
fork selection. That name does not establish mainnet activation. At finalized
mainnet block 26548293, both addresses contained code, while the sampled
client's current `eth_config` omitted builder contracts. Deposit slot 0 was
zero and exit slot 0 was the all-ones inhibitor, consistent with deployment
before protocol activation.

| Contract | Address | Input | System record | Maximum / target per block |
|---|---|---|---|---|
| Builder deposit | `0x0000bff46984e3725691fa540a8c7589300d8282` | 184 bytes | 184 bytes | 64 / 8 |
| Builder exit | `0x000064d678505ad48f8ccb093bc65613800e8282` | 48 bytes | 68 bytes | 16 / 2 |

Both programs select privileged processing when the caller is
`0xfffffffffffffffffffffffffffffffffffffffe`. Other callers use empty
calldata to read the 32-byte big-endian fee, with zero attached value, or
submit a request of the exact size above. There are no ABI selectors.
Unmatched input sizes revert. Successful submissions retain all attached ETH,
including overpayment; draining a request does not pay ETH out.

## Deposit admission and serialization

The raw deposit input is `pubkey[48] ++ withdrawal_credentials[32] ++
amount[8] ++ signature[96]`. Amount is an unsigned big-endian gwei value.
It must be at least 1,000,000,000 gwei, and attached value must cover
`amount * 10**9 + fee` wei. The contract stores the input in six consecutive
words per queue item and emits exactly that input in an anonymous log.
There is no caller field. System output reverses only the eight amount bytes
to little-endian; other fields keep their original order.

The EL program does not check the credential prefix or verify a BLS signature.
The CL checks the builder prefix and proof-of-possession for initial
registration. An EL-accepted record can therefore be discarded by the CL
while its ETH remains locked. This module preserves that boundary and does
not supply a cryptographic verifier or model the CL registry.

## Exit admission and serialization

A raw 48-byte public key plus at least the fee queues
`source_address[20] ++ pubkey[48]`. The source is the caller. The three storage
words hold the right-aligned source address and two left-aligned key chunks.
The anonymous log and system output contain the same packed 68-byte record.
The EL contract does not authenticate the caller against the builder's
execution address; CL processing performs that check.

## Queue and fee transitions

Slots 0, 1, 2 and 3 store excess, count, head and tail. Records start at
slot 4. Count tracks successful submissions since the preceding system call.
The non-system fee uses the EIP-1559 integer fake exponential with denominator
17 and numerator `excess + max(0, count - target)`, using EVM word arithmetic.
It can rise within the same block. An all-ones excess inhibits every
non-system call, including fee queries.

A system call first drains the oldest records up to the cap. It resets head
and tail to zero if the queue empties; stale record slots remain intact.
Nonempty system calldata then sets the inhibitor. Empty system calldata
clears an existing inhibitor to zero; otherwise it updates excess to
`max(0, excess + count - target)`. The call resets count to zero and returns
the drained records. Thus an inhibited old contract can drain while refusing
new requests. An empty system call re-enables it. System processing accepts
attached value in the raw program; ordinary protocol hooks supply zero.

## Provenance and checks

Fixtures and their separate `builders-sources.json` manifest pin sys-asm
commit `83f9801245ff56878a450b5625801101b9a225a1`, the reference revision in
[EIP-8282 at the checked EIPs revision](https://github.com/ethereum/EIPs/blob/66cf1f2ba4455873a82a59798baa28684d957528/EIPS/eip-8282.md).
Both fixture byte arrays exactly matched code returned at chain ID 1,
finalized block 26548293, hash
`0x376856ace2b6ebb7055cab2dace6d1c50af61e59929e72e4792f5950dee5cbd8`.
The manifest records SHA-256, runtime Keccak-256, addresses and source URLs.
The observation used a public RPC endpoint without independent proof
verification. A fixture hash test detects accidental byte edits.

`tests/test_builders.py` compares success/failure, return bytes, logs, account
writes and storage writes after every call in selected traces. Cases cover
amount/value boundaries, invalid BLS and credential-prefix acceptance,
packing/endian conversion, FIFO caps and backlog, count-dependent fees,
inhibition and re-enabling, value retention, and static/revert rollback.
The harness temporarily registers the new handlers only within these tests.
It executes the raw programs in the pinned Prague EELS VM, matching the
assembly's `target "prague"`; it does not test future Amsterdam engine
accounting or activate block processing.

These are gas-independent semantic references. They provide no complete
OOG, access-list, nested-call, transaction-level or gas equivalence claim,
and the differential cases are not a formal proof. Fork-gated dispatch,
block request framing and the CL state transition require separate
integration and validation.
