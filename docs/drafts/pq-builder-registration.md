# Draft: PQ builder registration

This validator-independent draft follows Ignacio's
[sys-asm PR60](https://github.com/ethereum/sys-asm/pull/60) at
`032311a17d2478576c7711006380c3876cba534d` and
[execution-specs PR4084](https://github.com/ethereum/execution-specs/pull/4084)
at `dc9cc667f4e23a0bd2d1506175e8c776f81143b4`.
Its 1607-byte fixture at tests/fixtures/bytecode/pq_builder_registration.hex matches both pinned upstreams. The proposal is
[EIP-8483 / PR12609](https://github.com/ethereum/EIPs/pull/12609); its older text
snapshot has different queue/fee parameters, so the current implementation pins
above are authoritative for this reference. No deployed address or activation
is selected and the draft stays outside active fork registries.

## Calls and authorization

`drafts/builders/pq_registration/spec.py` accepts actual EELS frames.
Raw public request calldata is exactly 2484 bytes: builder BLS key48 + XMSS
public key32 + proof2404. There is no selector, ABI padding or extra 32 bytes of
PQ data. `BuilderRegistrationRequestInput` declares these widths. Public empty
calldata with zero value returns a 32-byte big-endian fee word. Other lengths
revert; successful admission returns empty data and retains overpayment.

The proof uses leaf 0, with its first four bytes little-endian. It signs
`keccak256(POP_DOMAIN ++ chain_id32_BE ++ builder_bls_key48 ++ xmss_key32)`,
where `POP_DOMAIN = keccak256(b"leanXMSS registration proof of possession v1")`.
The caller is not signed: EL admission proves possession, while the CL must
check the source caller against the builder's execution address and apply its
own eligibility/replacement rules. EL acceptance alone does not update CL state.

The real Python [leanXMSS dependency](leanxmss.md) is used by default, with an
explicit override hook. Fees and exact widths are checked before verification;
proof verification precedes any queue writes. EELS owns value transfer and
rollback, including host-verifier failures. Static queries are allowed; writes
raise the native EELS static-context exception.

## Queue and fee state

Slots 0..3 hold excess, count, head and tail. Each queued record occupies four
slots beginning at `4 + 4*i`: caller, then three padded payload words. Only
caller20 + BLS48 + XMSS32 is logged and returned (100 bytes); the proof is never
stored or logged. The final word is masked to exclude trailing proof bytes.
Drains preserve stale record words and reset head/tail only when empty.

Constructor-initialized excess `2**256-2` selects a fixed pre-fork fee of
0.0005 ETH. The Python runtime spec does not execute the constructor: initial
storage must be supplied. The first empty system call clears the sentinel.
Dynamic pricing then has minimum 1 wei, target 2 and update fraction 17; current
block admissions above the target already increase the fee. There is no fixed
per-block admission cap or total queue capacity. Block number alone does not
decay fees.

A system call drains up to 1024 FIFO records, then resets count. Empty system
input clears either sentinel or updates excess to `max(excess+count-2, 0)` with
EVM-word wrapping before comparison. Nonempty system input instead inhibits new
requests, while still draining pending ones. Output is raw concatenated records,
without an EIP-7685 request-type prefix.

## Evidence and limits

Tests use published BLS/XMSS proof tuples with the real Python verifier and
compare execution effects with the actual runtime, including its inlined
cryptography. Cases cover binding failures, width, fees, pre-fork activation,
inhibition, no fixed admission cap, four-slot packing/logs, relaying, a 1025-record
FIFO, static execution and rollback. Provenance is recorded in
`tests/fixtures/pq_builder_registration_sources.json`; proof tuples reuse the
separately hashed registration fixture. These are selected differential cases,
not a formal equivalence proof, cryptographic audit, complete gas/OOG model or
CL integration. Deployed builder deposit/exit contracts remain separate.
