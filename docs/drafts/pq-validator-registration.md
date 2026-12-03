# Draft: PQ validator preregistration

The Python definition follows Ignacio Hagopian's current
[sys-asm PR60](https://github.com/ethereum/sys-asm/pull/60), pinned at
`032311a17d2478576c7711006380c3876cba534d`, and its
[execution-specs PR4084](https://github.com/ethereum/execution-specs/pull/4084)
integration at `dc9cc667f4e23a0bd2d1506175e8c776f81143b4`.
The `tests/fixtures/bytecode/pq_validator_registration.hex` fixture is byte-identical to that EELS PR's validator
runtime. It is an experimental upstream artifact, not a mainnet deployment.
No address or fork activation is selected by this package. Builder PQ
registration has a separate [builder specification](pq-builder-registration.md).

## Version choice

[EIP-8483 / EIPs PR12609](https://github.com/ethereum/EIPs/pull/12609) defines
the proposal. Its text snapshot at `d62cd56be2b898ec187d4d215d20c07b052a78bb`
retains older rules: target 128, admission cap 256, five header slots and
elapsed-block fee decay. Those are **not** the current implementation's rules.
This specification follows the newer sys-asm/EELS implementation: target 512,
no fixed admission-count cap, four header slots, a fixed pre-fork fee and
system-call fee updates. Kev's earlier registration/exit companion source is
not the primary registration reference. The exit draft remains separately pinned.

## Wire format and proof

Raw calldata is exactly 2516 bytes: validator BLS key (48), PQ material (64),
then leanXMSS proof (2404). The first 32 PQ bytes are the XMSS public key; the
remaining 32 bytes have no assigned meaning here. There is no function selector
or ABI padding. `ValidatorRegistrationRequestInput` declares these fixed-width fields.

The proof's first four bytes must encode leaf **0**, little-endian. Its digest is
`keccak256(POP_DOMAIN ++ chain_id32_BE ++ validator_pubkey48 ++ xmss_public_key32)`,
where `POP_DOMAIN = keccak256(b"leanXMSS registration proof of possession v1")`.
The caller and remaining 32 PQ bytes are not signed. The EL does not check BLS
key existence or caller ownership: the CL must match the caller to the
validator's execution withdrawal credentials when processing the request.
A copied proof from another caller does not establish that authority.
The CL's additional eligibility, replacement and migration rules remain separate.

## State transitions

`drafts/validators/pq_registration/spec.py` accepts an actual EELS
`Evm` frame. It defaults to the [leanXMSS Python dependency](leanxmss.md)
with its leaf-zero policy; an explicit verifier override remains available.
False results revert and host failures propagate. Exact input width, fee and
leaf checks precede cryptographic verification. The upstream bytecode inlines
verification rather than calling a separately deployed verifier contract.

Empty public calldata with zero value returns a 32-byte big-endian fee. The
constructor's pre-fork state is excess `2**256-2`, which charges a fixed
500,000,000,000,000 wei (0.0005 ETH), regardless of count. The Python spec does
not execute the constructor: callers/tests must initialize that state explicitly.
After the first empty system call, pricing becomes dynamic: minimum 1 wei,
target 512, update fraction 17. The next request includes this block's admissions
above the target in the fee exponent. Block-number changes alone do not decay
fees. There is no fixed admission-count cap or absolute queue-length cap.

Slots 0..3 hold excess/count/head/tail. Five-slot records start at `4 + 5*i`:
caller, then four padded words of the 112-byte input. Neither signature bytes
nor a last-block slot are stored. Admission emits caller20 + BLS48 + PQ64
(132 bytes), returns empty data and retains overpayment.

A system call drains at most 1024 FIFO records, without request-type prefix.
Empty system calldata resets count and sets excess to zero for either sentinel
(pre-fork or inhibited); otherwise it clamps `excess + count - 512` at zero,
with explicit EVM-word wrapping before comparison. Nonempty system calldata
sets inhibition (`2**256-1`) and resets count while still draining. Record slots
remain after draining; head/tail reset only when empty.

## Validation boundary

Tests cover the Python rules, original proof tuples and selected comparisons
against the actual upstream runtime, including its inlined cryptography. The
small tuple-recognition callback in some queue tests is explicitly test-only;
other tests use the real Python verifier. This does not establish universal
bytecode, gas/OOG or cryptographic correctness. CL integration and production
activation are not implemented. Exact source/vector pins and hashes are in
`tests/fixtures/pq_registration_sources.json`.
