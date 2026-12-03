# Draft: XMSS voluntary-exit transport

`drafts/validators/pq_exit/spec.py` accepts only XMSS exits. BLS-tagged requests
are rejected before cryptographic verification or state writes. This is a local
extension of [PR14](https://github.com/ethereum/leanxmss-evm-verifier/pull/14)
at `593b5927a228ccc59fcdff11a4934e50e52e0afc`, not an activated interface.
No runtime, address, fork or CL request-type allocation is supplied.

## Public calldata and output

The request is tag `0x01` (1 byte), earliest-valid epoch (8 LE), validator index
(8 LE), XMSS public key (32), signature (2404): **2453 bytes** total.
`XMSSExitRequest` describes the 2452-byte body. Unknown tags, removed tag `0x00`
and incorrect lengths revert. Empty public input with zero value queries fees.
There are no ABI selectors, offsets or variable lengths.

The verified output is tag `0x01`, caller (20), epoch (8 LE), index (8 LE),
key (32): **69 bytes**. `XMSSExitRecord` describes its 68-byte body. Admission
projects input into output; logs and system drains omit the verified signature.
These are proposed CL-facing payloads; no Engine API/EIP-7685 envelope or CL
consumer is implemented. Epoch is earliest-valid CL epoch, not scheduling time;
EL does not compare it against block time or hold requests until that epoch.

## XMSS v2: verify possession of the exit authority in EL

The XMSS signature must use leaf 1 (its first four bytes are little-endian) and
verify over:

```python
EXIT_DOMAIN = keccak256(b"leanXMSS voluntary exit v2")
message = keccak256(
    EXIT_DOMAIN
    + chain_id.to_bytes(32, "big")
    + epoch.to_bytes(8, "little")
    + validator_index.to_bytes(8, "little")
    + xmss_public_key
)
```

The [Python leanXMSS dependency](leanxmss.md) verifies this by default; an
explicit verifier override remains available. False results revert, while host
exceptions propagate with rollback. Fees, admission limits and exact width
checks precede verification. The large signature is not stored or forwarded.
The CL must match the verified key to the validator's registration and decide
scheme eligibility, earliest epoch and exit eligibility. The relayer is unsigned
and grants no authority here.

PR14's no-epoch v1 signatures are **not** accepted by this v2 transport. A v2
signature must be created with a fresh/unused leaf 1 under a suitable key;
never re-sign the changed message with an already-used leaf 1. Retransmitting
the same signature bytes is safe; CL exit processing must handle duplicates.
The committed v2 fixtures use fresh public test keys and one signature per key,
produced and verified by the pinned leanVM Rust signer. They are local fixtures,
not published upstream PR14 vectors. The original vectors remain for regression
and explicit legacy rejection tests.

## FIFO and pricing

Fee headers remain at slots 0..4: excess, count, head, tail, last-admission block.
The target remains 2, with at most 16 admissions per block and 16 records drained
per system call. Lazy elapsed-block fee decay, read-only fee queries, retained
overpayment and inhibition are unchanged. Normal system drains do not reset
uninhibited fee state. Nonempty system input inhibits; an empty call re-enables
an inhibited queue and resets its count.

The existing XMSS storage layout remains six slots at `5 + 6*i`: caller, tag,
then four padded payload words containing epoch/index/key (48 bytes). The last
two words are zero. Keeping the layout preserves existing XMSS records; records
with any other stored tag revert the drain atomically. A mixed queue containing
old BLS records must be cleared or migrated separately before use; no migration
is implemented. This is not a deployed-state upgrade.

System output concatenates fixed 69-byte records in FIFO order. The tag is not
an allocated EIP-7685 prefix. Head/tail reset only when empty; stale words remain.
EELS owns value transfer, journals, static-write errors and rollback.

## Evidence and limits

Tests cover rejection of removed BLS calls and stored tags, exact widths, XMSS
v2 epoch/index/key/chain binding, bounded FIFO drains, fees, inhibition and
rollback. Fresh test-key fixtures remain unchanged; pins are recorded in
`tests/fixtures/xmss_exit_sources.json`. Original PR14 vectors remain only for
legacy rejection. No matching v2 runtime exists, so these are semantic/state
and cryptographic-fixture tests, not v2 bytecode differential execution.
The leaf-zero EVM wrapper cannot verify these leaf-one exits. No formal proof,
security audit, full gas/OOG model, CL integration or production activation is
claimed. Removing this EL transport does not modify CL BLS voluntary exits or
withdrawal-authority requests under EIP-7002.
