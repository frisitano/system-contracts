# Draft: XMSS voluntary-exit transport

`drafts/validators/pq_voluntary_exit/spec.py` accepts only XMSS exits. Legacy BLS requests
are rejected before cryptographic verification or state writes. This is a local
extension of [PR14](https://github.com/ethereum/leanxmss-evm-verifier/pull/14)
at `593b5927a228ccc59fcdff11a4934e50e52e0afc`, not an activated interface.
No runtime, address, fork or CL request-type allocation is supplied.

## Public calldata and output

The request is earliest-valid epoch (8 LE), validator index (8 LE), XMSS
public key (32), signature (2404): **2452 bytes** total. `XMSSExitRequestInput`
describes the entire calldata. There is no scheme prefix. Former tagged
2453-byte calls and incorrect lengths revert before verification. Empty public
input with zero value queries fees. There are no ABI selectors or offsets.

The verified output is caller (20), epoch (8 LE), index (8 LE), key (32):
**68 bytes**. `XMSSExitRequest` describes the entire output record. Admission
projects input into output; logs and system drains omit the verified signature.
These are proposed CL-facing payloads; no Engine API/EIP-7685 envelope or CL
consumer is implemented. Epoch is earliest-valid CL epoch, not scheduling time;
EL does not compare it against block time or hold requests until that epoch.

## XMSS v1: verify possession of the exit authority in EL

The XMSS signature must use leaf 1 (its first four bytes are little-endian) and
verify over:

```python
EXIT_DOMAIN = keccak256(b"leanXMSS voluntary exit v1")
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

PR14's no-epoch signatures are **not** accepted by this epoch-bearing v1 transport. A v1
signature must be created with a fresh/unused leaf 1 under a suitable key;
never re-sign the changed message with an already-used leaf 1. Retransmitting
the same signature bytes is safe; CL exit processing must handle duplicates.
The committed v1 fixtures use fresh public test keys and one signature per key,
produced and verified by the pinned leanVM Rust signer. They are local fixtures,
not published upstream PR14 vectors. The original vectors remain for regression
and explicit legacy rejection tests.

## FIFO and pricing

The exit now reuses the registration FIFO: slots 0..3 contain excess, count,
head and tail. Records begin at `4 + 3*i`: one caller word plus two padded
words of epoch/index/key. There is no stored scheme tag or last-block header;
there is no scheme prefix in calldata, logs or output. Shared helpers handle
word packing, counts and cursors. Verification and CL boundaries stay local.

Dynamic pricing includes admissions above target. System calls update excess
as `max(excess + count - target, 0)` using word arithmetic and reset count.
Queries never mutate or decay state based on elapsed block numbers. Nonempty
system input inhibits admission; an empty system call clears inhibition.
The target remains 2 and each drain returns at most 16 records. As with
registration there is no separate admission-count cap; gas and fees constrain
inclusion. The 16-record drain limit is distinct from queue capacity.

Preregistration’s fixed pre-fork fee/sentinel is not used for exits. Common fee
mechanics are shared, with registration retaining its own startup policy.
This intentionally changes the local exit draft from PR14’s older fee/layout
rules. Any prior populated exit queue requires separate migration or fresh
state, including XMSS-only six-slot queues. No migration or deployed-state
upgrade is implemented; old storage cannot be interpreted with the new layout.

System output concatenates fixed 68-byte records in FIFO order. No EIP-7685
request-type prefix is allocated or implemented here. Head/tail reset only when empty; stale words remain.
EELS owns value transfer, journals, static-write errors and rollback.

## Evidence and limits

Tests cover rejection of removed BLS and former tagged calls, exact widths, XMSS
v1 epoch/index/key/chain binding, bounded FIFO drains, system-call fee updates, lack of a fixed admission cap, inhibition and
rollback. The v1 fixtures were generated with fresh keys; pins are recorded in
`tests/fixtures/xmss_exit_sources.json`. Original PR14 vectors remain only for
legacy rejection. No matching v1 runtime exists, so these are semantic/state
and cryptographic-fixture tests, not v1 bytecode differential execution.
The leaf-zero EVM wrapper cannot verify these leaf-one exits. No formal proof,
security audit, full gas/OOG model, CL integration or production activation is
claimed. Removing this EL transport does not modify CL BLS voluntary exits or
withdrawal-authority requests under EIP-7002.
