# Draft: BLS and XMSS voluntary-exit transport

`drafts/validators/pq_exit/spec.py` transports both schemes through one EL
queue. This is a **local draft extension**, not an existing Ethereum interface
or the exact behavior of
[Kev's PR14](https://github.com/ethereum/leanxmss-evm-verifier/pull/14) at
`593b5927a228ccc59fcdff11a4934e50e52e0afc`. That reference supplied the original
XMSS exit intent and fee rules; the scheme tags, epoch-bearing XMSS v2 digest
and six-slot queue below are new. No runtime, address, active fork or CL
request-type allocation is supplied.

## Public calldata

Both requests begin with one unsigned transport byte:

| Field | BLS (`0x00`) | XMSS v2 (`0x01`) |
|---|---|---|
| Earliest-valid epoch | uint64 LE, 8 bytes | uint64 LE, 8 bytes |
| Validator index | uint64 LE, 8 bytes | uint64 LE, 8 bytes |
| Public key | Not included; CL looks up validator BLS key | XMSS key, 32 bytes |
| Signature | 96 bytes | 2404 bytes, including leaf index |
| Total including tag | **113 bytes** | **2453 bytes** |

No selector, ABI offsets, padding or caller-supplied length is accepted.
Unknown tags and wrong exact body lengths revert. Empty public calldata with
zero value remains a fee query; a tag-only call is not a query.

The epoch is a lower bound on when CL processing may accept the exit, not the
actual exit epoch. The CL still chooses scheduling/churn. EL admission does not
compare either scheme's epoch with EL block number/time, and does not hold a
request until its epoch. CL consumption must specify how early/ineligible or
invalid requests are handled; that processing is not implemented here.

## Separate input and output types

`XMSSExitRequest` is the 2452-byte input body with the signature;
`XMSSExitRecord` is the 68-byte output body with relayer metadata and no
signature. `BLSExitRequest` is the original 112-byte signed message;
`BLSExitRecord` is the 132-byte output body retaining that signature and adding
relayer metadata. The one-byte scheme tag frames each body externally.
Admission explicitly projects input fields into the corresponding output type;
logs and system drains serialize those output records.

These records are the proposed payload for a future CL/Engine API request
channel. The EIP-7685 request-type envelope, Engine API integration and CL
consumer remain unimplemented; these Python types do not register a new API.

## BLS: preserve the existing signed message

After tag 0, the 112-byte body is the original fixed-size SSZ
`SignedVoluntaryExit`: message `{epoch, validator_index}`, followed by its
signature. No re-signing, supplied BLS public key, new digest or EL chain-ID
binding is introduced. The signature and message are stored and forwarded
byte-for-byte, including malformed cryptographic signatures of the right width.

**The CL must verify BLS**, looking up the validator's registered BLS key and
applying the existing Capella-domain signing-root rules of
[EIP-7044](https://eips.ethereum.org/EIPS/eip-7044). That preserves usable
pre-signed messages where CL scheme/migration policy and eligibility permit
them. Retaining transport does not require the CL to accept BLS for validators
that have migrated away from it. The EL does not authenticate BLS cryptography
or claim that a submitted index belongs to its caller.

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
and grants no authority in either scheme.

PR14's no-epoch v1 signatures are **not** accepted by this v2 transport. A v2
signature must be created with a fresh/unused leaf 1 under a suitable key;
never re-sign the changed message with an already-used leaf 1. Retransmitting
the same signature bytes is safe; CL exit processing must handle duplicates.
The committed v2 fixtures use fresh public test keys and one signature per key,
produced and verified by the pinned leanVM Rust signer. They are local fixtures,
not published upstream PR14 vectors. The original vectors remain for regression
and explicit legacy rejection tests.

## Shared FIFO and pricing

Fee rules remain the older PR14 model: slots 0..4 hold excess, count, head, tail
and last-admission block; target 2, at most 16 total admissions per block and 16
records per system drain. The fee decays across elapsed blocks on add/query;
queries do not mutate it. Overpayment is retained. Ordinary system drains do
not reset uninhibited admission state; nonempty system input inhibits admission,
and an empty system call re-enables an inhibited queue and resets its count.
Both schemes share this count and queue; they have no separate quota.

Each record now uses **six slots** at `5 + 6*i`: caller word, scheme word and
four payload words. Payload is either original BLS signed message 112, or
XMSS epoch/index/key 48. Unused bytes/words are zero-padded. This layout is not
compatible with old PR14 three-slot queue state; use fresh draft state, not an
in-place upgrade of a populated old queue. No deployed-state migration is
implemented or required by this research module.

Logs and system output contain the same tagged records:

- BLS: tag1 + caller20 + signed message 112 = **133 bytes**.
- XMSS: tag1 + caller20 + epoch8 LE + index8 LE + key32 = **69 bytes**.

The system returns their FIFO concatenation, with tag determining exact record
length. This inner scheme tag is not an allocated EIP-7685 request-type prefix.
Head/tail reset only when empty and stale record slots remain. EELS owns value
transfer, journals, static-write errors and rollback.

## Evidence and limits

Tests verify unchanged BLS SSZ bytes and a frozen synthetic pre-signed BLS
signature before/after transport using py-ecc 8. XMSS v2 fixtures are independently
signed/verified with pinned leanVM and accepted by our Python verifier; changing
epoch, index, key, chain or signature is rejected. Mixed-scheme FIFO, shared
limits/inhibition, exact tags/lengths, fees, packing, relaying and rollback are
tested. `tests/fixtures/dual_exit_sources.json` records the source/fixture pins.

No matching upstream bytecode exists for this extended transport, so these are
semantic/state and cryptographic-fixture tests, **not** dual-transport bytecode
differential execution. Generic leanXMSS tests retain their original bounded
assurance, including the bundled leaf-zero-only EVM wrapper; that wrapper cannot
verify these leaf-one exits. No formal proof, security audit, complete gas/OOG
model, CL integration, legacy-state migration or production activation is claimed.
