# Specification structure

`forks/<fork>/<domain>/<contract>.py` (or a package for related files) contains contract operations and `execute(evm: Evm) -> None`
entrypoints. The frame, message, block/transaction environment, logs, errors and
state are the actual pinned Prague EELS objects. There is no parallel Context,
Call or Result abstraction. Imports identify the interpreter/type version used;
a module's rules do not constitute an entire fork transition.

`runtime.py` only declares reference registries. Each contract has one definition
under its deployment-era fork. Cancun and Prague reuse the original beacon and
deposit handlers; a new definition is needed only when behavior changes. Builders are separately
opt-in references; their presence never adds privileged calls to Prague.
Account code, deposit-constructor zero hashes and queue inhibitor initialization
must be supplied from the intended deployment state.

## Executing a handler

Use a real EELS `Message` and `process_message_call` within the scoped adapter
in [eels.md](eels.md). As with precompiles, the EELS interpreter constructs the
frame, transfers value, catches its own exceptions and restores its journal on
failure. Handlers read `evm.message`, use EELS storage and append EELS logs.
`utils/helpers.py` contains word/calldata encoding and small state/log helpers;
it defines no execution state or custom errors. Static writes raise EELS
`WriteInStaticContext`; failed conditions raise EELS `Revert`.

The default adapter checks Python effects against canonical bytecode. Its
`verify=False` mode executes only Python logic under EELS frame management.
That mode is useful for specifications and draft handlers, but does not assign
a complete opcode-equivalent gas schedule. The factory explicitly reuses EELS
CREATE2 and meters the surrounding runtime-specific operations; it too has
selected-vector evidence rather than a proof.

## Boundary

Public contract invocation and privileged block routing are distinct. An
ordinary caller cannot acquire the synthetic system identity. No full block
processor, CL authorization rules or client activation is installed here.
The adapter preserves delegated/disabled and unknown-address bytecode behavior;
see its process-global concurrency and failure limits before use.

Request fees are distinct from execution gas. Queue word arithmetic, packing,
endianness and retained stale slots follow pinned runtime code. Solidity deposit
rejection strings are not reconstructed: semantic rejection is compared by
success/failure; the oracle retains exact revert bytes.

Tests use independent EELS states and canonical bytecode fixtures with pinned
source and runtime hashes. These observations support exercised cases, not
universal equivalence, proof validity or future fork compatibility.


## Packed records

`packed.py` provides a small typed codec for flat fixed-width dataclasses.
Field order is dataclass order. EELS FixedBytes subclasses supply LENGTH;
U64 and U256 occupy eight and 32 bytes. Decode returns the concrete record
class through Self, validates the exact total length and constructs typed fields.
Encode rejects implicit plain-byte/plain-int coercion. Both methods require
explicit big/little byte order; addresses and other byte fields are unchanged.

Request fields and caller-prefixed output fields are separate schemas where
needed. Builder deposit and withdrawal calldata use big-endian amounts; queue
output uses little-endian amounts. The XMSS exit draft uses little-endian epoch
and index fields and treats its fixed-size proof as opaque bytes. ABI and SSZ are distinct
formats; this helper neither decodes ABI offsets nor computes SSZ roots.

Malformed packet lengths raise EELS Revert. Unsupported field types, non-init
fields and invalid constructed objects are host programming errors. Dataclass
schemas are trusted source declarations, not untrusted input. Runtime field
width/type checks establish representation only, never cryptographic validity,
CL authorization, gas equivalence or protocol activation.


## Contract artifacts and bytecode fixtures

Single-file contracts use named Python modules; packages group related files. Pinned runtimes live under
tests/fixtures/bytecode. The loader reads source fixtures in a checkout and
identical distribution data files in an installed wheel.
Small __init__ files avoid importing specs during resource lookup. Shared queue
mechanics live in `utils/`; fork-specific fee policies remain local.
EIP/source links appear at the top of each contract module. Drafts are labelled experimental;
only supplied upstream runtimes are included, with no fabricated exit runtime.

Only validator deposit has a Solidity interface, reflecting its genuine named
ABI. Raw contracts have no selector-bearing interface; Python records and
contract documentation specify their exact low-level calldata and returndata.
## Shared definitions

Contract modules retain their contract-specific request schemas.
Reused XMSS widths, signature type and verifier callback live in
`drafts/leanxmss/types.py`. Shared FIFO packing/cursors live in `utils/queue.py`,
and shared word-based exponential arithmetic lives in `utils/fees.py`.
Prague retains its excess-only quote. Amsterdam builders and the exit draft
share count-inclusive quotes and system-call updates; registration adds its
pre-fork fixed-fee policy. `drafts/registration.py` shares the two
registration contracts’ proof binding and fee/system-call policy.
