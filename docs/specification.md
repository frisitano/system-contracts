# Specification structure

`src/system_contracts/forks/<fork>/` contains operation definitions and raw-call
entrypoints. `runtime.py` has an explicit fork/address registry, and `context.py`
adapts storage access and call inputs to the pinned EELS state model. The
Prague state tracker is used as the shared storage/journaling adapter, including
for the Cancun beacon-root rules; this is not a claim to implement the entire
Cancun or Prague execution transition.

## Call boundary

`execute(state, fork, call)` receives an EELS transaction state and a selected
CALL frame. It copies the transaction state, applies value transfer and runs the
handler. Revert or static-write failure discards all pending writes and logs;
success merges the call's writes back into that transaction state. The caller
can subsequently commit the transaction with EELS `incorporate_tx_into_block`.
An unknown address/fork combination raises `KeyError` instead of inventing an
empty-code or native-dispatch rule.

Addresses, calldata and values refer to the selected frame. The adapter does not
resolve DELEGATECALL, CALLCODE, EIP-7702 or transaction admission. No production
client interception or protocol behavior is installed by importing this package.

Handlers read/write their own account through `Context.sload` and `sstore`.
Account initialization belongs to the caller's EELS setup. `SYSTEM_ADDRESS` is
`0xfffffffffffffffffffffffffffffffffffffffe`; it is an authorized caller in the
legacy contracts, not the address of a new shared interface.

## Resource and equivalence boundary

The Python functions describe semantic state effects, not instruction metering.
Tests supply sufficient gas to the bytecode oracle and compare selected calls;
the Python result deliberately has no `gas_used` field. Exact gas/OOG/refund,
access-list/witness and nested-call correspondence remain future work before a
handler can replace bytecode in a consensus client. Host exceptions are not
silently converted to contract reverts.

The request fee is distinct from execution gas. Queue arithmetic follows the
canonical bytecode's 256-bit words and the original raw input encoding. Logs
contain the source caller and submitted payload; withdrawal output converts the
amount from big-endian calldata/storage to little-endian request serialization.

## Inspiration and provenance

- EELS: pinned runtime state, EVM oracle and development tooling conventions.
- execution-apis: centrally versioned interface descriptions, explicit inputs,
  outputs and failure cases. The API catalogue here describes raw EVM calls,
  not JSON-RPC endpoints or Solidity selectors.
- EIPs: protocol constants and human-readable behavior; the fixture manifest
  identifies the exact runtime bytes used to resolve pseudocode ambiguities.

The EIP corpus reviewed for the initial definitions is
`ethereum/EIPs@66cf1f2ba4455873a82a59798baa28684d957528`. The EELS source/fixture
pin is `ethereum/execution-specs@8fd0475c91acc1d2ccc5295a5167f6cbc7e9d7ca`.
