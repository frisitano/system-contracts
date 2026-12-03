# Specification structure

`forks/<fork>/<domain>/` contains contract operations and `execute(evm: Evm) -> None`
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
`primitives.py` contains word/calldata encoding and small state/log helpers;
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
