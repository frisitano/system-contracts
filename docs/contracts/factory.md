# Deterministic CREATE2 factory (EIP-7997)

Address: `0x4e59b44847b379578588920cA78FbF26c0B4956C`.

This is ordinary deployment infrastructure, not a privileged system-call target
or a native precompile. The definition in `forks/prague/deployment/factory/spec.py` gives the
69-byte deployed factory's control flow in Python while delegating CREATE2 and
arbitrary constructor execution to pinned Prague EELS. EIP-7997 source status
and deployment evidence do not establish a new fork activation. This module
selects Prague execution rules explicitly through its imports; it does not
purport to model every historical fork at which this factory was used.

Input has no ABI selector: the first 32 bytes are the salt and all remaining
bytes are initcode. CREATE2 derives the address from the current factory frame's
execution address, the salt and the initcode hash. All of the frame's call value
is forwarded to creation. Constructor CALLER is the factory, while ORIGIN and
the block/transaction environment remain EELS-owned. Success returns exactly
20 address bytes, without ABI padding. Creation failure reverts with empty
output, discarding constructor revert data. Existing target code or nonce causes
CREATE2 failure. Shorter-than-32-byte input wraps the copy length modulo 2^256
and exhausts gas; exactly 32 bytes attempts empty-initcode creation.

## Execution API and integration

`factory.execute(evm: ethereum.forks.prague.vm.Evm) -> None` requires a fresh
EELS frame with an empty stack and memory. The outer interpreter must already
have performed frame value transfer and must retain responsibility for catching
EELS exceptions and reverting its frame journal. `execute` raises EELS `Revert`
or exceptional halts as appropriate; it does not convert them to parallel result objects. It does not install any global handler or mutate a registry.

The Python function parses input and expresses the success/failure branches;
it does not run the entire factory runtime in an interpreter. EELS's `create2`
primitive owns address derivation, initcode metering, child gas forwarding,
constructor execution, account/nonce/storage writes, creation collisions,
access tracking and child journaling. The outer EELS frame owns rollback on
factory rejection. The Python function charges the bytecode's fixed instruction
costs and copy/memory expansion costs around CREATE2, including return/revert
branch costs. Gas forwarding into arbitrary initcode therefore remains under
the original EELS schedule for this pinned fork.

The scoped EELS adapter accepts this executor directly, as it does the other
Evm-frame handlers. Select `INFRASTRUCTURE` explicitly; it is not part of the
privileged system-contract registry. Canonical-code, target and fork guards
remain in force. The EELS interpreter owns the entire frame lifecycle.

## Provenance and validation

Runtime and fixture are copied from EIP-7997 at EIPs revision
`66cf1f2ba4455873a82a59798baa28684d957528`, `EIPS/eip-7997.md`, CC0-1.0.
`tests/fixtures/factory-sources.json` records exact source and runtime SHA-256;
`forks/prague/deployment/factory/runtime.hex` is the single runtime source, loaded by the module.
The factory runtime is also the one identified in the owner's finalized-block
inventory; this module does not itself query chain state or establish activation.

Differential tests invoke real EELS `process_message_call` against the canonical
runtime and the Python executor on independent states. They compare error class,
gas left, refund, output, logs, deletions, account/code/storage/transient writes,
storage clears and created-account tracking. Vectors include multiple salts,
value, runtime return, constructor environment, storage writes, constructor
revert/invalid opcode, repeated collision, static calls, short/empty-initcode
inputs, gas boundaries and prefunded storage-only targets.

These selected vectors are not a universal equivalence proof or a production
native implementation. Gas overhead constants are specific to this exact runtime
and Prague EELS schedule; changes to either require renewed inspection and tests.
The executor does not reproduce tracing, instruction PC, or intermediate stack
shape of the factory bytecode. EELS owns arbitrary constructor behavior, whose
full space is outside the test suite. No source deployment or protocol adoption
is implied.
