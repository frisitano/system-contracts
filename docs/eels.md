# EELS execution adapter

```python
from ethereum.forks.prague.vm.interpreter import process_message_call
from system_contracts import Fork
from system_contracts.eels import installed

# message is a fully populated Prague EELS Message with canonical account code.
with installed(Fork.PRAGUE):
    result = process_message_call(message)
```

The selected Python executor receives the actual EELS `Evm` frame, like a
precompile. There is no separate call/context model. EELS constructs the frame,
transfers value once per independent execution, catches its exceptions and
owns frame rollback. `execute` writes `evm.output` and uses its logs/journal.

The default `verify=True` runs the handler in a separate EELS journal and also
runs canonical bytecode. Success, output, logs and state effects must agree.
Rejection is compared by success/failure, without reconstructing Solidity
error strings; OOG remains authoritative. The returned result is the bytecode
execution's exact gas/error/access/refund result. Verification still executes
bytecode and offers no speedup or universal equivalence guarantee.

`verify=False` runs only the Python executor through EELS frame management.
Most handlers have no complete gas schedule, so this is a semantic research
mode, not a consensus replacement. A mandatory explicit verifier is required
for the opt-in PQ draft; absence never implies successful verification.

`CANONICAL` selects the five Prague protocol-contract references.
`INFRASTRUCTURE` separately selects the EIP-7997 factory. An explicit
`contracts={address: Contract(executor, canonical_bytes)}` mapping replaces the
default and can select builder references or a deliberately configured draft.
It is trusted configuration, not a deployment or activation mechanism.

Both message and account code must match the registered runtime. Original
invocation and execution targets must match the address; delegated, disabled,
unknown and built-in-precompile frames retain ordinary EELS behavior.

A scoped interpreter hook temporarily registers the selected address only to
let EELS construct the native execution frame. The registration is removed
**before** the executor runs, so nested calls/constructors do not inherit the
pinned interpreter's disabled-precompile skip behavior. The original mapping
and interpreter function are restored after execution and exceptions.

This is process-global, serial research instrumentation. Concurrent/nested
installation fails; unrelated interpreter users must not run during a scope.
Previously captured references to the unwrapped `process_message` can bypass
it. Use the normal interpreter entrypoint shown above. Only Prague frame types
are supported; selecting Cancun is rejected explicitly.

A mismatch restores the intercepted frame's journal and raises a host research
exception. Abort the entire enclosing execution; it is not an EVM exception
catchable by another contract. Python semantic work runs before the gas oracle,
so bytecode OOG does not bound its CPU consumption. Tracing, native performance,
full nested/adversarial equivalence and witness conformance are not established.
