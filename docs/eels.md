# EELS verification bridge

`system_contracts.eels.installed(Fork.PRAGUE)` explicitly installs a scoped
hook in the pinned Prague EELS interpreter. Within the scope, invoke the real
`ethereum.forks.prague.vm.interpreter.process_message_call(message)` with a
Prague `Message`, its transaction journal and canonical deployed runtime code.
There is no import-time installation. The four initial handlers are selected
by code address, original target and current execution target, never selectors.

```python
from ethereum.forks.prague.vm.interpreter import process_message_call
from system_contracts import Fork
from system_contracts.eels import installed

# message is an ordinary, fully populated Prague EELS Message.
with installed(Fork.PRAGUE):
    result = process_message_call(message)
```

The Python handler receives EELS caller, value, calldata, static status, block
number, timestamp and an isolated copy of the EELS state journal. Value moves
once in each independent run. Canonical bytecode also executes through the
original interpreter. Successful Python storage/account/code/transient effects,
output and logs must match that execution before the Python journal is applied.
Ordinary rejection must agree; OOG is authoritative even when an unmetered
semantic run succeeds. EELS supplies exact gas, refund, access sets, errors and
frame rollback. A mismatch raises a research failure and restores the frame
journal; callers should abort the enclosing research execution after such an
exception. This is not an EVM exception that an outer contract can catch.

This mode **still executes bytecode and provides no speedup**. It is neither a
production native replacement nor a gas schedule for native execution. Passing
selected messages does not establish universal equivalence. The existing
semantic handlers use Prague EELS types, so this bridge explicitly rejects a
Cancun fork selection; it does not mislabel Prague execution as Cancun.

Unknown addresses, existing built-in precompiles, delegated code, CALLCODE and
DELEGATECALL frames execute through ordinary EELS. Disabled precompile frames
also bypass the Python hook. At intercepted addresses, both supplied message
code and account code must match the registered canonical bytes; arbitrary
user code is never overridden. Runtime bytes are bundled as Python literals
in `_eels_code.py`, copied unchanged from the revision and paths recorded in
`tests/fixtures/sources.json` (execution-specs CC0-1.0). `Contract(handler, code)`
entries supplied through `installed(..., contracts=mapping)` permit explicit
research extensions, for example a separately reviewed deposit handler and
its independently verified runtime. The supplied mapping replaces the default
selection and is trusted configuration, not automatic code discovery.

The hook is process global: run it only in a serial interpreter process, with
no unrelated EELS users. Nested/concurrent installation fails immediately;
other threads entering the hook fail explicitly. The original interpreter
function is restored on exceptions and normal scope exit. Previously captured
references to the unwrapped `process_message` can bypass this scope; use the
public interpreter entrypoint above. The precompile registry is untouched.
Nested EELS CALLs resolve the hook through the interpreter module. Direct
registry insertion is intentionally avoided: pinned EELS skips execution for
registered addresses when `disable_precompiles` is set, which would otherwise
change delegated-code behavior.
