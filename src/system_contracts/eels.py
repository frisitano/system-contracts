"""Scoped Prague EELS verification bridge; bytecode remains the gas oracle."""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from threading import Lock, get_ident

from ethereum.forks.prague import vm
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    get_account,
    get_code,
    move_ether,
    restore_tx_state,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import OutOfGasError
from ethereum.forks.prague.vm.precompiled_contracts.mapping import (
    PRE_COMPILED_CONTRACTS,
)
from ethereum.state import Address
from ethereum_types.numeric import U256

from ._eels_code import CODE
from .context import Call, Context, Revert, StaticViolation
from .forks.prague import (
    beacon_roots,
    consolidations,
    deposit,
    history,
    withdrawals,
)
from .runtime import Fork, Handler


@dataclass(frozen=True)
class Contract:
    """Bind an independently inspected handler to canonical runtime bytes."""

    handler: Handler
    code: bytes


# These are the same pinned bytes/provenance as tests/fixtures.
CANONICAL = {
    module.ADDRESS: Contract(module.execute, CODE[name])
    for name, module in (
        ("beacon_roots", beacon_roots),
        ("deposit", deposit),
        ("history", history),
        ("withdrawals", withdrawals),
        ("consolidations", consolidations),
    )
}
_LOCK = Lock()


@contextmanager
def installed(
    fork: Fork,
    contracts: Mapping[Address, Contract] | None = None,
) -> Iterator[None]:
    """Install a serial, process-global hook, restoring it even on failure.

    Only Prague Message/State types are supported. Disabled precompiles,
    delegation and frames executing at another account use ordinary EELS.
    Existing precompile registration is untouched. No import-time patching.
    Callers must ensure no other interpreter users run during this scope.
    """
    if fork != Fork.PRAGUE:
        raise ValueError("bridge requires explicit Prague EELS execution")
    selected = dict(CANONICAL if contracts is None else contracts)
    if selected.keys() & PRE_COMPILED_CONTRACTS.keys():
        raise ValueError("cannot replace built-in precompiles")
    if not _LOCK.acquire(blocking=False):
        raise RuntimeError("an EELS verification scope is already active")
    original = interpreter.process_message
    owner = get_ident()

    def process(message: vm.Message) -> vm.Evm:
        if get_ident() != owner:
            raise RuntimeError("concurrent EELS execution during bridge scope")
        address = message.code_address
        contract = selected.get(address) if address is not None else None
        if (
            contract is None
            or message.disable_precompiles
            or message.target != address
            or message.current_target != address
        ):
            return original(message)
        state = message.tx_env.state
        if (
            message.code != contract.code
            or get_code(state, get_account(state, address).code_hash)
            != contract.code
        ):
            raise ValueError("refusing noncanonical runtime code")
        before = copy_tx_state(state)
        semantic = copy_tx_state(state)
        ctx = Context(
            semantic,
            Call(
                address=address,
                caller=message.caller,
                data=message.data,
                value=message.value,
                block_number=U256(message.block_env.number),
                timestamp=message.block_env.time,
                is_static=message.is_static,
            ),
        )
        try:
            # EELS owns value transfer and frame rollback; mirror it once.
            if message.should_transfer_value and message.value:
                move_ether(semantic, message.caller, address, message.value)
            semantic_error = False
            try:
                output = contract.handler(ctx)
            except (Revert, StaticViolation):
                semantic_error = True
                output = b""
            evm = original(message)
            # OOG may interrupt any valid semantic execution. Error frames
            # retain EELS's exact error, gas, access sets and rollback.
            if evm.error is None:
                if (
                    semantic_error
                    or output != evm.output
                    or tuple(ctx.logs) != evm.logs
                    or semantic != state
                ):
                    raise RuntimeError("Python/bytecode effect mismatch")
                restore_tx_state(state, semantic)
            elif not isinstance(evm.error, OutOfGasError):
                # Semantic reverts classify failure; bytecode retains exact
                # Solidity revert payloads, which Context does not model.
                if not semantic_error:
                    raise RuntimeError("Python/bytecode rejection mismatch")
            return evm
        except BaseException:
            restore_tx_state(state, before)
            raise

    try:
        interpreter.process_message = process
        yield
    finally:
        interpreter.process_message = original
        _LOCK.release()
