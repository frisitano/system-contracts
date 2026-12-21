"""Run high-level contract references inside the pinned EELS interpreter.

The default mode runs Python and canonical bytecode on independent journals.
It checks selected functional correspondence and returns the bytecode's exact
execution result, including gas. That is not proof that Python independently
implements the bytecode's opcode schedule or every failure boundary.

With verify=False, only the Python reference runs. EELS still owns frame/value/
rollback mechanics, but most handlers do not meter full opcode execution.
Explicit canonical-code and original-target guards constrain interception;
this serial process-global research scope installs no production client rules.
"""

from collections.abc import Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from threading import Lock, get_ident
from typing import cast

from ethereum.forks.prague import vm
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    get_account,
    get_code,
    restore_tx_state,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import OutOfGasError
from ethereum.forks.prague.vm.precompiled_contracts.mapping import (
    PRE_COMPILED_CONTRACTS as EELS_PRECOMPILES,  # pyright: ignore[reportUnknownVariableType]
)
from ethereum.state import Address

from .bytecode import CODE
from .forks.cancun.history import beacon_roots
from .forks.muir_glacier.validators import deposit as deposit
from .forks.prague.deployment import factory
from .forks.prague.history import block_hashes as history
from .forks.prague.validators import consolidations, withdrawals
from .runtime import Fork, Handler


@dataclass(frozen=True)
class Contract:
    """Bind an EELS-frame executor to its inspected canonical runtime."""

    handler: Handler
    code: bytes


# EELS leaves the callback signature unspecified on the shared mapping.
PRE_COMPILED_CONTRACTS = cast(dict[Address, Handler], EELS_PRECOMPILES)

CANONICAL = {
    beacon_roots.ADDRESS: Contract(beacon_roots.execute, CODE["beacon_roots"]),
    deposit.ADDRESS: Contract(deposit.execute, CODE["deposit"]),
    history.ADDRESS: Contract(history.execute, CODE["history"]),
    withdrawals.ADDRESS: Contract(withdrawals.execute, CODE["withdrawals"]),
    consolidations.ADDRESS: Contract(
        consolidations.execute, CODE["consolidations"]
    ),
}
INFRASTRUCTURE = {factory.ADDRESS: Contract(factory.execute, factory.RUNTIME)}
_LOCK = Lock()


@contextmanager
def installed(
    fork: Fork,
    contracts: Mapping[Address, Contract] | None = None,
    *,
    verify: bool = True,
) -> Generator[None]:
    """Dispatch actual EELS frames to Python executors in a serial scope.

    EELS constructs frames and owns value transfer, exceptions and rollback.
    Verification also executes canonical bytecode as the gas/error oracle.
    Without verification, semantic executors have no complete gas schedule.
    Explicit mappings are trusted research configuration, including drafts.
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

    def native(message: vm.Message, contract: Contract) -> vm.Evm:
        address = message.code_address
        assert address is not None

        def invoke(evm: vm.Evm) -> None:
            # Remove the temporary entry BEFORE executing any handler. Nested
            # initcode/CALLs then cannot hit EELS's disabled-precompile skip.
            del PRE_COMPILED_CONTRACTS[address]
            contract.handler(evm)

        PRE_COMPILED_CONTRACTS[address] = invoke
        try:
            return original(message)
        finally:
            _ = PRE_COMPILED_CONTRACTS.pop(address, None)

    def process(message: vm.Message) -> vm.Evm:
        if get_ident() != owner:
            raise RuntimeError("concurrent EELS execution during bridge scope")
        address = message.code_address
        if address is None:
            return original(message)
        contract = selected.get(address)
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
            or get_code(
                state,
                get_account(state, address).code_hash,  # pyright: ignore[reportAny]
            )
            != contract.code
        ):
            raise ValueError("refusing noncanonical runtime code")
        before = copy_tx_state(state)
        try:
            if not verify:
                return native(message, contract)
            semantic = copy_tx_state(state)
            semantic_message = replace(
                message,
                tx_env=replace(message.tx_env, state=semantic),
                accessed_addresses=set(message.accessed_addresses),
                accessed_storage_keys=set(message.accessed_storage_keys),
            )
            reference = native(semantic_message, contract)
            oracle = original(message)
            if oracle.error is None:
                if (
                    reference.error is not None
                    or reference.output != oracle.output
                    or reference.logs != oracle.logs
                    or semantic != state
                ):
                    raise RuntimeError("Python/bytecode effect mismatch")
            elif not isinstance(oracle.error, OutOfGasError):
                # EELS retains exact bytecode revert data. Semantic handlers
                # classify rejection without reconstructing Solidity strings.
                if reference.error is None:
                    raise RuntimeError("Python/bytecode rejection mismatch")
            return oracle
        except BaseException:
            restore_tx_state(state, before)
            raise

    try:
        interpreter.process_message = process
        yield
    finally:
        interpreter.process_message = original
        _LOCK.release()
