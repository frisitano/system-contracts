"""Test-only input builders and observations around real EELS execution.

These conveniences contain no contract semantics, value transfer or rollback.
"""

from dataclasses import dataclass
from enum import StrEnum

from ethereum.exceptions import EthereumException
from ethereum.forks.prague import vm
from ethereum.forks.prague.blocks import Log
from ethereum.forks.prague.state_tracker import (
    TransactionState,
    get_storage,
    set_storage,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import Revert, WriteInStaticContext
from ethereum.state import Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U256, Uint

from system_contracts.eels import Contract, installed
from system_contracts.runtime import Fork


@dataclass(frozen=True)
class Call:
    """Fixture inputs used to construct an actual EELS Message."""

    address: Address
    caller: Address
    data: bytes = b""
    value: U256 = U256(0)
    block_number: U256 = U256(0)
    timestamp: U256 = U256(0)
    is_static: bool = False


class Error(StrEnum):
    """Convenient test labels for real EELS exceptions."""

    REVERT = "revert"
    STATIC_VIOLATION = "static_violation"


@dataclass(frozen=True)
class Observation:
    """Typed test observations of an actual EELS message-call result.

    This records results only; it defines no execution or rollback semantics.
    """

    output: bytes
    logs: tuple[Log, ...]
    error: Error | EthereumException | None
    gas_left: Uint
    refund_counter: U256


class Storage:
    """Set up and inspect storage fixtures using EELS state functions."""

    def __init__(self, state: TransactionState, call: Call) -> None:
        self.state = state
        self.address = call.address

    def sload(self, slot: int | U256) -> int:
        return int(get_storage(self.state, self.address, Bytes32(word(slot))))

    def sstore(self, slot: int | U256, value: int | U256) -> None:
        set_storage(self.state, self.address, Bytes32(word(slot)), U256(value))


def word(value: int | U256) -> bytes:
    return (int(value) % (2**256)).to_bytes(32, "big")


def execute(state: TransactionState, fork: Fork, call: Call) -> Observation:
    """Run the selected Python handler through real EELS frame processing."""
    from system_contracts import CONTRACTS, Fork

    from .conftest import CODE

    if fork != Fork.PRAGUE:
        raise ValueError("test executor requires Prague EELS frame rules")
    handler = CONTRACTS[fork][call.address]
    selected = {call.address: Contract(handler, CODE[call.address])}
    with installed(fork, contracts=selected, verify=False):
        result = interpreter.process_message_call(message_for(state, call))
    error: Error | EthereumException | None = result.error
    if isinstance(error, Revert):
        error = Error.REVERT
    elif isinstance(error, WriteInStaticContext):
        error = Error.STATIC_VIOLATION
    return Observation(
        output=result.return_data,
        logs=result.logs,
        error=error,
        gas_left=result.gas_left,
        refund_counter=result.refund_counter,
    )


def message_for(state: TransactionState, call: Call) -> vm.Message:
    from ethereum_types.numeric import U64, Uint

    from .conftest import CODE, USER

    block = vm.BlockEnvironment(
        chain_id=U64(1),
        state=state.parent,
        block_gas_limit=Uint(60_000_000),
        block_hashes=[],
        coinbase=USER,
        number=Uint(call.block_number),
        base_fee_per_gas=Uint(0),
        time=call.timestamp,
        prev_randao=Bytes32(b"\0" * 32),
        excess_blob_gas=U64(0),
        parent_beacon_block_root=Bytes32(b"\0" * 32),
    )
    tx = vm.TransactionEnvironment(
        origin=call.caller,
        gas_price=Uint(0),
        gas=Uint(30_000_000),
        access_list_addresses=set(),
        access_list_storage_keys=set(),
        state=state,
        blob_versioned_hashes=(),
        authorizations=(),
        index_in_block=None,
        tx_hash=None,
    )
    message = vm.Message(
        block_env=block,
        tx_env=tx,
        caller=call.caller,
        target=call.address,
        current_target=call.address,
        gas=Uint(30_000_000),
        value=U256(call.value),
        data=call.data,
        code_address=call.address,
        code=CODE[call.address],
        depth=Uint(0),
        should_transfer_value=True,
        is_static=call.is_static,
        accessed_addresses=set(),
        accessed_storage_keys=set(),
        disable_precompiles=False,
        parent_evm=None,
    )
    return message
