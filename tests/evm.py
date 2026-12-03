"""Execute the pinned canonical bytecode through the actual EELS EVM."""

from ethereum.forks.prague import vm
from ethereum.forks.prague.state_tracker import TransactionState
from ethereum.forks.prague.vm.interpreter import process_message_call
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256, Uint

from system_contracts import Call

from .conftest import CODE, USER


def run_bytecode(state: TransactionState, call: Call):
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
    return process_message_call(message)
