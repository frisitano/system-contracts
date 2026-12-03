"""Queue and drain a withdrawal through actual EELS message processing."""

from ethereum.forks.prague import vm
from ethereum.forks.prague.state_tracker import (
    BlockState,
    TransactionState,
    set_account,
    set_code,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum.state_mpt import State
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256, Uint

from system_contracts import SYSTEM_ADDRESS, Fork
from system_contracts._eels_code import CODE
from system_contracts.eels import installed
from system_contracts.forks.prague.withdrawals import ADDRESS

address = ADDRESS
relayer = Address(b"\x12" * 20)
chain_id = U256(1)
state = TransactionState(BlockState(State()))
for account in (address, relayer):
    set_account(state, account, Account(Uint(1), U256(100), EMPTY_CODE_HASH))
set_code(state, address, CODE["withdrawals"])

block = vm.BlockEnvironment(
    chain_id=U64(chain_id),
    state=state.parent,
    block_gas_limit=Uint(60_000_000),
    block_hashes=[],
    coinbase=relayer,
    number=Uint(1),
    base_fee_per_gas=Uint(0),
    time=U256(0),
    prev_randao=Bytes32(bytes(32)),
    excess_blob_gas=U64(0),
    parent_beacon_block_root=Bytes32(bytes(32)),
)
transaction = vm.TransactionEnvironment(
    origin=relayer,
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


def call(sender: Address, data: bytes = b"", value: int = 0) -> bytes:
    message = vm.Message(
        block_env=block,
        tx_env=transaction,
        caller=sender,
        target=address,
        current_target=address,
        gas=Uint(30_000_000),
        value=U256(value),
        data=data,
        code_address=address,
        code=CODE["withdrawals"],
        depth=Uint(0),
        should_transfer_value=True,
        is_static=False,
        accessed_addresses=set(),
        accessed_storage_keys=set(),
        disable_precompiles=False,
        parent_evm=None,
    )
    with installed(Fork.PRAGUE):
        result = interpreter.process_message_call(message)
    assert result.error is None
    return result.return_data


payload = b"\xab" * 48 + (32_000_000_000).to_bytes(8, "big")
assert call(relayer, payload, 1) == b""
record = call(SYSTEM_ADDRESS)
assert len(record) == 76
print(record.hex())
