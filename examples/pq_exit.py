"""Demonstrate the PQ exit specification with a published fixture only.

This example does not implement cryptography. Replace fixture_verifier with
an actual native leanXMSS verifier when evaluating cryptographic validity.
"""

import json
from functools import partial
from pathlib import Path

from ethereum.forks.prague import vm
from ethereum.forks.prague.state_tracker import (
    BlockState,
    TransactionState,
    get_account,
    set_account,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum.state_mpt import State
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256, Uint

from system_contracts import Fork
from system_contracts.drafts.pq_validator_exit import execute
from system_contracts.eels import Contract, installed
from system_contracts.primitives import SYSTEM_ADDRESS

vectors = json.loads(
    (
        Path(__file__).resolve().parents[1]
        / "tests/fixtures/pq_exit_vectors.json"
    ).read_text()
)
vector = vectors["exits"][0]
chain_id = U256(vectors["chainId"])
public_key = bytes.fromhex(vector["xmssPubkey"].removeprefix("0x"))
signature = bytes.fromhex(vector["signature"].removeprefix("0x"))
digest = bytes.fromhex(vector["message"].removeprefix("0x"))
payload = vector["validatorIndex"].to_bytes(8, "big") + public_key


def fixture_verifier(key: bytes, message: bytes, proof: bytes) -> bool:
    """Recognize exactly this tuple; NOT cryptographic verification."""
    return (key, message, proof) == (public_key, digest, signature)


# Test address only: no deployment or protocol allocation is asserted.
address = Address(b"\xba" * 20)
relayer = Address(b"\x12" * 20)
state = TransactionState(BlockState(State()))
set_account(state, address, Account(Uint(1), U256(0), EMPTY_CODE_HASH))
set_account(state, relayer, Account(Uint(1), U256(100), EMPTY_CODE_HASH))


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
handler = partial(execute, verify_xmss=fixture_verifier)


def call(sender: Address, data: bytes = b"", value: int = 0) -> bytes:
    """Pass an actual EELS Message through its message-call interpreter."""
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
        code=b"",
        depth=Uint(0),
        should_transfer_value=True,
        is_static=False,
        accessed_addresses=set(),
        accessed_storage_keys=set(),
        disable_precompiles=False,
        parent_evm=None,
    )
    with installed(
        Fork.PRAGUE, {address: Contract(handler, b"")}, verify=False
    ):
        result = interpreter.process_message_call(message)
    assert result.error is None
    if data and sender != SYSTEM_ADDRESS:
        assert len(result.logs) == 1
        assert result.logs[0].data == bytes(relayer) + payload
    return result.return_data


fee = int.from_bytes(call(relayer), "big")
print(f"Current request fee: {fee} wei (gas not modeled)")
assert call(relayer, payload + signature, fee) == b""
assert get_account(state, address).balance == fee
assert get_account(state, relayer).balance == 100 - fee
print("Admitted fixture exit: exact tuple matched, compact record queued")
record = call(SYSTEM_ADDRESS)
assert record == bytes(relayer) + payload
assert call(SYSTEM_ADDRESS) == b""
print(f"System drain: {len(record)} bytes = relayer20 + index8 + key32")
print("CL registered-key and exit-eligibility checks remain separate")
