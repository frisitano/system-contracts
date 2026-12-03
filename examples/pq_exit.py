"""Demonstrate the PQ exit specification with a published fixture only.

This example does not implement cryptography. Replace fixture_verifier with
an actual native leanXMSS verifier when evaluating cryptographic validity.
"""

import json
from pathlib import Path

from ethereum.forks.prague.state_tracker import (
    BlockState,
    TransactionState,
    get_account,
    set_account,
)
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum.state_mpt import State
from ethereum_types.numeric import U256, Uint

from system_contracts import SYSTEM_ADDRESS, Call
from system_contracts.drafts.pq_validator_exit import execute_draft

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


def call(sender: Address, data: bytes = b"", value: int = 0) -> bytes:
    """Call the explicit native-style handler over EELS transaction state."""
    result = execute_draft(
        state,
        Call(address, sender, data, U256(value), block_number=U256(1)),
        chain_id=chain_id,
        verify_xmss=fixture_verifier,
    )
    assert result.error is None
    if data and sender != SYSTEM_ADDRESS:
        assert len(result.logs) == 1
        assert result.logs[0].data == bytes(relayer) + payload
    return result.output


fee = int.from_bytes(call(relayer), "big")
print(f"Current request fee: {fee} wei (gas not modeled)")
assert call(relayer, payload + signature, fee) == b""
assert get_account(state, address).balance == fee
assert get_account(state, relayer).balance == 100 - fee
print("Admitted signed exit: signature checked, compact record queued")
record = call(SYSTEM_ADDRESS)
assert record == bytes(relayer) + payload
assert call(SYSTEM_ADDRESS) == b""
print(f"System drain: {len(record)} bytes = relayer20 + index8 + key32")
print("CL registered-key and exit-eligibility checks remain separate")
