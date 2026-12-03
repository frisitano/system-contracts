"""Queue builder exit requests.

A public request contains the builder's BLS public key and must pay the
request fee. The queue records the caller and key. A system call returns up
to 16 records and updates the fee state. Empty public calldata queries the
fee. Nonempty system calldata inhibits admission; an empty system call clears
inhibition. Consensus processing checks the caller against the builder's
execution address and determines exit eligibility.
"""

from dataclasses import dataclass

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.numeric import U256

from ....packed import PackedRecord
from ....types import BlsPubkey
from ....utils.fees import finish_block, get_fee
from ....utils.helpers import SYSTEM_ADDRESS, require, word
from ....utils.queue import dequeue, enqueue

ADDRESS = Address(bytes.fromhex("000064d678505ad48f8ccb093bc65613800e8282"))
MAX_REQUESTS_PER_BLOCK = 16
TARGET_REQUESTS_PER_BLOCK = 2


@dataclass(frozen=True)
class BuilderExitRequestInput(PackedRecord):
    """Raw public request contains only the builder key."""

    public_key: BlsPubkey


@dataclass(frozen=True)
class BuilderExitRequest(PackedRecord):
    """Consensus output includes the submitting EL address."""

    source_address: Address
    public_key: BlsPubkey


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)


def dispatch(evm: Evm) -> bytes:
    """Record the caller and public key, leaving authorization to the CL."""
    # System processing drains pending records before updating fee state.
    if evm.message.caller == SYSTEM_ADDRESS:
        records: list[bytes] = dequeue(evm, 3, 16, 48, caller=True)
        finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
        return b"".join(
            BuilderExitRequest.decode(record, byteorder="big").encode(
                byteorder="little"
            )
            for record in records
        )

    # Public pricing includes admissions above the current-block target.
    fee_wei = U256(get_fee(evm, TARGET_REQUESTS_PER_BLOCK))
    if not evm.message.data:
        require(evm.message.value == 0, "fee query cannot receive value")
        return word(fee_wei)

    # Decode the raw payload only after distinguishing the empty fee query.
    request: BuilderExitRequestInput = BuilderExitRequestInput.decode(
        evm.message.data, byteorder="big"
    )

    # EL admission records the caller; the CL decides exit authorization.
    paid_wei: U256 = evm.message.value
    require(paid_wei >= fee_wei, "insufficient request fee")

    enqueue(evm, request.encode(byteorder="big"), 3, caller=True)
    return b""
