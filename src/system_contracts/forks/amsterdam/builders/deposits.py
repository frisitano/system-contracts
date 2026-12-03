"""Queue builder deposits.

A public request contains a BLS public key, withdrawal credentials, a
big-endian uint64 amount in gwei and a BLS signature. Payment must cover the
declared amount plus the request fee. A system call returns up to 64 deposits,
converts amounts to little-endian and updates the fee state. Empty public
calldata queries the fee. Consensus processing validates credentials and the
signature when registering a new builder.
"""

from dataclasses import dataclass

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes32, Bytes96
from ethereum_types.numeric import U64, U256

from ....packed import PackedRecord
from ....types import BlsPubkey
from ....utils.fees import finish_block, get_fee
from ....utils.helpers import SYSTEM_ADDRESS, require, word
from ....utils.queue import dequeue, enqueue

ADDRESS = Address(bytes.fromhex("0000bff46984e3725691fa540a8c7589300d8282"))
MAX_REQUESTS_PER_BLOCK = 64
TARGET_REQUESTS_PER_BLOCK = 8
MIN_AMOUNT_GWEI = 10**9
GWEI = 10**9


@dataclass(frozen=True)
class BuilderDepositRequest(PackedRecord):
    """Validated wire fields; byte widths do not establish CL eligibility."""

    public_key: BlsPubkey
    withdrawal_credentials: Bytes32
    amount_gwei: U64
    signature: Bytes96


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)


def dispatch(evm: Evm) -> bytes:
    """Admit raw deposits or drain and convert amounts to little-endian."""
    # System processing drains pending records before updating fee state.
    if evm.message.caller == SYSTEM_ADDRESS:
        records: list[bytes] = dequeue(evm, 6, 64, 184, caller=False)
        finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
        return b"".join(
            BuilderDepositRequest.decode(record, byteorder="big").encode(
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
    request: BuilderDepositRequest = BuilderDepositRequest.decode(
        evm.message.data, byteorder="big"
    )

    # Convert declared gwei stake to wei, then check fee and stake separately.
    amount_gwei: U64 = request.amount_gwei
    paid_wei: U256 = evm.message.value
    stake_wei: U256 = U256(amount_gwei).wrapping_mul(U256(GWEI))
    require(amount_gwei >= U64(MIN_AMOUNT_GWEI), "deposit below minimum")
    require(paid_wei >= fee_wei, "insufficient request fee")
    require(paid_wei - fee_wei >= stake_wei, "stake underpaid")

    # The EL contract verifies neither credentials nor BLS proof-of-possession.
    enqueue(evm, request.encode(byteorder="big"), 6, caller=False)
    return b""
