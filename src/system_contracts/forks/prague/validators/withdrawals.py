"""Queue validator withdrawal requests.

A public request contains a BLS public key and a big-endian uint64 amount in
gwei. Amount zero requests a full exit; a nonzero amount requests a partial
withdrawal. Payment must cover the request fee. The queue records the caller,
key and amount. A system call returns up to 16 records with little-endian
amounts and updates the fee state. Empty public calldata queries the fee.
Consensus processing checks withdrawal authority and request eligibility.
"""

from dataclasses import dataclass

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.numeric import U64, U256

from ....packed import PackedRecord
from ....types import BlsPubkey
from ....utils.helpers import SYSTEM_ADDRESS, require, word
from ....utils.queue import dequeue, enqueue
from .fees import finish_block, get_fee

ADDRESS = Address(bytes.fromhex("00000961ef480eb55e80d19ad83579a64c007002"))
MAX_REQUESTS_PER_BLOCK = 16
TARGET_REQUESTS_PER_BLOCK = 2


@dataclass(frozen=True)
class ValidatorWithdrawalRequestInput(PackedRecord):
    """Validated wire fields; byte widths do not establish CL eligibility."""

    public_key: BlsPubkey
    amount_gwei: U64


@dataclass(frozen=True)
class ValidatorWithdrawalRequest(PackedRecord):
    """Consensus-facing record adds the authenticated EL caller."""

    source_address: Address
    public_key: BlsPubkey
    amount_gwei: U64


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)


def dispatch(evm: Evm) -> bytes:
    """Select system processing, fee query or request admission."""
    # Privileged processing takes precedence over public calldata dispatch.
    if evm.message.caller == SYSTEM_ADDRESS:
        return read_withdrawal_requests(evm)

    # Empty public input is a read-only fee query, never a request.
    if not evm.message.data:
        require(evm.message.value == 0, "fee query cannot receive value")
        fee_wei = U256(get_fee(evm))
        return word(fee_wei)

    # Nonempty public input follows the contract-specific admission rules.
    return add_withdrawal_request(evm)


def add_withdrawal_request(evm: Evm) -> bytes:
    """Queue a 48-byte validator key and big-endian uint64 amount."""
    # Decode the exact raw request before checking its admission payment.
    request: ValidatorWithdrawalRequestInput = (
        ValidatorWithdrawalRequestInput.decode(
            evm.message.data, byteorder="big"
        )
    )

    # Request fees are retained ETH, separate from transaction gas.
    fee_wei = U256(get_fee(evm))
    paid_wei: U256 = evm.message.value
    require(paid_wei >= fee_wei, "insufficient request fee")

    # Persist the request and caller; CL authorization happens after draining.
    payload: bytes = request.encode(byteorder="big")
    enqueue(evm, payload, 3)
    return b""


def read_withdrawal_requests(evm: Evm) -> bytes:
    """Drain records, serializing withdrawal amounts little-endian."""
    records: list[bytes] = dequeue(evm, 3, MAX_REQUESTS_PER_BLOCK, 56)
    # Admission/storage use BE amount; consensus request encoding uses LE.
    output: bytes = b"".join(
        ValidatorWithdrawalRequest.decode(record, byteorder="big").encode(
            byteorder="little"
        )
        for record in records
    )

    # Price the block's admissions and reset its count after the FIFO drain.
    finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
    return output
