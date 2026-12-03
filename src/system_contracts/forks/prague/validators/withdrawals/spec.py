"""EIP-7002: submit execution-layer requests for validator withdrawals.

Reference: https://eips.ethereum.org/EIPS/eip-7002

Public callers pay a request fee and supply a BLS public key plus an amount in
gwei. Amount zero requests a full exit; nonzero requests a partial withdrawal.
The contract records the submitting EL address, but does not establish that it
is the validator's withdrawal authority or that the request is eligible. The
consensus layer checks those conditions after the privileged queue drain.

The paid request fee is distinct from transaction gas and is not the withdrawal
amount. The EL contract retains attached value, including overpayment. Its raw
56-byte wire input has no Solidity function selector.
"""

from dataclasses import dataclass

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes48
from ethereum_types.numeric import U64, U256

from .....packed import PackedRecord
from .....primitives import SYSTEM_ADDRESS, require, word
from .....utils.queue import dequeue, enqueue
from ..fees import finish_block, get_fee

ADDRESS = Address(bytes.fromhex("00000961ef480eb55e80d19ad83579a64c007002"))
MAX_REQUESTS_PER_BLOCK = 16
TARGET_REQUESTS_PER_BLOCK = 2


@dataclass(frozen=True)
class ValidatorWithdrawalRequestInput(PackedRecord):
    """Validated wire fields; byte widths do not establish CL eligibility."""

    public_key: Bytes48
    amount_gwei: U64


@dataclass(frozen=True)
class ValidatorWithdrawalRequest(PackedRecord):
    """Consensus-facing record adds the authenticated EL caller."""

    source_address: Address
    public_key: Bytes48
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
