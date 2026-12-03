"""EIP-7251: queue validator consolidation requests from EL callers.

Reference: https://eips.ethereum.org/EIPS/eip-7251

The raw input names source and target BLS public keys. The queue also records
the submitting EL address for subsequent CL authorization. The CL determines
whether this requests an eligible consolidation or a same-key switch to
compounding credentials; EL admission is not proof of either outcome.

The request fee is separate from transaction gas. No validator balance is moved
by this contract: it stores a request that later consensus processing may act
on.
"""

from dataclasses import dataclass

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes48
from ethereum_types.numeric import U256

from .....packed import PackedRecord
from .....primitives import SYSTEM_ADDRESS, require, word
from .....utils.queue import dequeue, enqueue
from ..fees import finish_block, get_fee

ADDRESS = Address(bytes.fromhex("0000bbddc7ce488642fb579f8b00f3a590007251"))
MAX_REQUESTS_PER_BLOCK = 2
TARGET_REQUESTS_PER_BLOCK = 1


@dataclass(frozen=True)
class ValidatorConsolidationRequestInput(PackedRecord):
    """Validated wire fields; byte widths do not establish CL eligibility."""

    source_public_key: Bytes48
    target_public_key: Bytes48


@dataclass(frozen=True)
class ValidatorConsolidationRequest(PackedRecord):
    """Consensus-facing keys prefixed with the submitting EL address."""

    source_address: Address
    source_public_key: Bytes48
    target_public_key: Bytes48


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)


def dispatch(evm: Evm) -> bytes:
    """Select system processing, fee query or request admission."""
    # Privileged processing takes precedence over public calldata dispatch.
    if evm.message.caller == SYSTEM_ADDRESS:
        return process_consolidation_requests(evm)

    # Empty public input is a read-only fee query, never a request.
    if not evm.message.data:
        require(evm.message.value == 0, "fee query cannot receive value")
        fee_wei = U256(get_fee(evm))
        return word(fee_wei)

    # Nonempty public input follows the contract-specific admission rules.
    return add_consolidation_request(evm)


def add_consolidation_request(evm: Evm) -> bytes:
    """Queue the caller and two 48-byte validator public keys."""
    # Decode the exact raw request before checking its admission payment.
    request: ValidatorConsolidationRequestInput = (
        ValidatorConsolidationRequestInput.decode(
            evm.message.data, byteorder="big"
        )
    )

    # Request fees are retained ETH, separate from transaction gas.
    fee_wei = U256(get_fee(evm))
    paid_wei: U256 = evm.message.value
    require(paid_wei >= fee_wei, "insufficient request fee")

    # Persist the request and caller; CL authorization happens after draining.
    payload: bytes = request.encode(byteorder="big")
    enqueue(evm, payload, 4)
    return b""


def process_consolidation_requests(evm: Evm) -> bytes:
    """Drain a bounded FIFO batch and update the fee state."""
    records: list[bytes] = dequeue(evm, 4, MAX_REQUESTS_PER_BLOCK, 96)

    # Price the block's admissions and reset its count after the FIFO drain.
    finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
    return b"".join(
        ValidatorConsolidationRequest.decode(record, byteorder="big").encode(
            byteorder="little"
        )
        for record in records
    )
