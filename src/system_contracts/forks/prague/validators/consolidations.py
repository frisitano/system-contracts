"""EIP-7251: queue validator consolidation requests from EL callers.

The raw input names source and target BLS public keys. The queue also records
the submitting EL address for subsequent CL authorization. The CL determines
whether this requests an eligible consolidation or a same-key switch to
compounding credentials; EL admission is not proof of either outcome.

The request fee is separate from transaction gas. No validator balance is moved
by this contract: it stores a request that later consensus processing may act
on.
"""

from typing import NamedTuple

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes48
from ethereum_types.numeric import U256

from ....primitives import SYSTEM_ADDRESS, require, word
from .queue import dequeue, enqueue, finish_block, get_fee

ADDRESS = Address(bytes.fromhex("0000bbddc7ce488642fb579f8b00f3a590007251"))
MAX_REQUESTS_PER_BLOCK = 2
TARGET_REQUESTS_PER_BLOCK = 1


class ConsolidationRequest(NamedTuple):
    """Validated wire fields; byte widths do not establish CL eligibility."""

    source_public_key: Bytes48
    target_public_key: Bytes48


def decode_request(data: bytes) -> ConsolidationRequest:
    """Check the packed input length before constructing EELS field types."""
    require(len(data) == 96, "input must be 96 bytes")
    return ConsolidationRequest(
        Bytes48(data[:48]),
        Bytes48(data[48:]),
    )


def add_consolidation_request(evm: Evm) -> bytes:
    """Queue the caller and two 48-byte validator public keys."""
    request: ConsolidationRequest = decode_request(evm.message.data)
    fee_wei: U256 = U256(get_fee(evm))
    paid_wei: U256 = evm.message.value
    require(paid_wei >= fee_wei, "insufficient request fee")
    payload: bytes = bytes(request.source_public_key) + bytes(
        request.target_public_key
    )
    enqueue(evm, payload, 4)
    return b""


def process_consolidation_requests(evm: Evm) -> bytes:
    """Drain a bounded FIFO batch and update the fee state."""
    records: list[bytes] = dequeue(evm, 4, MAX_REQUESTS_PER_BLOCK, 96)
    finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
    return b"".join(records)


def dispatch(evm: Evm) -> bytes:
    """Select system processing, fee query or request admission."""
    if evm.message.caller == SYSTEM_ADDRESS:
        return process_consolidation_requests(evm)
    if not evm.message.data:
        require(evm.message.value == 0, "fee query cannot receive value")
        fee_wei: U256 = U256(get_fee(evm))
        return word(int(fee_wei))
    return add_consolidation_request(evm)


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)
