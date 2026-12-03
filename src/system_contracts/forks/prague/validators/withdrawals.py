"""EIP-7002: submit execution-layer requests for validator withdrawals.

Public callers pay a request fee and supply a BLS public key plus an amount in
gwei. Amount zero requests a full exit; nonzero requests a partial withdrawal.
The contract records the submitting EL address, but does not establish that it
is the validator's withdrawal authority or that the request is eligible. The
consensus layer checks those conditions after the privileged queue drain.

The paid request fee is distinct from transaction gas and is not the withdrawal
amount. The EL contract retains attached value, including overpayment. Its raw
56-byte wire input has no Solidity function selector.
"""

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address

from ....primitives import SYSTEM_ADDRESS, require, word
from .queue import dequeue, enqueue, finish_block, get_fee

ADDRESS = Address(bytes.fromhex("00000961ef480eb55e80d19ad83579a64c007002"))
MAX_REQUESTS_PER_BLOCK = 16
TARGET_REQUESTS_PER_BLOCK = 2


def add_withdrawal_request(evm: Evm) -> bytes:
    """Queue a 48-byte validator key and big-endian uint64 amount."""
    require(len(evm.message.data) == 56, "input must be 56 bytes")
    require(int(evm.message.value) >= get_fee(evm), "insufficient request fee")
    enqueue(evm, evm.message.data, 3)
    return b""


def read_withdrawal_requests(evm: Evm) -> bytes:
    """Drain records, serializing withdrawal amounts little-endian."""
    records = dequeue(evm, 3, MAX_REQUESTS_PER_BLOCK, 56)
    # Admission/storage use BE amount; consensus request encoding uses LE.
    output = b"".join(r[:68] + r[68:76][::-1] for r in records)
    finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
    return output


def dispatch(evm: Evm) -> bytes:
    """Select system processing, fee query or request admission."""
    if evm.message.caller == SYSTEM_ADDRESS:
        return read_withdrawal_requests(evm)
    if not evm.message.data:
        require(evm.message.value == 0, "fee query cannot receive value")
        return word(get_fee(evm))
    return add_withdrawal_request(evm)


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)
