"""EIP-8282: queue builder exits with the submitting EL address.

A public request contains a 48-byte builder BLS key. The contract charges an
admission fee and records caller20 ++ key48; the CL decides whether that caller
is authorized and whether the builder can exit. No BLS verification occurs
here.

The recorded deployed account begins inhibited until a privileged call enables
admission. Deployment does not imply active mainnet system-hook routing; this
module remains an explicitly selected reference.
"""

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes48
from ethereum_types.numeric import U256

from ....primitives import SYSTEM_ADDRESS, require, word
from .queue import dequeue, enqueue, finish_block, get_fee

ADDRESS = Address(bytes.fromhex("000064d678505ad48f8ccb093bc65613800e8282"))
MAX_REQUESTS_PER_BLOCK = 16
TARGET_REQUESTS_PER_BLOCK = 2


def dispatch(evm: Evm) -> bytes:
    """Record the caller and public key, leaving authorization to the CL."""
    if evm.message.caller == SYSTEM_ADDRESS:
        records: list[bytes] = dequeue(evm, 3, 16, 48, caller=True)
        finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
        return b"".join(records)
    fee_wei: U256 = U256(get_fee(evm, TARGET_REQUESTS_PER_BLOCK))
    if not evm.message.data:
        require(evm.message.value == 0, "fee query cannot receive value")
        return word(int(fee_wei))
    require(len(evm.message.data) == 48, "input must be 48 bytes")
    public_key: Bytes48 = Bytes48(evm.message.data)
    paid_wei: U256 = evm.message.value
    require(paid_wei >= fee_wei, "insufficient request fee")
    enqueue(evm, public_key, 3, caller=True)
    return b""


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)
