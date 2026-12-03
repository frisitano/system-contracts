"""EIP-2935: retain execution-layer block hashes in authenticated storage.

Reference: https://eips.ethereum.org/EIPS/eip-2935

The privileged writer stores the parent execution hash at the previous block
number's ring position. Public reads accept only the preceding 8,191 blocks,
excluding the executing block and future blocks. This is an EL hash service,
not the beacon-root contract and not an implementation of the BLOCKHASH opcode.

A slot that has not yet been populated reads as zero through EELS storage;
the range check alone does not prove a pre-activation hash was populated.
"""

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U256

from .....primitives import (
    SYSTEM_ADDRESS,
    calldata_word,
    read_storage,
    require,
    word,
    write_storage,
)

ADDRESS = Address(bytes.fromhex("0000f90827f1c53a10cb7a02335b175320002935"))
HISTORY_SERVE_WINDOW = 8191


def get_block_hash(evm: Evm) -> bytes:
    """Return a retained historical hash, rejecting current/future blocks."""
    require(len(evm.message.data) == 32, "input must be 32 bytes")
    number: U256 = U256(calldata_word(evm.message.data))
    current: U256 = U256(evm.message.block_env.number)
    require(number < current, "current or future block")
    require(current - number <= U256(HISTORY_SERVE_WINDOW), "outside history")

    # Range validation precedes ring lookup; unpopulated slots still read zero.
    index: U256 = number % U256(HISTORY_SERVE_WINDOW)
    block_hash: Bytes32 = Bytes32(word(read_storage(evm, index)))
    return block_hash


def set_block_hash(evm: Evm) -> bytes:
    """Write the parent hash at the previous block number's ring index."""
    # The system supplies the parent hash, not the executing block's hash.
    previous: U256 = U256(evm.message.block_env.number).wrapping_sub(U256(1))
    write_storage(
        evm,
        previous % U256(HISTORY_SERVE_WINDOW),
        calldata_word(evm.message.data),
    )
    return b""


def dispatch(evm: Evm) -> bytes:
    """Select the privileged writer or public reader by caller."""
    if evm.message.caller == SYSTEM_ADDRESS:
        return set_block_hash(evm)
    return get_block_hash(evm)


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)
