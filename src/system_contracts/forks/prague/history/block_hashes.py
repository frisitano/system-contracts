"""Store and retrieve recent execution block hashes.

A system call stores the supplied parent hash at the previous block number's
position in an 8191-entry ring buffer. A public call supplies a 32-byte block
number and returns its stored hash. Current, future and older block numbers
are rejected. An eligible but unwritten storage position returns zero.
"""

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U256

from ....utils.helpers import (
    SYSTEM_ADDRESS,
    calldata_word,
    read_storage,
    require,
    word,
    write_storage,
)

ADDRESS = Address(bytes.fromhex("0000f90827f1c53a10cb7a02335b175320002935"))
HISTORY_SERVE_WINDOW = 8191


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)


def dispatch(evm: Evm) -> bytes:
    """Select the privileged writer or public reader by caller."""
    if evm.message.caller == SYSTEM_ADDRESS:
        return set_block_hash(evm)
    return get_block_hash(evm)


def get_block_hash(evm: Evm) -> bytes:
    """Return a retained historical hash, rejecting current/future blocks."""
    require(len(evm.message.data) == 32, "input must be 32 bytes")
    number = U256(calldata_word(evm.message.data))
    current = U256(evm.message.block_env.number)
    require(number < current, "current or future block")
    require(current - number <= U256(HISTORY_SERVE_WINDOW), "outside history")

    # Range validation precedes ring lookup; unpopulated slots still read zero.
    index: U256 = number % U256(HISTORY_SERVE_WINDOW)
    block_hash = Bytes32(word(read_storage(evm, index)))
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
