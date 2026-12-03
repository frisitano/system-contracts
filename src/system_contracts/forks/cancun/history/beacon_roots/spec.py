"""EIP-4788: expose parent beacon-block roots to EVM callers.

Reference: https://eips.ethereum.org/EIPS/eip-4788

A privileged block-processing call records the parent beacon root under the
current execution timestamp. Public calls supply that timestamp, not a slot or
block number. Two parallel rings retain timestamps and roots; the timestamp
check prevents returning a newer root that reused the same ring position.

Cancun introduced this contract. Later registries reuse this definition.
Prague EELS imports supply the shared reference frame/state types, not an
assertion that Cancun executes with Prague's complete opcode rules.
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

ADDRESS = Address(bytes.fromhex("000f3df6d732807ef1319fb7b8bb8522d0beac02"))
HISTORY_BUFFER_LENGTH = 8191


def get_beacon_root(evm: Evm) -> bytes:
    """Return the root for an exactly matching nonzero timestamp."""
    require(len(evm.message.data) == 32, "input must be 32 bytes")
    timestamp: U256 = U256(calldata_word(evm.message.data))
    require(timestamp != U256(0), "zero timestamp")

    # Ring positions are reused, so the saved timestamp authenticates the slot.
    index: U256 = timestamp % U256(HISTORY_BUFFER_LENGTH)
    # Reject a collision after the finite ring wraps, not just a missing root.
    require(read_storage(evm, index) == timestamp, "timestamp not retained")

    # The second ring holds the root paired with this exact timestamp.
    root: Bytes32 = Bytes32(
        word(read_storage(evm, index + U256(HISTORY_BUFFER_LENGTH)))
    )
    return root


def set_beacon_root(evm: Evm) -> bytes:
    """Write the parent root, using the current block timestamp."""
    timestamp: U256 = evm.message.block_env.time
    index: U256 = timestamp % U256(HISTORY_BUFFER_LENGTH)

    # Update both halves of the ring entry in the same EELS journal.
    write_storage(evm, index, timestamp)
    write_storage(
        evm,
        index + U256(HISTORY_BUFFER_LENGTH),
        calldata_word(evm.message.data),
    )
    return b""


def dispatch(evm: Evm) -> bytes:
    """Select the privileged writer or public reader by caller."""
    if evm.message.caller == SYSTEM_ADDRESS:
        return set_beacon_root(evm)
    return get_beacon_root(evm)


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)
