"""Specify EIP-4788 beacon-root storage and lookup."""

from ethereum.state import Address

from ...context import SYSTEM_ADDRESS, Context, calldata_word, require, word

ADDRESS = Address(bytes.fromhex("000f3df6d732807ef1319fb7b8bb8522d0beac02"))
HISTORY_BUFFER_LENGTH = 8191


def get_beacon_root(ctx: Context) -> bytes:
    """Return the root for an exactly matching nonzero timestamp."""
    require(len(ctx.call.data) == 32, "input must be 32 bytes")
    timestamp = calldata_word(ctx.call.data)
    require(timestamp != 0, "zero timestamp")
    index = timestamp % HISTORY_BUFFER_LENGTH
    require(ctx.sload(index) == timestamp, "timestamp not retained")
    return word(ctx.sload(index + HISTORY_BUFFER_LENGTH))


def set_beacon_root(ctx: Context) -> bytes:
    """Write the parent root, using the current block timestamp."""
    index = int(ctx.call.timestamp) % HISTORY_BUFFER_LENGTH
    ctx.sstore(index, int(ctx.call.timestamp))
    ctx.sstore(index + HISTORY_BUFFER_LENGTH, calldata_word(ctx.call.data))
    return b""


def execute(ctx: Context) -> bytes:
    """Select the privileged writer or public reader by caller."""
    if ctx.call.caller == SYSTEM_ADDRESS:
        return set_beacon_root(ctx)
    return get_beacon_root(ctx)
