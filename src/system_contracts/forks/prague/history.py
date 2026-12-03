"""Specify EIP-2935 historical execution block hashes."""

from ethereum.state import Address

from ...context import SYSTEM_ADDRESS, Context, calldata_word, require, word

ADDRESS = Address(bytes.fromhex("0000f90827f1c53a10cb7a02335b175320002935"))
HISTORY_SERVE_WINDOW = 8191


def get_block_hash(ctx: Context) -> bytes:
    """Return a retained historical hash, rejecting current/future blocks."""
    require(len(ctx.call.data) == 32, "input must be 32 bytes")
    number = calldata_word(ctx.call.data)
    current = int(ctx.call.block_number)
    require(number < current, "current or future block")
    require(current - number <= HISTORY_SERVE_WINDOW, "outside history")
    return word(ctx.sload(number % HISTORY_SERVE_WINDOW))


def set_block_hash(ctx: Context) -> bytes:
    """Write the parent hash at the previous block number's ring index."""
    previous = (int(ctx.call.block_number) - 1) % (2**256)
    ctx.sstore(previous % HISTORY_SERVE_WINDOW, calldata_word(ctx.call.data))
    return b""


def execute(ctx: Context) -> bytes:
    """Select the privileged writer or public reader by caller."""
    if ctx.call.caller == SYSTEM_ADDRESS:
        return set_block_hash(ctx)
    return get_block_hash(ctx)
