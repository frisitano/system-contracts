"""Specify EIP-7251 execution-triggered consolidation requests."""

from ethereum.state import Address

from ...context import SYSTEM_ADDRESS, Context, require, word
from .queue import dequeue, enqueue, finish_block, get_fee

ADDRESS = Address(bytes.fromhex("0000bbddc7ce488642fb579f8b00f3a590007251"))
MAX_REQUESTS_PER_BLOCK = 2
TARGET_REQUESTS_PER_BLOCK = 1


def add_consolidation_request(ctx: Context) -> bytes:
    """Queue the caller and two 48-byte validator public keys."""
    require(len(ctx.call.data) == 96, "input must be 96 bytes")
    require(int(ctx.call.value) >= get_fee(ctx), "insufficient request fee")
    enqueue(ctx, ctx.call.data, 4)
    return b""


def process_consolidation_requests(ctx: Context) -> bytes:
    """Drain a bounded FIFO batch and update the fee state."""
    records = dequeue(ctx, 4, MAX_REQUESTS_PER_BLOCK, 96)
    finish_block(ctx, TARGET_REQUESTS_PER_BLOCK)
    return b"".join(records)


def execute(ctx: Context) -> bytes:
    """Select system processing, fee query or request admission."""
    if ctx.call.caller == SYSTEM_ADDRESS:
        return process_consolidation_requests(ctx)
    if not ctx.call.data:
        require(ctx.call.value == 0, "fee query cannot receive value")
        return word(get_fee(ctx))
    return add_consolidation_request(ctx)
