"""Specify EIP-7002 execution-triggered withdrawal requests."""

from ethereum.state import Address

from ...context import SYSTEM_ADDRESS, Context, require, word
from .queue import dequeue, enqueue, finish_block, get_fee

ADDRESS = Address(bytes.fromhex("00000961ef480eb55e80d19ad83579a64c007002"))
MAX_REQUESTS_PER_BLOCK = 16
TARGET_REQUESTS_PER_BLOCK = 2


def add_withdrawal_request(ctx: Context) -> bytes:
    """Queue a 48-byte validator key and big-endian uint64 amount."""
    require(len(ctx.call.data) == 56, "input must be 56 bytes")
    require(int(ctx.call.value) >= get_fee(ctx), "insufficient request fee")
    enqueue(ctx, ctx.call.data, 3)
    return b""


def read_withdrawal_requests(ctx: Context) -> bytes:
    """Drain records, serializing withdrawal amounts little-endian."""
    records = dequeue(ctx, 3, MAX_REQUESTS_PER_BLOCK, 56)
    output = b"".join(r[:68] + r[68:76][::-1] for r in records)
    finish_block(ctx, TARGET_REQUESTS_PER_BLOCK)
    return output


def execute(ctx: Context) -> bytes:
    """Select system processing, fee query or request admission."""
    if ctx.call.caller == SYSTEM_ADDRESS:
        return read_withdrawal_requests(ctx)
    if not ctx.call.data:
        require(ctx.call.value == 0, "fee query cannot receive value")
        return word(get_fee(ctx))
    return add_withdrawal_request(ctx)
