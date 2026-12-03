"""Specify the deployed EIP-8282 builder exit contract."""

from ethereum.state import Address

from ...context import SYSTEM_ADDRESS, Context, require, word
from .queue import dequeue, enqueue, finish_block, get_fee

ADDRESS = Address(bytes.fromhex("000064d678505ad48f8ccb093bc65613800e8282"))
MAX_REQUESTS_PER_BLOCK = 16
TARGET_REQUESTS_PER_BLOCK = 2


def execute(ctx: Context) -> bytes:
    """Record the caller and public key, leaving authorization to the CL."""
    if ctx.call.caller == SYSTEM_ADDRESS:
        records = dequeue(ctx, 3, 16, 48, caller=True)
        finish_block(ctx, TARGET_REQUESTS_PER_BLOCK)
        return b"".join(records)
    fee = get_fee(ctx, TARGET_REQUESTS_PER_BLOCK)
    if not ctx.call.data:
        require(ctx.call.value == 0, "fee query cannot receive value")
        return word(fee)
    require(len(ctx.call.data) == 48, "input must be 48 bytes")
    require(int(ctx.call.value) >= fee, "insufficient request fee")
    enqueue(ctx, ctx.call.data, 3, caller=True)
    return b""
