"""Specify the deployed EIP-8282 builder deposit contract."""

from ethereum.state import Address

from ...context import SYSTEM_ADDRESS, Context, require, word
from .queue import dequeue, enqueue, finish_block, get_fee

ADDRESS = Address(bytes.fromhex("0000bff46984e3725691fa540a8c7589300d8282"))
MAX_REQUESTS_PER_BLOCK = 64
TARGET_REQUESTS_PER_BLOCK = 8
MIN_AMOUNT_GWEI = 10**9
GWEI = 10**9


def execute(ctx: Context) -> bytes:
    """Admit raw deposits or drain and convert amounts to little-endian."""
    if ctx.call.caller == SYSTEM_ADDRESS:
        records = dequeue(ctx, 6, 64, 184, caller=False)
        finish_block(ctx, TARGET_REQUESTS_PER_BLOCK)
        return b"".join(r[:80] + r[80:88][::-1] + r[88:] for r in records)
    fee = get_fee(ctx, TARGET_REQUESTS_PER_BLOCK)
    if not ctx.call.data:
        require(ctx.call.value == 0, "fee query cannot receive value")
        return word(fee)
    require(len(ctx.call.data) == 184, "input must be 184 bytes")
    amount = int.from_bytes(ctx.call.data[80:88], "big")
    require(amount >= MIN_AMOUNT_GWEI, "deposit below minimum")
    require(int(ctx.call.value) >= fee, "insufficient request fee")
    require(int(ctx.call.value) - fee >= amount * GWEI, "stake underpaid")
    # The EL contract verifies neither credentials nor BLS proof-of-possession.
    enqueue(ctx, ctx.call.data, 6, caller=False)
    return b""
