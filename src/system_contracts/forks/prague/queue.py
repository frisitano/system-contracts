"""Specify the queue mechanics shared by Prague request contracts."""

from ...context import WORD_MODULUS, Context, require, word

EXCESS_SLOT = 0
COUNT_SLOT = 1
HEAD_SLOT = 2
TAIL_SLOT = 3
QUEUE_OFFSET = 4
INHIBITOR = WORD_MODULUS - 1
FEE_UPDATE_FRACTION = 17


def fake_exponential(numerator: int) -> int:
    """Compute the contract fee with the bytecode's word arithmetic."""
    accumulator = FEE_UPDATE_FRACTION
    output = 0
    index = 1
    while accumulator:
        output = (output + accumulator) % WORD_MODULUS
        denominator = (FEE_UPDATE_FRACTION * index) % WORD_MODULUS
        product = (accumulator * numerator) % WORD_MODULUS
        accumulator = product // denominator if denominator else 0
        index = (index + 1) % WORD_MODULUS
    return output // FEE_UPDATE_FRACTION


def get_fee(ctx: Context) -> int:
    """Return the current fee or reject an inhibited request queue."""
    excess = ctx.sload(EXCESS_SLOT)
    require(excess != INHIBITOR, "queue inhibited")
    return fake_exponential(excess)


def enqueue(ctx: Context, payload: bytes, slots_per_request: int) -> None:
    """Append the caller and raw payload to consecutive storage slots."""
    tail = ctx.sload(TAIL_SLOT)
    slot = QUEUE_OFFSET + tail * slots_per_request
    ctx.sstore(COUNT_SLOT, ctx.sload(COUNT_SLOT) + 1)
    ctx.sstore(slot, int.from_bytes(ctx.call.caller, "big"))
    for offset in range(slots_per_request - 1):
        chunk = payload[offset * 32 : (offset + 1) * 32]
        ctx.sstore(slot + 1 + offset, int.from_bytes(chunk.ljust(32, b"\0")))
    ctx.sstore(TAIL_SLOT, tail + 1)
    ctx.log(bytes(ctx.call.caller) + payload)


def dequeue(
    ctx: Context, slots_per_request: int, maximum: int, payload_size: int
) -> list[bytes]:
    """Drain a bounded FIFO batch, preserving stale slots as bytecode does."""
    head = ctx.sload(HEAD_SLOT)
    tail = ctx.sload(TAIL_SLOT)
    count = min((tail - head) % WORD_MODULUS, maximum)
    records = []
    for index in range(count):
        slot = QUEUE_OFFSET + (head + index) * slots_per_request
        caller = word(ctx.sload(slot))[-20:]
        payload = b"".join(
            word(ctx.sload(slot + offset))
            for offset in range(1, slots_per_request)
        )[:payload_size]
        records.append(caller + payload)
    new_head = (head + count) % WORD_MODULUS
    if new_head == tail:
        ctx.sstore(HEAD_SLOT, 0)
        ctx.sstore(TAIL_SLOT, 0)
    else:
        ctx.sstore(HEAD_SLOT, new_head)
    return records


def finish_block(ctx: Context, target: int) -> None:
    """Update excess and reset count after the system drain."""
    excess = ctx.sload(EXCESS_SLOT)
    if excess == INHIBITOR:
        excess = 0
    total = (excess + ctx.sload(COUNT_SLOT)) % WORD_MODULUS
    ctx.sstore(EXCESS_SLOT, max(0, total - target))
    ctx.sstore(COUNT_SLOT, 0)
