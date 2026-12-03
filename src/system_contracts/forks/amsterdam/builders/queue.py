"""Queue mechanics shared by EIP-8282 builder contract references.

Slots 0/1 hold excess demand and current-block admissions; 2/3 hold head/tail.
Fixed-stride records start at 4. Builder deposit records contain only payload;
exit records additionally prefix the EL caller. Drained storage is retained.

Unlike the original Prague queues, fees include current-block admissions above
target. Privileged nonempty input inhibits new public requests while still
draining old ones; empty input re-enables an inhibited queue. Inhibition is not
an account-code replacement and does not discard pending records.
Integer intermediates remain Python int with explicit modulo-2**256 steps;
changing them to checked U256 operators would alter overflow behavior. Wire
records use EELS fixed-width field types in the consuming contract modules.
"""

from ethereum.forks.prague.vm import Evm

from ....primitives import (
    WORD_MODULUS,
    emit_log,
    read_storage,
    require,
    word,
    write_storage,
)

EXCESS_SLOT = 0
COUNT_SLOT = 1
HEAD_SLOT = 2
TAIL_SLOT = 3
QUEUE_OFFSET = 4
INHIBITOR = WORD_MODULUS - 1
FEE_UPDATE_FRACTION = 17


def fake_exponential(numerator: int) -> int:
    """Compute the contract fee with the bytecode's word arithmetic."""
    accumulator: int = FEE_UPDATE_FRACTION
    output: int = 0
    index: int = 1
    while accumulator:
        output = (output + accumulator) % WORD_MODULUS
        denominator: int = (FEE_UPDATE_FRACTION * index) % WORD_MODULUS
        product: int = (accumulator * numerator) % WORD_MODULUS
        accumulator = product // denominator if denominator else 0
        index = (index + 1) % WORD_MODULUS
    return output // FEE_UPDATE_FRACTION


def get_fee(evm: Evm, target: int) -> int:
    """Return the current fee or reject an inhibited request queue."""
    excess: int = read_storage(evm, EXCESS_SLOT)
    require(excess != INHIBITOR, "queue inhibited")
    count: int = read_storage(evm, COUNT_SLOT)
    effective: int = (excess + max(0, count - target)) % WORD_MODULUS
    return fake_exponential(effective)


def enqueue(
    evm: Evm, payload: bytes, slots_per_request: int, *, caller: bool
) -> None:
    """Append raw payload and, for exits, the caller to consecutive slots."""
    tail: int = read_storage(evm, TAIL_SLOT)
    slot: int = QUEUE_OFFSET + tail * slots_per_request
    write_storage(evm, COUNT_SLOT, read_storage(evm, COUNT_SLOT) + 1)
    if caller:
        write_storage(evm, slot, int.from_bytes(evm.message.caller, "big"))
    start = 1 if caller else 0
    for offset in range(slots_per_request - start):
        chunk: bytes = payload[offset * 32 : (offset + 1) * 32]
        write_storage(
            evm, slot + start + offset, int.from_bytes(chunk.ljust(32, b"\0"))
        )
    write_storage(evm, TAIL_SLOT, tail + 1)
    emit_log(evm, (bytes(evm.message.caller) if caller else b"") + payload)


def dequeue(
    evm: Evm,
    slots_per_request: int,
    maximum: int,
    payload_size: int,
    *,
    caller: bool,
) -> list[bytes]:
    """Drain a bounded FIFO batch, preserving stale slots as bytecode does."""
    head: int = read_storage(evm, HEAD_SLOT)
    tail: int = read_storage(evm, TAIL_SLOT)
    count: int = min((tail - head) % WORD_MODULUS, maximum)
    records: list[bytes] = []
    for index in range(count):
        slot: int = QUEUE_OFFSET + (head + index) * slots_per_request
        source: bytes = word(read_storage(evm, slot))[-20:] if caller else b""
        start = 1 if caller else 0
        payload: bytes = b"".join(
            word(read_storage(evm, slot + offset))
            for offset in range(start, slots_per_request)
        )[:payload_size]
        records.append(source + payload)
    new_head: int = (head + count) % WORD_MODULUS
    if new_head == tail:
        write_storage(evm, HEAD_SLOT, 0)
        write_storage(evm, TAIL_SLOT, 0)
    else:
        write_storage(evm, HEAD_SLOT, new_head)
    return records


def finish_block(evm: Evm, target: int) -> None:
    """Update excess and reset count after the system drain."""
    excess: int = read_storage(evm, EXCESS_SLOT)
    # Nonempty system input closes admission without losing the FIFO backlog.
    if evm.message.data:
        updated: int = INHIBITOR
    elif excess == INHIBITOR:
        updated = 0
    else:
        total: int = (excess + read_storage(evm, COUNT_SLOT)) % WORD_MODULUS
        updated = max(0, total - target)
    write_storage(evm, EXCESS_SLOT, updated)
    write_storage(evm, COUNT_SLOT, 0)
