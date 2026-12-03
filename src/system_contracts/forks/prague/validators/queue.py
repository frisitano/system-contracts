"""Queue mechanics shared by the original Prague request contracts.

Each account owns its own fee state and FIFO. Slots 0/1 track excess demand and
requests admitted in the block; 2/3 are head/tail indices. Records begin at 4,
with contract-specific fixed strides. Draining advances indices without erasing
old record slots. The per-block drain bound is not a total queue capacity.

Fees price demand using integer exponential approximation, independently of
gas.
All-ones excess inhibits public admission until privileged processing clears
it.
Unlike the later builder queues, the public fee here depends only on excess,
not on the count accumulated so far in the same block.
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


def get_fee(evm: Evm) -> int:
    """Return the current fee or reject an inhibited request queue."""
    excess: int = read_storage(evm, EXCESS_SLOT)
    require(excess != INHIBITOR, "queue inhibited")
    return fake_exponential(excess)


def enqueue(evm: Evm, payload: bytes, slots_per_request: int) -> None:
    """Append the caller and raw payload to consecutive storage slots."""
    tail: int = read_storage(evm, TAIL_SLOT)
    slot: int = QUEUE_OFFSET + tail * slots_per_request
    write_storage(evm, COUNT_SLOT, read_storage(evm, COUNT_SLOT) + 1)
    write_storage(evm, slot, int.from_bytes(evm.message.caller, "big"))
    for offset in range(slots_per_request - 1):
        chunk: bytes = payload[offset * 32 : (offset + 1) * 32]
        write_storage(
            evm, slot + 1 + offset, int.from_bytes(chunk.ljust(32, b"\0"))
        )
    write_storage(evm, TAIL_SLOT, tail + 1)
    emit_log(evm, bytes(evm.message.caller) + payload)


def dequeue(
    evm: Evm, slots_per_request: int, maximum: int, payload_size: int
) -> list[bytes]:
    """Drain a bounded FIFO batch, preserving stale slots as bytecode does."""
    head: int = read_storage(evm, HEAD_SLOT)
    tail: int = read_storage(evm, TAIL_SLOT)
    count: int = min((tail - head) % WORD_MODULUS, maximum)
    records: list[bytes] = []
    for index in range(count):
        slot: int = QUEUE_OFFSET + (head + index) * slots_per_request
        caller: bytes = word(read_storage(evm, slot))[-20:]
        payload: bytes = b"".join(
            word(read_storage(evm, slot + offset))
            for offset in range(1, slots_per_request)
        )[:payload_size]
        records.append(caller + payload)
    # Reset indices only when fully drained; stale record words remain stored.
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
    # The deployment inhibitor is a sentinel, not a huge fee to exponentiate.
    if excess == INHIBITOR:
        excess = 0
    total: int = (excess + read_storage(evm, COUNT_SLOT)) % WORD_MODULUS
    write_storage(evm, EXCESS_SLOT, max(0, total - target))
    write_storage(evm, COUNT_SLOT, 0)
