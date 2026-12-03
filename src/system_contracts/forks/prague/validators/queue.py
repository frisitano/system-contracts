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
EVM words use U256 and explicit wrapping operations. Host loop bounds and
payload byte lengths remain Python int; fee decay deliberately clamps at zero.
"""

from ethereum.forks.prague.vm import Evm
from ethereum_types.numeric import U256

from ....primitives import (
    emit_log,
    read_storage,
    require,
    word,
    write_storage,
)

EXCESS_SLOT = U256(0)
COUNT_SLOT = U256(1)
HEAD_SLOT = U256(2)
TAIL_SLOT = U256(3)
QUEUE_OFFSET = U256(4)
INHIBITOR = U256.MAX_VALUE
FEE_UPDATE_FRACTION = U256(17)


def fake_exponential(numerator: U256) -> U256:
    """Compute the contract fee with the bytecode's word arithmetic."""
    accumulator: U256 = FEE_UPDATE_FRACTION
    output: U256 = U256(0)
    index: U256 = U256(1)
    while accumulator:
        output = output.wrapping_add(accumulator)
        denominator: U256 = FEE_UPDATE_FRACTION.wrapping_mul(index)
        product: U256 = accumulator.wrapping_mul(numerator)
        accumulator = product // denominator if denominator else U256(0)
        index = index.wrapping_add(U256(1))
    return output // FEE_UPDATE_FRACTION


def get_fee(evm: Evm) -> U256:
    """Return the current fee or reject an inhibited request queue."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    require(excess != INHIBITOR, "queue inhibited")
    return fake_exponential(excess)


def enqueue(evm: Evm, payload: bytes, slots_per_request: int) -> None:
    """Append the caller and raw payload to consecutive storage slots."""
    tail: U256 = read_storage(evm, TAIL_SLOT)
    slot: U256 = QUEUE_OFFSET.wrapping_add(
        tail.wrapping_mul(U256(slots_per_request))
    )

    # Count the admission before serializing its fixed-stride record.
    write_storage(
        evm, COUNT_SLOT, read_storage(evm, COUNT_SLOT).wrapping_add(U256(1))
    )
    write_storage(evm, slot, U256.from_be_bytes(evm.message.caller))

    # Pad the final storage word without extending the logical payload.
    for offset in range(slots_per_request - 1):
        chunk: bytes = payload[offset * 32 : (offset + 1) * 32]
        write_storage(
            evm,
            slot.wrapping_add(U256(1 + offset)),
            U256.from_be_bytes(chunk.ljust(32, b"\0")),
        )

    # Publish the appended tail and emit the consensus-facing record.
    write_storage(evm, TAIL_SLOT, tail.wrapping_add(U256(1)))
    emit_log(evm, bytes(evm.message.caller) + payload)


def dequeue(
    evm: Evm, slots_per_request: int, maximum: int, payload_size: int
) -> list[bytes]:
    """Drain a bounded FIFO batch, preserving stale slots as bytecode does."""
    head: U256 = read_storage(evm, HEAD_SLOT)
    tail: U256 = read_storage(evm, TAIL_SLOT)
    count: U256 = min(tail.wrapping_sub(head), U256(maximum))

    # Reconstruct only the bounded FIFO batch; retain stale record storage.
    records: list[bytes] = []
    for index in range(int(count)):
        slot: U256 = QUEUE_OFFSET.wrapping_add(
            head.wrapping_add(U256(index)).wrapping_mul(
                U256(slots_per_request)
            )
        )
        caller: bytes = word(read_storage(evm, slot))[-20:]
        payload: bytes = b"".join(
            word(read_storage(evm, slot.wrapping_add(U256(offset))))
            # Pad the final storage word without extending the logical payload.
            for offset in range(1, slots_per_request)
        )[:payload_size]
        records.append(caller + payload)
    # Reset indices only when fully drained; stale record words remain stored.
    new_head: U256 = head.wrapping_add(count)
    if new_head == tail:
        write_storage(evm, HEAD_SLOT, U256(0))
        write_storage(evm, TAIL_SLOT, U256(0))
    else:
        write_storage(evm, HEAD_SLOT, new_head)
    return records


def finish_block(evm: Evm, target: int) -> None:
    """Update excess and reset count after the system drain."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    # The deployment inhibitor is a sentinel, not a huge fee to exponentiate.
    if excess == INHIBITOR:
        excess = U256(0)
    total: U256 = excess.wrapping_add(read_storage(evm, COUNT_SLOT))
    write_storage(
        evm,
        EXCESS_SLOT,
        total - U256(target) if total > U256(target) else U256(0),
    )

    # The next block starts with no admissions counted against its target.
    write_storage(evm, COUNT_SLOT, U256(0))
