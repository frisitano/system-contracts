"""Queue mechanics shared by EIP-8282 builder contract references.

Slots 0/1 hold excess demand and current-block admissions; 2/3 hold head/tail.
Fixed-stride records start at 4. Builder deposit records contain only payload;
exit records additionally prefix the EL caller. Drained storage is retained.

Unlike the original Prague queues, fees include current-block admissions above
target. Privileged nonempty input inhibits new public requests while still
draining old ones; empty input re-enables an inhibited queue. Inhibition is not
an account-code replacement and does not discard pending records.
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


def get_fee(evm: Evm, target: int) -> U256:
    """Return the current fee or reject an inhibited request queue."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    require(excess != INHIBITOR, "queue inhibited")
    count: U256 = read_storage(evm, COUNT_SLOT)
    effective: U256 = excess.wrapping_add(
        count - U256(target) if count > U256(target) else U256(0)
    )
    return fake_exponential(effective)


def enqueue(
    evm: Evm, payload: bytes, slots_per_request: int, *, caller: bool
) -> None:
    """Append raw payload and, for exits, the caller to consecutive slots."""
    tail: U256 = read_storage(evm, TAIL_SLOT)
    slot: U256 = QUEUE_OFFSET.wrapping_add(
        tail.wrapping_mul(U256(slots_per_request))
    )

    # Count the admission before serializing its fixed-stride record.
    write_storage(
        evm, COUNT_SLOT, read_storage(evm, COUNT_SLOT).wrapping_add(U256(1))
    )
    if caller:
        write_storage(evm, slot, U256.from_be_bytes(evm.message.caller))
    start = 1 if caller else 0

    # Pad the final storage word without extending the logical payload.
    for offset in range(slots_per_request - start):
        chunk: bytes = payload[offset * 32 : (offset + 1) * 32]
        write_storage(
            evm,
            slot.wrapping_add(U256(start + offset)),
            U256.from_be_bytes(chunk.ljust(32, b"\0")),
        )

    # Publish the appended tail and emit the consensus-facing record.
    write_storage(evm, TAIL_SLOT, tail.wrapping_add(U256(1)))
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
        source: bytes = word(read_storage(evm, slot))[-20:] if caller else b""
        start = 1 if caller else 0
        payload: bytes = b"".join(
            word(read_storage(evm, slot.wrapping_add(U256(offset))))
            # Pad the final storage word without extending the logical payload.
            for offset in range(start, slots_per_request)
        )[:payload_size]
        records.append(source + payload)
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
    # Nonempty system input closes admission without losing the FIFO backlog.
    if evm.message.data:
        updated: U256 = INHIBITOR
    elif excess == INHIBITOR:
        updated = U256(0)
    else:
        total: U256 = excess.wrapping_add(read_storage(evm, COUNT_SLOT))
        updated = total - U256(target) if total > U256(target) else U256(0)
    write_storage(evm, EXCESS_SLOT, updated)

    # The next block starts with no admissions counted against its target.
    write_storage(evm, COUNT_SLOT, U256(0))
