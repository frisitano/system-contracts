"""Shared FIFO word packing and cursor mechanics over actual EELS state.

Contracts retain their own fee/verification rules and write order. These
helpers never choose a fee policy or erase stale record storage. Offset4 is
used by the deployed request queues and the aligned PQ exit draft.
"""

from ethereum.forks.prague.vm import Evm
from ethereum_types.numeric import U256

from ..primitives import emit_log, read_storage, word, write_storage

COUNT_SLOT = U256(1)
HEAD_SLOT = U256(2)
TAIL_SLOT = U256(3)
QUEUE_OFFSET = U256(4)


def record_slot(index: U256, stride: int, offset: U256 = QUEUE_OFFSET) -> U256:
    """Locate a fixed-stride record using wrapping EVM word arithmetic."""
    return offset.wrapping_add(index.wrapping_mul(U256(stride)))


def write_words(evm: Evm, slot: U256, payload: bytes, count: int) -> None:
    """Pack fixed payload words, zero-padding the final and unused words."""
    for offset in range(count):
        chunk: bytes = payload[offset * 32 : (offset + 1) * 32]
        write_storage(
            evm,
            slot.wrapping_add(U256(offset)),
            U256.from_be_bytes(chunk.ljust(32, b"\0")),
        )


def read_words(evm: Evm, slot: U256, count: int, length: int) -> bytes:
    """Reconstruct stored words and trim their storage padding."""
    return b"".join(
        word(read_storage(evm, slot.wrapping_add(U256(offset))))
        for offset in range(count)
    )[:length]


def batch_slots(
    evm: Evm, stride: int, maximum: int, offset: U256 = QUEUE_OFFSET
) -> tuple[U256, U256, list[U256]]:
    """Read a bounded FIFO batch without advancing its head yet."""
    head: U256 = read_storage(evm, HEAD_SLOT)
    tail: U256 = read_storage(evm, TAIL_SLOT)
    count: U256 = min(tail.wrapping_sub(head), U256(maximum))
    slots: list[U256] = [
        record_slot(head.wrapping_add(U256(index)), stride, offset)
        for index in range(int(count))
    ]
    return head, tail, slots


def advance_head(evm: Evm, head: U256, tail: U256, count: U256) -> None:
    """Reset indices only when fully drained; retain all record words."""
    new_head: U256 = head.wrapping_add(count)
    if new_head == tail:
        write_storage(evm, HEAD_SLOT, U256(0))
        write_storage(evm, TAIL_SLOT, U256(0))
    else:
        write_storage(evm, HEAD_SLOT, new_head)


def enqueue(
    evm: Evm,
    payload: bytes,
    slots_per_request: int,
    *,
    caller: bool = True,
    log_prefix: bytes = b"",
) -> None:
    """Count an admission, append its fixed record, publish tail and log."""
    tail: U256 = read_storage(evm, TAIL_SLOT)
    slot: U256 = record_slot(tail, slots_per_request)
    write_storage(
        evm, COUNT_SLOT, read_storage(evm, COUNT_SLOT).wrapping_add(U256(1))
    )
    if caller:
        write_storage(evm, slot, U256.from_be_bytes(evm.message.caller))
    start = 1 if caller else 0
    write_words(
        evm, slot.wrapping_add(U256(start)), payload, slots_per_request - start
    )
    write_storage(evm, TAIL_SLOT, tail.wrapping_add(U256(1)))
    emit_log(
        evm,
        log_prefix + (bytes(evm.message.caller) if caller else b"") + payload,
    )


def dequeue(
    evm: Evm,
    slots_per_request: int,
    maximum: int,
    payload_size: int,
    *,
    caller: bool = True,
) -> list[bytes]:
    """Drain fixed-size records, optionally prefixing each stored caller."""
    head, tail, slots = batch_slots(evm, slots_per_request, maximum)
    records: list[bytes] = []
    for slot in slots:
        source: bytes = word(read_storage(evm, slot))[-20:] if caller else b""
        start = 1 if caller else 0
        payload: bytes = read_words(
            evm,
            slot.wrapping_add(U256(start)),
            slots_per_request - start,
            payload_size,
        )
        records.append(source + payload)
    advance_head(evm, head, tail, U256(len(slots)))
    return records
