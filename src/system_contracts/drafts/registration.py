"""Shared EIP-8483 proof, fee and queue policy for the hegota draft."""

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum_types.numeric import U256

from ..types import BlsPubkey
from ..utils.fees import INHIBITOR
from ..utils.helpers import (
    emit_log,
    read_storage,
    require,
    word,
    write_storage,
)
from ..utils.queue import (
    TAIL_SLOT,
    advance_head,
    batch_slots,
    read_words,
    record_slot,
    write_words,
)
from .leanxmss.spec import XmssMessage, XmssPubkey

POP_DOMAIN = bytes(keccak256(b"leanXMSS registration proof of possession v1"))
FEE = U256(500_000_000_000_000)
INHIBITOR_SLOT = U256(0)
MAX_REQUESTS_PER_BLOCK = 1024


def registration_message(
    chain_id: U256, bls_pubkey: BlsPubkey, xmss_public_key: XmssPubkey
) -> XmssMessage:
    """Bind the domain, chain and both keys, with eight zero padding bytes."""
    return XmssMessage(
        keccak256(
            POP_DOMAIN
            + word(chain_id)
            + bls_pubkey
            + xmss_public_key.encode(byteorder="big")
        )
        + bytes(8)
    )


def get_fee(evm: Evm) -> U256:
    require(read_storage(evm, INHIBITOR_SLOT) != INHIBITOR, "queue inhibited")
    return FEE


def enqueue_registration(
    evm: Evm, payload: bytes, slots: int, sweep_threshold: bytes = b""
) -> None:
    tail = read_storage(evm, TAIL_SLOT)
    slot = record_slot(tail, slots)
    # Validator thresholds share the first word with the caller.
    caller_word = sweep_threshold.ljust(12, b"\0") + evm.message.caller
    write_storage(evm, slot, U256.from_be_bytes(caller_word))
    write_words(evm, slot.wrapping_add(U256(1)), payload, slots - 1)
    write_storage(evm, TAIL_SLOT, tail.wrapping_add(U256(1)))
    emit_log(evm, evm.message.caller + payload + sweep_threshold)


def process_system_call(
    evm: Evm, slots: int, payload_length: int, *, has_threshold: bool = False
) -> bytes:
    """Drain the FIFO and set the inhibitor from the system call input."""
    head, tail, batch = batch_slots(evm, slots, MAX_REQUESTS_PER_BLOCK)
    records: list[bytes] = []
    for slot in batch:
        caller_word = word(read_storage(evm, slot))
        payload = read_words(
            evm, slot.wrapping_add(U256(1)), slots - 1, payload_length
        )
        threshold = caller_word[:2] if has_threshold else b""
        records.append(caller_word[-20:] + payload + threshold)
    advance_head(evm, head, tail, U256(len(batch)))
    write_storage(
        evm, INHIBITOR_SLOT, INHIBITOR if evm.message.data else U256(0)
    )
    return b"".join(records)
