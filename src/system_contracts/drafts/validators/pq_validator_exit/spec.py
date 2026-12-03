"""Specify the proposed PR-14 leanXMSS voluntary-exit request contract.

Reference: https://github.com/ethereum/leanxmss-evm-verifier/pull/14

Pin: ethereum/leanxmss-evm-verifier@593b5927a228ccc59fcdff11a4934e50e52e0afc.
This module is deliberately absent from every deployed-fork registry.

A draft request authenticates validator index and XMSS key for this chain using
leaf 1. The signed digest excludes the relayer address, so another EL account
can submit the same valid proof; CL registered-key matching and exit
eligibility
remain mandatory. The queue retains only caller/index/key, not the large proof.
The default verifier is the tested Python leanXMSS reference; injection is
explicitly supported. No allocated/deployed exit address is supplied.
"""

from collections.abc import Callable
from dataclasses import dataclass

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum_types.bytes import Bytes4, Bytes32, FixedBytes
from ethereum_types.numeric import U64, U256

from ....packed import PackedRecord
from ....primitives import (
    SYSTEM_ADDRESS,
    emit_log,
    read_storage,
    require,
    word,
    write_storage,
)
from ...leanxmss.spec import verify as verify_xmss_default

# Callers may override the tested Python reference with another verifier.
XmssVerifier = Callable[[bytes, bytes, bytes], bool]
EXIT_DOMAIN = bytes(keccak256(b"leanXMSS voluntary exit v1"))
EXIT_LEAF_INDEX = 1
SIGNATURE_LENGTH = 2404
INPUT_LENGTH = 40
REQUEST_LENGTH = INPUT_LENGTH + SIGNATURE_LENGTH
RECORD_LENGTH = 60
EXCESS_SLOT, COUNT_SLOT, HEAD_SLOT, TAIL_SLOT, LAST_BLOCK_SLOT = (
    U256(index) for index in range(5)
)
QUEUE_OFFSET = U256(5)
SLOTS_PER_REQUEST = U256(3)
EXCESS_INHIBITOR = U256.MAX_VALUE
TARGET_REQUESTS_PER_BLOCK = 2
MAX_REQUESTS_ADDED_PER_BLOCK = 16
MAX_REQUESTS_PER_BLOCK = 16
FEE_UPDATE_FRACTION = U256(17)
SOURCE_REVISION = "593b5927a228ccc59fcdff11a4934e50e52e0afc"


class XmssSignature(FixedBytes):
    """Opaque PR14 proof bytes; fixed width alone does not verify them."""

    LENGTH = SIGNATURE_LENGTH


@dataclass(frozen=True)
class PQExitRequest(PackedRecord):
    """Decoded wire identity and proof; CL authorization remains separate."""

    validator_index: U64
    public_key: Bytes32
    signature: XmssSignature


def exit_message(chain_id: U256, validator_input: bytes) -> Bytes32:
    """Hash the domain, chain word, big-endian index and XMSS public key."""
    require(len(validator_input) == INPUT_LENGTH, "input must be 40 bytes")
    return Bytes32(keccak256(EXIT_DOMAIN + word(chain_id) + validator_input))


def check_signature(
    request: bytes, chain_id: U256, verify_xmss: XmssVerifier
) -> None:
    """Require an exact-length leaf-1 XMSS exit signature before admission."""
    decoded: PQExitRequest = PQExitRequest.decode(request, byteorder="big")

    # Proof length is established by the record before reading its leaf index.
    signature: bytes = decoded.signature
    leaf_index: U256 = U256.from_le_bytes(Bytes4(signature[:4]))
    require(
        leaf_index == U256(EXIT_LEAF_INDEX),
        "exit signature must use leaf 1",
    )

    # Bind the proof to the request identity and this execution chain.
    public_key: Bytes32 = decoded.public_key
    payload: bytes = decoded.validator_index.to_be_bytes8() + bytes(public_key)
    message: Bytes32 = exit_message(chain_id, payload)
    require(verify_xmss(public_key, message, signature), "invalid XMSS exit")


def fee_state(evm: Evm) -> tuple[U256, U256]:
    """Read admission fee state, decaying excess across elapsed blocks."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    require(excess != EXCESS_INHIBITOR, "queue inhibited")
    count: U256 = read_storage(evm, COUNT_SLOT)
    last_block: U256 = read_storage(evm, LAST_BLOCK_SLOT)
    if U256(evm.message.block_env.number) != last_block:
        elapsed: U256 = U256(evm.message.block_env.number).wrapping_sub(
            last_block
        )
        decay: U256 = U256(TARGET_REQUESTS_PER_BLOCK).wrapping_mul(elapsed)
        total: U256 = excess.wrapping_add(count)
        excess = total - decay if total > decay else U256(0)
        count = U256(0)
    return excess, count


def request_fee(excess: U256, count: U256) -> U256:
    """Compute the source contract's word-arithmetic exponential fee."""
    exponent: U256 = excess
    if count > U256(TARGET_REQUESTS_PER_BLOCK):
        exponent = exponent.wrapping_add(count).wrapping_sub(
            U256(TARGET_REQUESTS_PER_BLOCK)
        )
    accumulator: U256 = FEE_UPDATE_FRACTION
    output: U256 = U256(0)
    index: U256 = U256(1)
    while accumulator:
        output = output.wrapping_add(accumulator)
        product: U256 = accumulator.wrapping_mul(exponent)
        denominator: U256 = FEE_UPDATE_FRACTION.wrapping_mul(index)
        accumulator = product // denominator if denominator else U256(0)
        index = index.wrapping_add(U256(1))
    return output // FEE_UPDATE_FRACTION


def add_exit_request(
    evm: Evm, chain_id: U256, verify_xmss: XmssVerifier
) -> bytes:
    """Admit an exit, storing and logging the input but not the signature."""
    excess, count = fee_state(evm)
    require(
        len(evm.message.data) == REQUEST_LENGTH, "request must be 2444 bytes"
    )
    require(evm.message.value >= request_fee(excess, count), "fee")
    require(count < U256(MAX_REQUESTS_ADDED_PER_BLOCK), "block limit")

    # Authenticate leaf-one exit intent before touching fee or queue storage.
    check_signature(evm.message.data, chain_id, verify_xmss)

    # Persist only index/key, plus caller metadata; never retain the proof.
    payload: bytes = evm.message.data[:INPUT_LENGTH]
    tail: U256 = read_storage(evm, TAIL_SLOT)
    slot: U256 = QUEUE_OFFSET.wrapping_add(
        tail.wrapping_mul(SLOTS_PER_REQUEST)
    )

    # This older draft records the admission block for elapsed-block decay.
    write_storage(evm, EXCESS_SLOT, excess)
    write_storage(evm, COUNT_SLOT, count.wrapping_add(U256(1)))
    write_storage(evm, LAST_BLOCK_SLOT, U256(evm.message.block_env.number))
    write_storage(evm, slot, U256.from_be_bytes(evm.message.caller))
    write_storage(
        evm, slot.wrapping_add(U256(1)), U256.from_be_bytes(payload[:32])
    )
    write_storage(
        evm,
        slot.wrapping_add(U256(2)),
        U256.from_be_bytes(payload[32:].ljust(32, b"\0")),
    )
    emit_log(evm, bytes(evm.message.caller) + payload)
    write_storage(evm, TAIL_SLOT, tail.wrapping_add(U256(1)))
    return b""


def process_system_call(evm: Evm) -> bytes:
    """Drain FIFO records, then set or clear admission inhibition."""
    head, tail = read_storage(evm, HEAD_SLOT), read_storage(evm, TAIL_SLOT)
    count: U256 = min(tail.wrapping_sub(head), U256(MAX_REQUESTS_PER_BLOCK))
    records: list[bytes] = []
    for index in range(int(count)):
        slot: U256 = QUEUE_OFFSET.wrapping_add(
            head.wrapping_add(U256(index)).wrapping_mul(SLOTS_PER_REQUEST)
        )
        records.append(
            word(read_storage(evm, slot))[-20:]
            + word(read_storage(evm, slot.wrapping_add(U256(1))))
            + word(read_storage(evm, slot.wrapping_add(U256(2))))[:8]
        )

    # Retain old record slots, resetting indices only after a complete drain.
    next_head: U256 = head.wrapping_add(count)
    if next_head == tail:
        write_storage(evm, HEAD_SLOT, U256(0))
        write_storage(evm, TAIL_SLOT, U256(0))
    else:
        write_storage(evm, HEAD_SLOT, next_head)

    # Inhibition changes future admission, not records returned by this drain.
    if evm.message.data:
        write_storage(evm, EXCESS_SLOT, EXCESS_INHIBITOR)
    elif read_storage(evm, EXCESS_SLOT) == EXCESS_INHIBITOR:
        write_storage(evm, EXCESS_SLOT, U256(0))
        write_storage(evm, COUNT_SLOT, U256(0))
    return b"".join(records)


def execute(evm: Evm, verify_xmss: XmssVerifier = verify_xmss_default) -> None:
    """Dispatch system drain, fee query or signed exit admission."""
    # System processing bypasses public admission and proof verification.
    if evm.message.caller == SYSTEM_ADDRESS:
        evm.output = process_system_call(evm)
        return

    # Empty public input queries pricing without changing queue state.
    if not evm.message.data:
        excess, count = fee_state(evm)
        require(evm.message.value == 0, "fee query cannot receive value")
        evm.output = word(request_fee(excess, count))
        return

    # Only the nonempty public path can admit a signed request.
    evm.output = add_exit_request(
        evm, U256(evm.message.block_env.chain_id), verify_xmss
    )
