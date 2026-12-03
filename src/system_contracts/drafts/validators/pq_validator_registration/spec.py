"""Specify draft EIP-8483 validator PQ preregistration using EELS frames.

EIP: https://eips.ethereum.org/EIPS/eip-8483
Reference: https://github.com/ethereum/leanxmss-evm-verifier/pull/14
Pin: ethereum/leanxmss-evm-verifier@593b5927a228ccc59fcdff11a4934e50e52e0afc.

The leaf-0 proof binds the BLS key and XMSS key to this chain. Neither the
caller nor the other 32 bytes of PQ material are signed. The CL separately
checks the caller against the validator's execution withdrawal credentials;
EL acceptance is not registration in beacon state. Only the 132-byte record
is queued, never the proof. No deployed address/runtime, activation or native
verifier is supplied. This draft is absent from deployed-fork registries.
"""

from collections.abc import Callable
from dataclasses import dataclass

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum_types.bytes import Bytes4, Bytes32, Bytes48, Bytes64, FixedBytes
from ethereum_types.numeric import U256

from ....packed import PackedRecord
from ....primitives import (
    SYSTEM_ADDRESS,
    emit_log,
    read_storage,
    require,
    word,
    write_storage,
)

# Inject an actual native verifier; this reference supplies no default.
XmssVerifier = Callable[[bytes, bytes, bytes], bool]
POP_DOMAIN = bytes(keccak256(b"leanXMSS registration proof of possession v1"))
POP_LEAF_INDEX = 0
SIGNATURE_LENGTH = 2404
INPUT_LENGTH = 112
REQUEST_LENGTH = INPUT_LENGTH + SIGNATURE_LENGTH
RECORD_LENGTH = 132
EXCESS_SLOT, COUNT_SLOT, HEAD_SLOT, TAIL_SLOT, LAST_BLOCK_SLOT = (
    U256(index) for index in range(5)
)
QUEUE_OFFSET = U256(5)
SLOTS_PER_REQUEST = U256(5)
EXCESS_INHIBITOR = U256.MAX_VALUE
TARGET_REQUESTS_PER_BLOCK = 128
MAX_REQUESTS_ADDED_PER_BLOCK = 256
MAX_REQUESTS_PER_BLOCK = 1024
FEE_UPDATE_FRACTION = U256(17)
SOURCE_REVISION = "593b5927a228ccc59fcdff11a4934e50e52e0afc"


class XmssSignature(FixedBytes):
    """Opaque PR14 proof bytes; fixed width does not verify the proof."""

    LENGTH = SIGNATURE_LENGTH


@dataclass(frozen=True)
class PQRegistrationRequest(PackedRecord):
    """Raw fields; the final 32 PQ bytes have no assigned meaning here."""

    validator_pubkey: Bytes48
    pq_data: Bytes64
    signature: XmssSignature


def registration_message(
    chain_id: U256, validator_pubkey: Bytes48, xmss_public_key: Bytes32
) -> Bytes32:
    """Bind domain, chain and both keys; exclude caller and other PQ data."""
    return Bytes32(
        keccak256(
            POP_DOMAIN + word(chain_id) + validator_pubkey + xmss_public_key
        )
    )


def check_signature(
    request: bytes, chain_id: U256, verify_xmss: XmssVerifier
) -> None:
    """Require exact input width and a leaf-0 proof of possession."""
    decoded: PQRegistrationRequest = PQRegistrationRequest.decode(
        request, byteorder="big"
    )
    signature: XmssSignature = decoded.signature
    leaf_index: U256 = U256.from_le_bytes(Bytes4(signature[:4]))
    require(leaf_index == U256(POP_LEAF_INDEX), "PoP must use leaf 0")
    public_key: Bytes32 = Bytes32(decoded.pq_data[:32])
    message: Bytes32 = registration_message(
        chain_id, decoded.validator_pubkey, public_key
    )
    require(verify_xmss(public_key, message, signature), "invalid XMSS PoP")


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


def add_pq_registration_request(
    evm: Evm, chain_id: U256, verify_xmss: XmssVerifier
) -> bytes:
    """Queue caller/BLS/PQ material after PoP; defer ownership checks to CL."""
    excess, count = fee_state(evm)
    require(
        len(evm.message.data) == REQUEST_LENGTH, "request must be 2516 bytes"
    )
    require(evm.message.value >= request_fee(excess, count), "fee")
    require(count < U256(MAX_REQUESTS_ADDED_PER_BLOCK), "block limit")
    check_signature(evm.message.data, chain_id, verify_xmss)
    payload: bytes = evm.message.data[:INPUT_LENGTH]
    tail: U256 = read_storage(evm, TAIL_SLOT)
    slot: U256 = QUEUE_OFFSET.wrapping_add(
        tail.wrapping_mul(SLOTS_PER_REQUEST)
    )
    write_storage(evm, EXCESS_SLOT, excess)
    write_storage(evm, COUNT_SLOT, count.wrapping_add(U256(1)))
    write_storage(evm, LAST_BLOCK_SLOT, U256(evm.message.block_env.number))
    write_storage(evm, slot, U256.from_be_bytes(evm.message.caller))
    # Caller occupies its own slot; four padded words retain the 112-byte
    # input. Masking the last word excludes signature bytes from storage.
    for index in range(4):
        offset: int = index * 32
        write_storage(
            evm,
            slot.wrapping_add(U256(index + 1)),
            U256.from_be_bytes(payload[offset : offset + 32].ljust(32, b"\0")),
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
        payload: bytes = b"".join(
            word(read_storage(evm, slot.wrapping_add(U256(offset))))
            for offset in range(1, 5)
        )[:INPUT_LENGTH]
        records.append(word(read_storage(evm, slot))[-20:] + payload)
    next_head: U256 = head.wrapping_add(count)
    if next_head == tail:
        write_storage(evm, HEAD_SLOT, U256(0))
        write_storage(evm, TAIL_SLOT, U256(0))
    else:
        write_storage(evm, HEAD_SLOT, next_head)
    if evm.message.data:
        write_storage(evm, EXCESS_SLOT, EXCESS_INHIBITOR)
    elif read_storage(evm, EXCESS_SLOT) == EXCESS_INHIBITOR:
        write_storage(evm, EXCESS_SLOT, U256(0))
        write_storage(evm, COUNT_SLOT, U256(0))
    return b"".join(records)


def execute(evm: Evm, verify_xmss: XmssVerifier) -> None:
    """Dispatch drain, fee query or proof-checked registration."""
    if evm.message.caller == SYSTEM_ADDRESS:
        evm.output = process_system_call(evm)
        return
    if not evm.message.data:
        excess, count = fee_state(evm)
        require(evm.message.value == 0, "fee query cannot receive value")
        evm.output = word(request_fee(excess, count))
        return
    evm.output = add_pq_registration_request(
        evm, U256(evm.message.block_env.chain_id), verify_xmss
    )
