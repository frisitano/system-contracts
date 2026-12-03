"""Specify the proposed PR-14 leanXMSS voluntary-exit request contract.

Pin: ethereum/leanxmss-evm-verifier@593b5927a228ccc59fcdff11a4934e50e52e0afc.
This module is deliberately absent from every deployed-fork registry.

A draft request authenticates validator index and XMSS key for this chain using
leaf 1. The signed digest excludes the relayer address, so another EL account
can submit the same valid proof; CL registered-key matching and exit
eligibility
remain mandatory. The queue retains only caller/index/key, not the large proof.
The verifier callback is required and has no permissive fallback. This
reference
supplies no native XMSS implementation or allocated/deployed address.
"""

from collections.abc import Callable
from typing import NamedTuple

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum_types.bytes import Bytes4, Bytes8, Bytes32
from ethereum_types.numeric import U64, U256, Uint

from ...primitives import (
    SYSTEM_ADDRESS,
    WORD_MODULUS,
    emit_log,
    read_storage,
    require,
    word,
    write_storage,
)

# Inject an actual native verifier; this reference supplies no default.
XmssVerifier = Callable[[bytes, bytes, bytes], bool]
EXIT_DOMAIN = bytes(keccak256(b"leanXMSS voluntary exit v1"))
EXIT_LEAF_INDEX = 1
SIGNATURE_LENGTH = 2404
INPUT_LENGTH = 40
REQUEST_LENGTH = INPUT_LENGTH + SIGNATURE_LENGTH
RECORD_LENGTH = 60
EXCESS_SLOT, COUNT_SLOT, HEAD_SLOT, TAIL_SLOT, LAST_BLOCK_SLOT = range(5)
QUEUE_OFFSET = 5
SLOTS_PER_REQUEST = 3
EXCESS_INHIBITOR = WORD_MODULUS - 1
TARGET_REQUESTS_PER_BLOCK = 2
MAX_REQUESTS_ADDED_PER_BLOCK = 16
MAX_REQUESTS_PER_BLOCK = 16
FEE_UPDATE_FRACTION = 17
SOURCE_REVISION = "593b5927a228ccc59fcdff11a4934e50e52e0afc"


class PQExitRequest(NamedTuple):
    """Decoded wire identity and proof; CL authorization remains separate."""

    validator_index: U64
    public_key: Bytes32
    signature: bytes


def decode_request(data: bytes) -> PQExitRequest:
    """Check exact proof size before decoding the index/key prefix."""
    require(len(data) == REQUEST_LENGTH, "request must be 2444 bytes")
    return PQExitRequest(
        U64.from_be_bytes(Bytes8(data[:8])),
        Bytes32(data[8:40]),
        data[INPUT_LENGTH:],
    )


def exit_message(chain_id: U256, validator_input: bytes) -> Bytes32:
    """Hash the domain, chain word, big-endian index and XMSS public key."""
    require(len(validator_input) == INPUT_LENGTH, "input must be 40 bytes")
    return Bytes32(
        keccak256(EXIT_DOMAIN + word(int(chain_id)) + validator_input)
    )


def check_signature(
    request: bytes, chain_id: U256, verify_xmss: XmssVerifier
) -> None:
    """Require an exact-length leaf-1 XMSS exit signature before admission."""
    decoded: PQExitRequest = decode_request(request)
    signature: bytes = decoded.signature
    leaf_index: Uint = Uint.from_le_bytes(Bytes4(signature[:4]))
    require(
        leaf_index == Uint(EXIT_LEAF_INDEX),
        "exit signature must use leaf 1",
    )
    public_key: Bytes32 = decoded.public_key
    payload: bytes = decoded.validator_index.to_be_bytes8() + bytes(public_key)
    message: Bytes32 = exit_message(chain_id, payload)
    require(verify_xmss(public_key, message, signature), "invalid XMSS exit")


def fee_state(evm: Evm) -> tuple[int, int]:
    """Read admission fee state, decaying excess across elapsed blocks."""
    excess: int = read_storage(evm, EXCESS_SLOT)
    require(excess != EXCESS_INHIBITOR, "queue inhibited")
    count: int = read_storage(evm, COUNT_SLOT)
    last_block: int = read_storage(evm, LAST_BLOCK_SLOT)
    if int(evm.message.block_env.number) != last_block:
        elapsed: int = (
            int(evm.message.block_env.number) - last_block
        ) % WORD_MODULUS
        decay: int = (TARGET_REQUESTS_PER_BLOCK * elapsed) % WORD_MODULUS
        total: int = (excess + count) % WORD_MODULUS
        excess = max(0, total - decay)
        count = 0
    return excess, count


def request_fee(excess: int, count: int) -> int:
    """Compute the source contract's word-arithmetic exponential fee."""
    exponent: int = excess
    if count > TARGET_REQUESTS_PER_BLOCK:
        exponent = (
            exponent + count - TARGET_REQUESTS_PER_BLOCK
        ) % WORD_MODULUS
    accumulator: int = FEE_UPDATE_FRACTION
    output: int = 0
    index: int = 1
    while accumulator:
        output = (output + accumulator) % WORD_MODULUS
        product: int = (accumulator * exponent) % WORD_MODULUS
        denominator: int = (FEE_UPDATE_FRACTION * index) % WORD_MODULUS
        accumulator = product // denominator if denominator else 0
        index = (index + 1) % WORD_MODULUS
    return output // FEE_UPDATE_FRACTION


def add_exit_request(
    evm: Evm, chain_id: U256, verify_xmss: XmssVerifier
) -> bytes:
    """Admit an exit, storing and logging the input but not the signature."""
    excess, count = fee_state(evm)
    require(
        len(evm.message.data) == REQUEST_LENGTH, "request must be 2444 bytes"
    )
    require(int(evm.message.value) >= request_fee(excess, count), "fee")
    require(count < MAX_REQUESTS_ADDED_PER_BLOCK, "block limit")
    check_signature(evm.message.data, chain_id, verify_xmss)
    payload: bytes = evm.message.data[:INPUT_LENGTH]
    tail: int = read_storage(evm, TAIL_SLOT)
    slot: int = QUEUE_OFFSET + tail * SLOTS_PER_REQUEST
    write_storage(evm, EXCESS_SLOT, excess)
    write_storage(evm, COUNT_SLOT, count + 1)
    write_storage(evm, LAST_BLOCK_SLOT, int(evm.message.block_env.number))
    write_storage(evm, slot, int.from_bytes(evm.message.caller, "big"))
    write_storage(evm, slot + 1, int.from_bytes(payload[:32], "big"))
    write_storage(
        evm, slot + 2, int.from_bytes(payload[32:].ljust(32, b"\0"), "big")
    )
    emit_log(evm, bytes(evm.message.caller) + payload)
    write_storage(evm, TAIL_SLOT, tail + 1)
    return b""


def process_system_call(evm: Evm) -> bytes:
    """Drain FIFO records, then set or clear admission inhibition."""
    head, tail = read_storage(evm, HEAD_SLOT), read_storage(evm, TAIL_SLOT)
    count: int = min((tail - head) % WORD_MODULUS, MAX_REQUESTS_PER_BLOCK)
    records: list[bytes] = []
    for index in range(count):
        slot: int = QUEUE_OFFSET + (head + index) * SLOTS_PER_REQUEST
        records.append(
            word(read_storage(evm, slot))[-20:]
            + word(read_storage(evm, slot + 1))
            + word(read_storage(evm, slot + 2))[:8]
        )
    next_head: int = (head + count) % WORD_MODULUS
    if next_head == tail:
        write_storage(evm, HEAD_SLOT, 0)
        write_storage(evm, TAIL_SLOT, 0)
    else:
        write_storage(evm, HEAD_SLOT, next_head)
    if evm.message.data:
        write_storage(evm, EXCESS_SLOT, EXCESS_INHIBITOR)
    elif read_storage(evm, EXCESS_SLOT) == EXCESS_INHIBITOR:
        write_storage(evm, EXCESS_SLOT, 0)
        write_storage(evm, COUNT_SLOT, 0)
    return b"".join(records)


def execute(evm: Evm, verify_xmss: XmssVerifier) -> None:
    """Dispatch system drain, fee query or signed exit admission."""
    if evm.message.caller == SYSTEM_ADDRESS:
        evm.output = process_system_call(evm)
        return
    if not evm.message.data:
        excess, count = fee_state(evm)
        require(evm.message.value == 0, "fee query cannot receive value")
        evm.output = word(request_fee(excess, count))
        return
    evm.output = add_exit_request(
        evm, U256(evm.message.block_env.chain_id), verify_xmss
    )
