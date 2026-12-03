"""Transport BLS and XMSS voluntary exits through one draft EL queue.

XMSS basis: https://github.com/ethereum/leanxmss-evm-verifier/pull/14
Pin: ethereum/leanxmss-evm-verifier@593b5927a228ccc59fcdff11a4934e50e52e0afc.
BLS basis: https://eips.ethereum.org/EIPS/eip-7044

The scheme-tagged transport and six-slot records are a local design extension,
not PR14 behavior or an activated Ethereum interface. BLS SignedVoluntaryExit
bytes pass unchanged to the CL for signature verification. XMSS signatures
are checked here at leaf 1 and omitted from queued records. The CL decides
validator/key binding, scheme eligibility, earliest-valid epoch and churn for
both. XMSS v2 binds the earliest epoch into its signed digest; legacy PR14
signatures cannot be upgraded by reusing their one-time leaf.
Callers merely relay requests. No deployed address/runtime is supplied.
"""

from collections.abc import Callable
from dataclasses import dataclass

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes4, Bytes32, Bytes96, FixedBytes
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
EXIT_DOMAIN = bytes(keccak256(b"leanXMSS voluntary exit v2"))
EXIT_LEAF_INDEX = 1
SIGNATURE_LENGTH = 2404
INPUT_LENGTH = 48
REQUEST_LENGTH = INPUT_LENGTH + SIGNATURE_LENGTH
BLS_SCHEME = 0
XMSS_SCHEME = 1
BLS_REQUEST_LENGTH = 112
XMSS_CALLDATA_LENGTH = 1 + REQUEST_LENGTH
BLS_CALLDATA_LENGTH = 1 + BLS_REQUEST_LENGTH
EXCESS_SLOT, COUNT_SLOT, HEAD_SLOT, TAIL_SLOT, LAST_BLOCK_SLOT = (
    U256(index) for index in range(5)
)
QUEUE_OFFSET = U256(5)
# Caller slot, scheme slot, then four padded words of the largest payload.
SLOTS_PER_REQUEST = U256(6)
EXCESS_INHIBITOR = U256.MAX_VALUE
TARGET_REQUESTS_PER_BLOCK = 2
MAX_REQUESTS_ADDED_PER_BLOCK = 16
MAX_REQUESTS_PER_BLOCK = 16
FEE_UPDATE_FRACTION = U256(17)
SOURCE_REVISION = "593b5927a228ccc59fcdff11a4934e50e52e0afc"


class XmssSignature(FixedBytes):
    """Opaque leanXMSS proof bytes; fixed width alone does not verify them."""

    LENGTH = SIGNATURE_LENGTH


@dataclass(frozen=True)
class XMSSExitRequest(PackedRecord):
    """XMSS v2 body with signed earliest epoch; CL checks authority."""

    epoch: U64
    validator_index: U64
    public_key: Bytes32
    signature: XmssSignature


@dataclass(frozen=True)
class BLSExitRequest(PackedRecord):
    """Original fixed-size SSZ SignedVoluntaryExit, verified only by the CL."""

    epoch: U64
    validator_index: U64
    signature: Bytes96


@dataclass(frozen=True)
class XMSSExitRecord(PackedRecord):
    """CL-facing verified XMSS identity, without its large signature."""

    source_address: Address
    epoch: U64
    validator_index: U64
    public_key: Bytes32


@dataclass(frozen=True)
class BLSExitRecord(PackedRecord):
    """CL-facing original signed BLS message plus unsigned relayer metadata."""

    source_address: Address
    epoch: U64
    validator_index: U64
    signature: Bytes96


def exit_message(chain_id: U256, validator_input: bytes) -> Bytes32:
    """Hash v2 domain, chain word, LE earliest epoch/index and XMSS key."""
    require(len(validator_input) == INPUT_LENGTH, "input must be 48 bytes")
    return Bytes32(keccak256(EXIT_DOMAIN + word(chain_id) + validator_input))


def check_signature(
    request: bytes, chain_id: U256, verify_xmss: XmssVerifier
) -> XMSSExitRequest:
    """Verify an XMSS input before projecting its fields into an output."""
    decoded: XMSSExitRequest = XMSSExitRequest.decode(
        request, byteorder="little"
    )

    # Proof length is established by the record before reading its leaf index.
    signature: bytes = decoded.signature
    leaf_index: U256 = U256.from_le_bytes(Bytes4(signature[:4]))
    require(
        leaf_index == U256(EXIT_LEAF_INDEX),
        "exit signature must use leaf 1",
    )

    # Bind the proof to the request identity and this execution chain.
    public_key: Bytes32 = decoded.public_key
    payload: bytes = (
        decoded.epoch.to_le_bytes8()
        + decoded.validator_index.to_le_bytes8()
        + bytes(public_key)
    )
    message: Bytes32 = exit_message(chain_id, payload)
    require(verify_xmss(public_key, message, signature), "invalid XMSS exit")
    return decoded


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
    output = U256(0)
    index = U256(1)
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
    """Queue a BLS signed message or an EL-verified XMSS exit identity."""
    excess, count = fee_state(evm)
    require(evm.message.value >= request_fee(excess, count), "fee")
    require(count < U256(MAX_REQUESTS_ADDED_PER_BLOCK), "block limit")

    # A tag selects the exact wire schema; it is never part of either digest.
    data: bytes = evm.message.data
    require(bool(data), "missing exit scheme")
    scheme = U256(data[0])
    request: bytes = data[1:]
    if scheme == U256(BLS_SCHEME):
        # Preserve the original SSZ epoch/index/signature. Registry-key lookup,
        # signature verification and Capella-domain rules all belong to CL.
        bls_input = BLSExitRequest.decode(request, byteorder="little")
        record: BLSExitRecord | XMSSExitRecord = BLSExitRecord(
            evm.message.caller,
            bls_input.epoch,
            bls_input.validator_index,
            bls_input.signature,
        )
    elif scheme == U256(XMSS_SCHEME):
        # Authenticate exit intent before persisting anything, as in PR14.
        xmss_input = check_signature(request, chain_id, verify_xmss)
        record = XMSSExitRecord(
            evm.message.caller,
            xmss_input.epoch,
            xmss_input.validator_index,
            xmss_input.public_key,
        )
    else:
        require(False, "unknown exit scheme")
        return b""

    # The typed output adds relayer metadata; storage keeps its caller word
    # separate from the payload words, preserving the existing queue layout.
    encoded_record: bytes = record.encode(byteorder="little")
    payload: bytes = encoded_record[20:]

    # The shared FIFO retains BLS signatures but only verified XMSS identity.
    tail: U256 = read_storage(evm, TAIL_SLOT)
    slot: U256 = QUEUE_OFFSET.wrapping_add(
        tail.wrapping_mul(SLOTS_PER_REQUEST)
    )

    # This older draft records the admission block for elapsed-block decay.
    write_storage(evm, EXCESS_SLOT, excess)
    write_storage(evm, COUNT_SLOT, count.wrapping_add(U256(1)))
    write_storage(evm, LAST_BLOCK_SLOT, U256(evm.message.block_env.number))
    write_storage(evm, slot, U256.from_be_bytes(evm.message.caller))
    write_storage(evm, slot.wrapping_add(U256(1)), scheme)
    for index in range(4):
        chunk: bytes = payload[index * 32 : (index + 1) * 32]
        write_storage(
            evm,
            slot.wrapping_add(U256(index + 2)),
            U256.from_be_bytes(chunk.ljust(32, b"\0")),
        )
    emit_log(evm, bytes((int(scheme),)) + encoded_record)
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
        # A stored tag determines record length; there is no caller-supplied
        # length that could consume part of the following queued record.
        scheme: U256 = read_storage(evm, slot.wrapping_add(U256(1)))
        require(
            scheme in (U256(BLS_SCHEME), U256(XMSS_SCHEME)), "bad queue tag"
        )
        payload_length: int = (
            BLS_REQUEST_LENGTH if scheme == U256(BLS_SCHEME) else INPUT_LENGTH
        )
        payload: bytes = b"".join(
            word(read_storage(evm, slot.wrapping_add(U256(offset))))
            for offset in range(2, 6)
        )[:payload_length]
        # Reconstruct the proposed CL record using the matching output schema.
        # The transport tag remains outside both fixed-size record bodies.
        body: bytes = word(read_storage(evm, slot))[-20:] + payload
        record: BLSExitRecord | XMSSExitRecord
        if scheme == U256(BLS_SCHEME):
            record = BLSExitRecord.decode(body, byteorder="little")
        else:
            record = XMSSExitRecord.decode(body, byteorder="little")
        records.append(
            bytes((int(scheme),)) + record.encode(byteorder="little")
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
    """Dispatch system drain, fee query or tagged exit admission."""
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
