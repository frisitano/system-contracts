"""Transport verified XMSS voluntary exits through a draft EL queue.

XMSS basis: https://github.com/ethereum/leanxmss-evm-verifier/pull/14
Pin: ethereum/leanxmss-evm-verifier@593b5927a228ccc59fcdff11a4934e50e52e0afc.

The epoch-bearing v2 digest and registration-style FIFO are a local extension,
not PR14 behavior or an activated Ethereum interface. Only XMSS exits are
accepted. Signatures are checked at leaf 1 and omitted from queued records.
The CL decides validator/key binding, eligibility, earliest-valid epoch and
churn. Legacy PR14 signatures cannot be upgraded by reusing their one-time
leaf. Callers merely relay requests. No deployed address/runtime is supplied.
"""

from dataclasses import dataclass

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes4, Bytes32
from ethereum_types.numeric import U64, U256

from ....packed import PackedRecord
from ....primitives import SYSTEM_ADDRESS, require, word
from ....utils.fees import finish_block, get_fee
from ....utils.queue import dequeue, enqueue
from ...leanxmss.spec import verify as verify_xmss_default
from ...leanxmss.types import SIGNATURE_LENGTH, XmssSignature, XmssVerifier

EXIT_DOMAIN = bytes(keccak256(b"leanXMSS voluntary exit v2"))
EXIT_LEAF_INDEX = 1
INPUT_LENGTH = 48
REQUEST_LENGTH = INPUT_LENGTH + SIGNATURE_LENGTH
XMSS_SCHEME = 1
XMSS_CALLDATA_LENGTH = 1 + REQUEST_LENGTH
# Four common queue headers; caller plus two words of epoch/index/key.
SLOTS_PER_REQUEST = U256(3)
TARGET_REQUESTS_PER_BLOCK = 2
MAX_REQUESTS_PER_BLOCK = 16
SOURCE_REVISION = "593b5927a228ccc59fcdff11a4934e50e52e0afc"


@dataclass(frozen=True)
class XMSSExitRequest(PackedRecord):
    """XMSS v2 body with signed earliest epoch; CL checks authority."""

    epoch: U64
    validator_index: U64
    public_key: Bytes32
    signature: XmssSignature


@dataclass(frozen=True)
class XMSSExitRecord(PackedRecord):
    """CL-facing verified XMSS identity, without its large signature."""

    source_address: Address
    epoch: U64
    validator_index: U64
    public_key: Bytes32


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


def add_exit_request(
    evm: Evm, chain_id: U256, verify_xmss: XmssVerifier
) -> bytes:
    """Queue an EL-verified XMSS exit identity."""
    fee: U256 = get_fee(evm, TARGET_REQUESTS_PER_BLOCK)
    require(evm.message.value >= fee, "fee")

    # The fixed wire tag is not part of the signed digest.
    data: bytes = evm.message.data
    require(bool(data), "missing exit scheme")
    scheme = U256(data[0])
    request: bytes = data[1:]
    require(scheme == U256(XMSS_SCHEME), "unsupported exit scheme")
    xmss_input = check_signature(request, chain_id, verify_xmss)
    record = XMSSExitRecord(
        evm.message.caller,
        xmss_input.epoch,
        xmss_input.validator_index,
        xmss_input.public_key,
    )

    # Wire tag is not stored: every queued record is an XMSS exit identity.
    payload: bytes = record.encode(byteorder="little")[20:]
    enqueue(
        evm,
        payload,
        int(SLOTS_PER_REQUEST),
        log_prefix=bytes((XMSS_SCHEME,)),
    )
    return b""


def process_system_call(evm: Evm) -> bytes:
    """Drain fixed XMSS records and update the common per-block fee state."""
    records: list[bytes] = dequeue(
        evm, int(SLOTS_PER_REQUEST), MAX_REQUESTS_PER_BLOCK, INPUT_LENGTH
    )
    finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
    return b"".join(bytes((XMSS_SCHEME,)) + record for record in records)


def execute(evm: Evm, verify_xmss: XmssVerifier = verify_xmss_default) -> None:
    """Dispatch system drain, fee query or tagged exit admission."""
    # System processing bypasses public admission and proof verification.
    if evm.message.caller == SYSTEM_ADDRESS:
        evm.output = process_system_call(evm)
        return

    # Empty public input queries pricing without changing queue state.
    if not evm.message.data:
        fee: U256 = get_fee(evm, TARGET_REQUESTS_PER_BLOCK)
        require(evm.message.value == 0, "fee query cannot receive value")
        evm.output = word(fee)
        return

    # Only the nonempty public path can admit a signed request.
    evm.output = add_exit_request(
        evm, U256(evm.message.block_env.chain_id), verify_xmss
    )
