"""Queue XMSS-authorized validator voluntary exits.

A public request contains an XMSS public key and signature. The signature
must use a reserved leaf and bind the domain, chain ID and key. After
signature and fee validation, the queue stores only the key. A system call
returns up to 16 keys and updates the fee state. Empty public calldata
queries the fee. Consensus processing resolves the key to a validator and
checks its activity, exit status, tenure and pending withdrawals.
"""

from dataclasses import dataclass

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum_types.bytes import Bytes4, Bytes32
from ethereum_types.numeric import U256

from ...packed import PackedRecord
from ...types import XmssPubkey
from ...utils.fees import finish_block, get_fee
from ...utils.helpers import SYSTEM_ADDRESS, require, word
from ...utils.queue import dequeue, enqueue
from ..leanxmss.spec import verify as verify_xmss_default
from ..leanxmss.types import SIGNATURE_LENGTH, XmssSignature, XmssVerifier

EXIT_DOMAIN = bytes(keccak256(b"leanXMSS voluntary exit v1"))
XMSS_RESERVED_LEAVES = 2**15
INPUT_LENGTH = 32
REQUEST_LENGTH = INPUT_LENGTH + SIGNATURE_LENGTH
# Four common queue headers; one public-key word per queued request.
SLOTS_PER_REQUEST = U256(1)
TARGET_REQUESTS_PER_BLOCK = 2
MAX_REQUESTS_PER_BLOCK = 16


@dataclass(frozen=True)
class VoluntaryExitRequestInput(PackedRecord):
    """Public key and proof; the CL checks validator eligibility."""

    public_key: XmssPubkey
    signature: XmssSignature


@dataclass(frozen=True)
class VoluntaryExitRequest(PackedRecord):
    """CL-facing verified XMSS identity, without its large signature."""

    public_key: XmssPubkey


def execute(evm: Evm, verify_xmss: XmssVerifier = verify_xmss_default) -> None:
    """Dispatch system drain, fee query or exit admission."""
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


def add_exit_request(
    evm: Evm, chain_id: U256, verify_xmss: XmssVerifier
) -> bytes:
    """Queue an EL-verified XMSS exit identity."""
    fee: U256 = get_fee(evm, TARGET_REQUESTS_PER_BLOCK)
    require(evm.message.value >= fee, "fee")

    xmss_input = check_signature(evm.message.data, chain_id, verify_xmss)
    record = VoluntaryExitRequest(xmss_input.public_key)

    # The CL-facing request has no caller, signature, epoch or index.
    enqueue(
        evm,
        record.encode(byteorder="little"),
        int(SLOTS_PER_REQUEST),
        caller=False,
    )
    return b""


def process_system_call(evm: Evm) -> bytes:
    """Drain fixed XMSS records and update the common per-block fee state."""
    records: list[bytes] = dequeue(
        evm,
        int(SLOTS_PER_REQUEST),
        MAX_REQUESTS_PER_BLOCK,
        INPUT_LENGTH,
        caller=False,
    )
    finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
    return b"".join(records)


def exit_message(chain_id: U256, validator_input: bytes) -> Bytes32:
    """Hash local v1 domain, chain word and XMSS public key."""
    require(len(validator_input) == INPUT_LENGTH, "input must be 32 bytes")
    return Bytes32(keccak256(EXIT_DOMAIN + word(chain_id) + validator_input))


def check_signature(
    request: bytes, chain_id: U256, verify_xmss: XmssVerifier
) -> VoluntaryExitRequestInput:
    """Verify an XMSS input before projecting its fields into an output."""
    decoded: VoluntaryExitRequestInput = VoluntaryExitRequestInput.decode(
        request, byteorder="little"
    )

    # Proof length is established by the record before reading its leaf index.
    signature: bytes = decoded.signature
    leaf_index: U256 = U256.from_le_bytes(Bytes4(signature[:4]))
    require(
        leaf_index < U256(XMSS_RESERVED_LEAVES),
        "exit signature must use a reserved leaf",
    )

    # Bind the proof to the request identity and this execution chain.
    public_key: XmssPubkey = decoded.public_key
    message: Bytes32 = exit_message(chain_id, bytes(public_key))
    require(verify_xmss(public_key, message, signature), "invalid XMSS exit")
    return decoded
