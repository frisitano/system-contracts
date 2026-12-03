"""Specify draft EIP-8483 validator PQ preregistration using EELS frames.

EIP: https://github.com/ethereum/EIPs/pull/12609
Implementation: https://github.com/ethereum/sys-asm/pull/60
Pin: ethereum/sys-asm@032311a17d2478576c7711006380c3876cba534d.
Integration: https://github.com/ethereum/execution-specs/pull/4084
Pin: ethereum/execution-specs@dc9cc667f4e23a0bd2d1506175e8c776f81143b4.

The leaf-0 proof binds the BLS key and XMSS key to this chain. Neither the
caller nor the other 32 bytes of PQ material are signed. The CL separately
checks the caller against the validator's execution withdrawal credentials;
EL acceptance is not registration in beacon state. Only the 132-byte record
is queued, never the proof. The bundled runtime is an experimental upstream
artifact, not deployed mainnet code. Verification defaults to the tested
Python dependency. No activation or production native-verifier assurance is
asserted. This draft is absent from deployed-fork registries.
"""

from collections.abc import Callable
from dataclasses import dataclass

from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.vm import Evm
from ethereum_types.bytes import Bytes4, Bytes32, Bytes48, Bytes64, FixedBytes
from ethereum_types.numeric import U256

from ....forks.amsterdam.builders.queue import (
    dequeue,
    enqueue,
    fake_exponential,
)
from ....packed import PackedRecord
from ....primitives import (
    SYSTEM_ADDRESS,
    read_storage,
    require,
    word,
    write_storage,
)
from ...leanxmss.spec import (
    verify_leaf_zero as verify_xmss_default,
)

# Callers may override the tested Python reference with another verifier.
XmssVerifier = Callable[[bytes, bytes, bytes], bool]
POP_DOMAIN = bytes(keccak256(b"leanXMSS registration proof of possession v1"))
POP_LEAF_INDEX = 0
SIGNATURE_LENGTH = 2404
INPUT_LENGTH = 112
REQUEST_LENGTH = INPUT_LENGTH + SIGNATURE_LENGTH
RECORD_LENGTH = 132
EXCESS_SLOT, COUNT_SLOT, HEAD_SLOT, TAIL_SLOT = (
    U256(index) for index in range(4)
)
QUEUE_OFFSET = U256(4)
SLOTS_PER_REQUEST = U256(5)
EXCESS_INHIBITOR = U256.MAX_VALUE
PRE_FORK = U256.MAX_VALUE - U256(1)
PRE_FORK_FEE = U256(500_000_000_000_000)
TARGET_REQUESTS_PER_BLOCK = 512
MAX_REQUESTS_PER_BLOCK = 1024
FEE_UPDATE_FRACTION = U256(17)
SOURCE_REVISION = "032311a17d2478576c7711006380c3876cba534d"


class XmssSignature(FixedBytes):
    """Opaque fixed-width PoP bytes; the width does not verify the proof."""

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

    # Record decoding establishes proof width before reading the leaf index.
    signature: XmssSignature = decoded.signature
    leaf_index: U256 = U256.from_le_bytes(Bytes4(signature[:4]))
    require(leaf_index == U256(POP_LEAF_INDEX), "PoP must use leaf 0")

    # Bind the proof to the BLS key, XMSS key and this execution chain.
    public_key: Bytes32 = Bytes32(decoded.pq_data[:32])
    message: Bytes32 = registration_message(
        chain_id, decoded.validator_pubkey, public_key
    )
    require(verify_xmss(public_key, message, signature), "invalid XMSS PoP")


def request_fee(excess: U256, count: U256) -> U256:
    """Use a fixed pre-fork fee, then count-inclusive dynamic pricing."""
    require(excess != EXCESS_INHIBITOR, "queue inhibited")
    if excess == PRE_FORK:
        return PRE_FORK_FEE

    # Dynamic pricing counts current-block demand above the target.
    exponent: U256 = excess
    if count > U256(TARGET_REQUESTS_PER_BLOCK):
        exponent = exponent.wrapping_add(
            count - U256(TARGET_REQUESTS_PER_BLOCK)
        )
    return fake_exponential(exponent)


def get_fee(evm: Evm) -> U256:
    """Read pricing state without elapsed-block decay or writes."""
    return request_fee(
        read_storage(evm, EXCESS_SLOT), read_storage(evm, COUNT_SLOT)
    )


def add_pq_registration_request(
    evm: Evm, chain_id: U256, verify_xmss: XmssVerifier
) -> bytes:
    """Queue caller/BLS/PQ after PoP; no fixed admission-count cap applies."""
    fee: U256 = get_fee(evm)
    require(
        len(evm.message.data) == REQUEST_LENGTH, "request must be 2516 bytes"
    )
    require(evm.message.value >= fee, "fee")

    # Verify possession before any request or admission count is persisted.
    check_signature(evm.message.data, chain_id, verify_xmss)

    # The upstream queue shares EIP-8282's four header slots and five-word
    # caller-prefixed records. Its last word excludes all proof bytes.
    enqueue(evm, evm.message.data[:INPUT_LENGTH], 5, caller=True)
    return b""


def process_system_call(evm: Evm) -> bytes:
    """Drain FIFO, advance fee state and reset the per-block count."""
    records: list[bytes] = dequeue(
        evm, 5, MAX_REQUESTS_PER_BLOCK, INPUT_LENGTH, caller=True
    )

    # Draining and admission pricing are separate stages of the system call.
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    if evm.message.data:
        updated: U256 = EXCESS_INHIBITOR
    elif excess >= PRE_FORK:
        # First activation or re-enable discards pre-fork/inhibited demand.
        updated = U256(0)
    else:
        total: U256 = excess.wrapping_add(read_storage(evm, COUNT_SLOT))
        target: U256 = U256(TARGET_REQUESTS_PER_BLOCK)
        updated = total - target if total > target else U256(0)

    # Commit the next pricing state and clear this block's admission count.
    write_storage(evm, EXCESS_SLOT, updated)
    write_storage(evm, COUNT_SLOT, U256(0))
    return b"".join(records)


def execute(evm: Evm, verify_xmss: XmssVerifier = verify_xmss_default) -> None:
    """Dispatch drain, fee query or proof-checked registration."""
    # System processing bypasses public admission and proof verification.
    if evm.message.caller == SYSTEM_ADDRESS:
        evm.output = process_system_call(evm)
        return

    # Empty public input queries pricing without changing queue state.
    if not evm.message.data:
        fee: U256 = get_fee(evm)
        require(evm.message.value == 0, "fee query cannot receive value")
        evm.output = word(fee)
        return

    # Only the nonempty public path can admit a signed request.
    evm.output = add_pq_registration_request(
        evm, U256(evm.message.block_env.chain_id), verify_xmss
    )
