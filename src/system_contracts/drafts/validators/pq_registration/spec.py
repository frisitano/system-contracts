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

from dataclasses import dataclass

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes64
from ethereum_types.numeric import U256

from ....packed import PackedRecord
from ....primitives import SYSTEM_ADDRESS, require, word
from ....types import BlsPubkey, XmssPubkey
from ....utils.queue import enqueue
from ...leanxmss.spec import verify_leaf_zero as verify_xmss_default
from ...leanxmss.types import SIGNATURE_LENGTH, XmssSignature, XmssVerifier
from ...registration import check_proof, get_fee, process_system_call

INPUT_LENGTH = 112
REQUEST_LENGTH = INPUT_LENGTH + SIGNATURE_LENGTH
RECORD_LENGTH = 132
SLOTS_PER_REQUEST = U256(5)
TARGET_REQUESTS_PER_BLOCK = 512
MAX_REQUESTS_PER_BLOCK = 1024
SOURCE_REVISION = "032311a17d2478576c7711006380c3876cba534d"


@dataclass(frozen=True)
class ValidatorRegistrationRequestInput(PackedRecord):
    """Raw fields; the final 32 PQ bytes have no assigned meaning here."""

    validator_pubkey: BlsPubkey
    pq_data: Bytes64
    signature: XmssSignature


@dataclass(frozen=True)
class ValidatorRegistrationRequest(PackedRecord):
    """CL-facing caller/key binding; proof omitted, authority checked by CL."""

    source_address: Address
    validator_pubkey: BlsPubkey
    pq_data: Bytes64


def execute(evm: Evm, verify_xmss: XmssVerifier = verify_xmss_default) -> None:
    """Dispatch drain, fee query or proof-checked registration."""
    # System processing bypasses public admission and proof verification.
    if evm.message.caller == SYSTEM_ADDRESS:
        evm.output = process_system_call(
            evm,
            int(SLOTS_PER_REQUEST),
            MAX_REQUESTS_PER_BLOCK,
            INPUT_LENGTH,
            TARGET_REQUESTS_PER_BLOCK,
        )
        return

    # Empty public input queries pricing without changing queue state.
    if not evm.message.data:
        fee: U256 = get_fee(evm, TARGET_REQUESTS_PER_BLOCK)
        require(evm.message.value == 0, "fee query cannot receive value")
        evm.output = word(fee)
        return

    # Only the nonempty public path can admit a signed request.
    evm.output = add_pq_registration_request(
        evm, U256(evm.message.block_env.chain_id), verify_xmss
    )


def add_pq_registration_request(
    evm: Evm, chain_id: U256, verify_xmss: XmssVerifier
) -> bytes:
    """Queue caller/BLS/PQ after PoP; no fixed admission-count cap applies."""
    fee: U256 = get_fee(evm, TARGET_REQUESTS_PER_BLOCK)
    require(
        len(evm.message.data) == REQUEST_LENGTH, "request must be 2516 bytes"
    )
    require(evm.message.value >= fee, "fee")

    # Verify possession before any request or admission count is persisted.
    request = check_signature(evm.message.data, chain_id, verify_xmss)
    record = ValidatorRegistrationRequest(
        evm.message.caller, request.validator_pubkey, request.pq_data
    )

    # The upstream queue shares EIP-8282's four header slots and five-word
    # caller-prefixed records. Its last word excludes all proof bytes.
    enqueue(evm, record.encode(byteorder="big")[20:], 5, caller=True)
    return b""


def check_signature(
    request: bytes, chain_id: U256, verify_xmss: XmssVerifier
) -> ValidatorRegistrationRequestInput:
    """Decode this role's exact layout, then use the common PoP verifier."""
    decoded = ValidatorRegistrationRequestInput.decode(
        request, byteorder="big"
    )
    check_proof(
        chain_id,
        decoded.validator_pubkey,
        XmssPubkey(decoded.pq_data[:32]),
        decoded.signature,
        verify_xmss,
    )

    return decoded
