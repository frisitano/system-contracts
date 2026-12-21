"""Queue EIP-8483 registrations and migration-time consolidations."""

from dataclasses import dataclass
from typing import ClassVar

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes32, FixedBytes
from ethereum_types.numeric import U16, U256

from ...packed import PackedRecord
from ...types import BlsPubkey
from ...utils.helpers import SYSTEM_ADDRESS, require, word
from ..leanxmss.spec import XmssPubkey, XmssSignature
from ..registration import (
    enqueue_registration,
    get_fee,
    process_system_call,
    registration_message,
)


class ValidatorPqData(FixedBytes):
    """A 40-byte XMSS public key followed by 40 opaque PQ bytes."""

    LENGTH: ClassVar[int] = 80


class ValidatorPqExtension(FixedBytes):
    """Opaque PQ material following the XMSS public key."""

    LENGTH: ClassVar[int] = ValidatorPqData.LENGTH - XmssPubkey.byte_length()


@dataclass(frozen=True)
class ValidatorRegistrationRequestInput(PackedRecord):
    validator_pubkey: BlsPubkey
    public_key: XmssPubkey
    pq_extension: ValidatorPqExtension
    sweep_threshold: U16
    signature: XmssSignature


@dataclass(frozen=True)
class ValidatorConsolidationRequestInput(PackedRecord):
    validator_pubkey: BlsPubkey
    zero_prefix: Bytes32
    target_pubkey: BlsPubkey


@dataclass(frozen=True)
class ValidatorRegistrationRequest(PackedRecord):
    """For consolidations, pq_data carries the zero marker and target key."""

    source_address: Address
    validator_pubkey: BlsPubkey
    pq_data: ValidatorPqData
    sweep_threshold: U16


INPUT_LENGTH = BlsPubkey.LENGTH + ValidatorPqData.LENGTH
REQUEST_LENGTH = ValidatorRegistrationRequestInput.byte_length()
CONSOLIDATION_LENGTH = ValidatorConsolidationRequestInput.byte_length()
RECORD_LENGTH = ValidatorRegistrationRequest.byte_length()
SLOTS_PER_REQUEST = 5


def execute(evm: Evm) -> None:
    """Dispatch a system drain, fee query, registration or consolidation."""
    if evm.message.caller == SYSTEM_ADDRESS:
        evm.output = process_system_call(
            evm, SLOTS_PER_REQUEST, INPUT_LENGTH, has_threshold=True
        )
        return

    fee = get_fee(evm)
    data = evm.message.data
    if not data:
        require(evm.message.value == 0, "fee query cannot receive value")
        evm.output = word(fee)
        return

    require(evm.message.value >= fee, "fee")
    if len(data) == CONSOLIDATION_LENGTH:
        consolidation = ValidatorConsolidationRequestInput.decode(
            data, byteorder="little"
        )
        require(
            not any(consolidation.zero_prefix), "invalid consolidation marker"
        )
        enqueue_registration(
            evm,
            consolidation.validator_pubkey
            + consolidation.zero_prefix
            + consolidation.target_pubkey,
            SLOTS_PER_REQUEST,
            bytes(2),
        )
    else:
        request = check_signature(data, U256(evm.message.block_env.chain_id))
        enqueue_registration(
            evm,
            request.validator_pubkey
            + request.public_key.encode(byteorder="little")
            + request.pq_extension,
            SLOTS_PER_REQUEST,
            int(request.sweep_threshold).to_bytes(2, "little"),
        )
    evm.output = b""


def check_signature(
    request: bytes, chain_id: U256
) -> ValidatorRegistrationRequestInput:
    decoded = ValidatorRegistrationRequestInput.decode(
        request, byteorder="little"
    )
    require(
        any(decoded.public_key.encode(byteorder="little")[:32]),
        "invalid registration marker",
    )
    message = registration_message(
        chain_id, decoded.validator_pubkey, decoded.public_key
    )
    require(
        decoded.public_key.verify(message, decoded.signature),
        "invalid XMSS PoP",
    )
    return decoded
