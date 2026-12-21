"""Queue EIP-8483 builder post-quantum key registrations."""

from dataclasses import dataclass

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.numeric import U256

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


@dataclass(frozen=True)
class BuilderRegistrationRequestInput(PackedRecord):
    builder_pubkey: BlsPubkey
    pq_data: XmssPubkey
    signature: XmssSignature


@dataclass(frozen=True)
class BuilderRegistrationRequest(PackedRecord):
    source_address: Address
    builder_pubkey: BlsPubkey
    pq_data: XmssPubkey


INPUT_LENGTH = BlsPubkey.LENGTH + XmssPubkey.byte_length()
REQUEST_LENGTH = BuilderRegistrationRequestInput.byte_length()
RECORD_LENGTH = BuilderRegistrationRequest.byte_length()
SLOTS_PER_REQUEST = 4


def execute(evm: Evm) -> None:
    """Dispatch a system drain, fee query or proof-checked registration."""
    if evm.message.caller == SYSTEM_ADDRESS:
        evm.output = process_system_call(evm, SLOTS_PER_REQUEST, INPUT_LENGTH)
        return

    fee = get_fee(evm)
    if not evm.message.data:
        require(evm.message.value == 0, "fee query cannot receive value")
        evm.output = word(fee)
        return

    require(evm.message.value >= fee, "fee")
    request = check_signature(
        evm.message.data, U256(evm.message.block_env.chain_id)
    )
    enqueue_registration(
        evm,
        request.builder_pubkey + request.pq_data.encode(byteorder="big"),
        SLOTS_PER_REQUEST,
    )
    evm.output = b""


def check_signature(
    request: bytes, chain_id: U256
) -> BuilderRegistrationRequestInput:
    decoded = BuilderRegistrationRequestInput.decode(request, byteorder="big")
    message = registration_message(
        chain_id, decoded.builder_pubkey, decoded.pq_data
    )
    require(
        decoded.pq_data.verify(message, decoded.signature), "invalid XMSS PoP"
    )
    return decoded
