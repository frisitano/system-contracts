"""Contract calldata and CL-facing schemas with explicit boundary encodings."""

from dataclasses import dataclass

from ethereum.state import Address
from ethereum_types.bytes import Bytes48, Bytes64

from ....packed import PackedRecord
from ...leanxmss.types import XmssSignature


@dataclass(frozen=True)
class ValidatorRegistrationRequestInput(PackedRecord):
    """Raw fields; the final 32 PQ bytes have no assigned meaning here."""

    validator_pubkey: Bytes48
    pq_data: Bytes64
    signature: XmssSignature


@dataclass(frozen=True)
class ValidatorRegistrationRequest(PackedRecord):
    """CL-facing caller/key binding; proof omitted, authority checked by CL."""

    source_address: Address
    validator_pubkey: Bytes48
    pq_data: Bytes64
