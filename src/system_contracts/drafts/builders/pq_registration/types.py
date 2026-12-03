"""Contract calldata and CL-facing schemas with explicit boundary encodings."""

from dataclasses import dataclass

from ethereum.state import Address
from ethereum_types.bytes import Bytes32, Bytes48

from ....packed import PackedRecord
from ...leanxmss.types import XmssSignature


@dataclass(frozen=True)
class BuilderRegistrationRequestInput(PackedRecord):
    """Raw builder key, XMSS key and proof; CL authority remains separate."""

    builder_pubkey: Bytes48
    pq_data: Bytes32
    signature: XmssSignature


@dataclass(frozen=True)
class BuilderRegistrationRequest(PackedRecord):
    """CL-facing caller/key binding; proof omitted, authority checked by CL."""

    source_address: Address
    builder_pubkey: Bytes48
    pq_data: Bytes32
