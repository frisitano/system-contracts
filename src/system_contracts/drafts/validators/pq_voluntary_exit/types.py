"""Contract calldata and CL-facing schemas with explicit boundary encodings."""

from dataclasses import dataclass

from ethereum.state import Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64

from ....packed import PackedRecord
from ...leanxmss.types import XmssSignature


@dataclass(frozen=True)
class XMSSExitRequestInput(PackedRecord):
    """XMSS v1 body with signed earliest epoch; CL checks authority."""

    epoch: U64
    validator_index: U64
    public_key: Bytes32
    signature: XmssSignature


@dataclass(frozen=True)
class XMSSExitRequest(PackedRecord):
    """CL-facing verified XMSS identity, without its large signature."""

    source_address: Address
    epoch: U64
    validator_index: U64
    public_key: Bytes32
