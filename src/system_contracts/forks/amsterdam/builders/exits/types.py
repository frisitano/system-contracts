"""Contract calldata and CL-facing schemas with explicit boundary encodings."""

from dataclasses import dataclass

from ethereum.state import Address
from ethereum_types.bytes import Bytes48

from .....packed import PackedRecord


@dataclass(frozen=True)
class BuilderExitRequestInput(PackedRecord):
    """Raw public request contains only the builder key."""

    public_key: Bytes48


@dataclass(frozen=True)
class BuilderExitRequest(PackedRecord):
    """Consensus output includes the submitting EL address."""

    source_address: Address
    public_key: Bytes48
