"""Contract calldata and CL-facing schemas with explicit boundary encodings."""

from dataclasses import dataclass

from ethereum.state import Address
from ethereum_types.bytes import Bytes48

from .....packed import PackedRecord


@dataclass(frozen=True)
class ValidatorConsolidationRequestInput(PackedRecord):
    """Validated wire fields; byte widths do not establish CL eligibility."""

    source_public_key: Bytes48
    target_public_key: Bytes48


@dataclass(frozen=True)
class ValidatorConsolidationRequest(PackedRecord):
    """Consensus-facing keys prefixed with the submitting EL address."""

    source_address: Address
    source_public_key: Bytes48
    target_public_key: Bytes48
