"""Contract calldata and CL-facing schemas with explicit boundary encodings."""

from dataclasses import dataclass

from ethereum.state import Address
from ethereum_types.bytes import Bytes48
from ethereum_types.numeric import U64

from .....packed import PackedRecord


@dataclass(frozen=True)
class ValidatorWithdrawalRequestInput(PackedRecord):
    """Validated wire fields; byte widths do not establish CL eligibility."""

    public_key: Bytes48
    amount_gwei: U64


@dataclass(frozen=True)
class ValidatorWithdrawalRequest(PackedRecord):
    """Consensus-facing record adds the authenticated EL caller."""

    source_address: Address
    public_key: Bytes48
    amount_gwei: U64
