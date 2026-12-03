"""Contract calldata and CL-facing schemas with explicit boundary encodings."""

from dataclasses import dataclass

from ethereum_types.bytes import Bytes32, Bytes48, Bytes96
from ethereum_types.numeric import U64

from .....packed import PackedRecord


@dataclass(frozen=True)
class BuilderDepositRequest(PackedRecord):
    """Validated wire fields; byte widths do not establish CL eligibility."""

    public_key: Bytes48
    withdrawal_credentials: Bytes32
    amount_gwei: U64
    signature: Bytes96
