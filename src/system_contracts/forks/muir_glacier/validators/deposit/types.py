"""Deployed deposit ABI fields and event-derived EL-to-CL request fields.

The packed request becomes Engine request data through Prague log extraction;
Its fields originate in the deposit event; ABI framing is separate.
"""

from dataclasses import dataclass
from typing import NamedTuple

from ethereum_types.bytes import Bytes32, Bytes48, Bytes96
from ethereum_types.numeric import U64

from .....packed import PackedRecord


class ValidatorDepositRequestInput(NamedTuple):
    """Length-checked ABI fields; signature validity is separate."""

    public_key: Bytes48
    withdrawal_credentials: Bytes32
    signature: Bytes96
    deposit_data_root: Bytes32


@dataclass(frozen=True)
class ValidatorDepositRequest(PackedRecord):
    """Deposit event fields, packed with little-endian amount and index."""

    public_key: Bytes48
    withdrawal_credentials: Bytes32
    amount_gwei: U64
    signature: Bytes96
    index: U64
