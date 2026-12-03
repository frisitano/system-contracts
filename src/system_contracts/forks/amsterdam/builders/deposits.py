"""EIP-8282: admit and queue builder deposits for later CL processing.

Raw input is public key48 ++ credentials32 ++ amount8 (big-endian gwei) ++
signature96. Attached ETH must cover both declared stake and request fee. The
contract does not verify BLS proof-of-possession or credential policy; those
checks belong to the CL. The system drain converts amount to little-endian.

The account is already deployed in the recorded inventory, but the Amsterdam
source namespace does not assert that its privileged hooks are active on
mainnet. Pre-fork deposit acceptance and hook activation are distinct.
"""

from typing import NamedTuple

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address
from ethereum_types.bytes import Bytes8, Bytes32, Bytes48, Bytes96
from ethereum_types.numeric import U64, U256

from ....primitives import SYSTEM_ADDRESS, require, word
from .queue import dequeue, enqueue, finish_block, get_fee

ADDRESS = Address(bytes.fromhex("0000bff46984e3725691fa540a8c7589300d8282"))
MAX_REQUESTS_PER_BLOCK = 64
TARGET_REQUESTS_PER_BLOCK = 8
MIN_AMOUNT_GWEI = 10**9
GWEI = 10**9


class BuilderDepositRequest(NamedTuple):
    """Validated wire fields; byte widths do not establish CL eligibility."""

    public_key: Bytes48
    withdrawal_credentials: Bytes32
    amount_gwei: U64
    signature: Bytes96


def decode_request(data: bytes) -> BuilderDepositRequest:
    """Check the packed input length before constructing EELS field types."""
    require(len(data) == 184, "input must be 184 bytes")
    return BuilderDepositRequest(
        Bytes48(data[:48]),
        Bytes32(data[48:80]),
        U64.from_be_bytes(Bytes8(data[80:88])),
        Bytes96(data[88:]),
    )


def dispatch(evm: Evm) -> bytes:
    """Admit raw deposits or drain and convert amounts to little-endian."""
    if evm.message.caller == SYSTEM_ADDRESS:
        records: list[bytes] = dequeue(evm, 6, 64, 184, caller=False)
        finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
        return b"".join(r[:80] + r[80:88][::-1] + r[88:] for r in records)
    fee_wei: U256 = U256(get_fee(evm, TARGET_REQUESTS_PER_BLOCK))
    if not evm.message.data:
        require(evm.message.value == 0, "fee query cannot receive value")
        return word(fee_wei)
    request: BuilderDepositRequest = decode_request(evm.message.data)
    amount_gwei: U64 = request.amount_gwei
    paid_wei: U256 = evm.message.value
    stake_wei: U256 = U256(amount_gwei).wrapping_mul(U256(GWEI))
    require(amount_gwei >= U64(MIN_AMOUNT_GWEI), "deposit below minimum")
    require(paid_wei >= fee_wei, "insufficient request fee")
    require(paid_wei - fee_wei >= stake_wei, "stake underpaid")
    # The EL contract verifies neither credentials nor BLS proof-of-possession.
    enqueue(evm, evm.message.data, 6, caller=False)
    return b""


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)
