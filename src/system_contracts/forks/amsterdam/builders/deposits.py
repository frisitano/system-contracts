"""EIP-8282: admit and queue builder deposits for later CL processing.

Raw input is public key48 ++ credentials32 ++ amount8 (big-endian gwei) ++
signature96. Attached ETH must cover both declared stake and request fee. The
contract does not verify BLS proof-of-possession or credential policy; those
checks belong to the CL. The system drain converts amount to little-endian.

The account is already deployed in the recorded inventory, but the Amsterdam
source namespace does not assert that its privileged hooks are active on
mainnet. Pre-fork deposit acceptance and hook activation are distinct.
"""

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address

from ....primitives import SYSTEM_ADDRESS, require, word
from .queue import dequeue, enqueue, finish_block, get_fee

ADDRESS = Address(bytes.fromhex("0000bff46984e3725691fa540a8c7589300d8282"))
MAX_REQUESTS_PER_BLOCK = 64
TARGET_REQUESTS_PER_BLOCK = 8
MIN_AMOUNT_GWEI = 10**9
GWEI = 10**9


def dispatch(evm: Evm) -> bytes:
    """Admit raw deposits or drain and convert amounts to little-endian."""
    if evm.message.caller == SYSTEM_ADDRESS:
        records = dequeue(evm, 6, 64, 184, caller=False)
        finish_block(evm, TARGET_REQUESTS_PER_BLOCK)
        return b"".join(r[:80] + r[80:88][::-1] + r[88:] for r in records)
    fee = get_fee(evm, TARGET_REQUESTS_PER_BLOCK)
    if not evm.message.data:
        require(evm.message.value == 0, "fee query cannot receive value")
        return word(fee)
    require(len(evm.message.data) == 184, "input must be 184 bytes")
    amount = int.from_bytes(evm.message.data[80:88], "big")
    require(amount >= MIN_AMOUNT_GWEI, "deposit below minimum")
    require(int(evm.message.value) >= fee, "insufficient request fee")
    require(int(evm.message.value) - fee >= amount * GWEI, "stake underpaid")
    # The EL contract verifies neither credentials nor BLS proof-of-possession.
    enqueue(evm, evm.message.data, 6, caller=False)
    return b""


def execute(evm: Evm) -> None:
    """Execute this contract in the EELS call frame."""
    evm.output = dispatch(evm)
