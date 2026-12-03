"""EIP-8282 builder fee policy, separate from shared FIFO mechanics."""

from ethereum.forks.prague.vm import Evm
from ethereum_types.numeric import U256

from ....primitives import read_storage, require, write_storage
from ....utils.fees import (
    EXCESS_SLOT,
    INHIBITOR,
    counted_excess,
    decayed_excess,
    fake_exponential,
)
from ....utils.queue import COUNT_SLOT


def get_fee(evm: Evm, target: int) -> U256:
    """Quote count-inclusive demand, rejecting the inhibited state."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    require(excess != INHIBITOR, "queue inhibited")
    return fake_exponential(
        counted_excess(excess, read_storage(evm, COUNT_SLOT), target)
    )


def finish_block(evm: Evm, target: int) -> None:
    """Honor inhibition input, then reset count after system processing."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    if evm.message.data:
        updated: U256 = INHIBITOR
    elif excess == INHIBITOR:
        updated = U256(0)
    else:
        updated = decayed_excess(
            excess, read_storage(evm, COUNT_SLOT), U256(target)
        )
    write_storage(evm, EXCESS_SLOT, updated)
    write_storage(evm, COUNT_SLOT, U256(0))
