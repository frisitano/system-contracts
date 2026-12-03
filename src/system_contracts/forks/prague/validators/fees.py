"""Original Prague fee policy: excess-only quote and system-call decay.

Clearing the deployment inhibitor still includes the current admission count,
unlike later builder/registration policies. No policy is selected by FIFO code.
"""

from ethereum.forks.prague.vm import Evm
from ethereum_types.numeric import U256

from ....utils.fees import (
    EXCESS_SLOT,
    INHIBITOR,
    decayed_excess,
    fake_exponential,
)
from ....utils.helpers import read_storage, require, write_storage
from ....utils.queue import COUNT_SLOT


def get_fee(evm: Evm) -> U256:
    """Reject inhibition and price only previously accumulated excess."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    require(excess != INHIBITOR, "queue inhibited")
    return fake_exponential(excess)


def finish_block(evm: Evm, target: int) -> None:
    """Clear the sentinel, decay demand, then reset the admission count."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    if excess == INHIBITOR:
        excess = U256(0)
    updated: U256 = decayed_excess(
        excess, read_storage(evm, COUNT_SLOT), U256(target)
    )
    write_storage(evm, EXCESS_SLOT, updated)
    write_storage(evm, COUNT_SLOT, U256(0))
