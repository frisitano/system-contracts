"""Shared U256 fee arithmetic; contracts select their own admission policy.

The factor-one exponential with update fraction17 is common to the pinned
withdrawal, consolidation, builder and PQ specifications. Sentinels, targets,
counting and timing rules stay in the relevant fork/domain policy modules.
"""

from ethereum.forks.prague.vm import Evm
from ethereum_types.numeric import U256

from ..primitives import read_storage, require, write_storage
from .queue import COUNT_SLOT

EXCESS_SLOT = U256(0)
INHIBITOR = U256.MAX_VALUE
FEE_UPDATE_FRACTION = U256(17)


def fake_exponential(numerator: U256) -> U256:
    """Compute the contract fee with the bytecode's word arithmetic."""
    accumulator: U256 = FEE_UPDATE_FRACTION
    output = U256(0)
    index = U256(1)
    while accumulator:
        output = output.wrapping_add(accumulator)
        denominator: U256 = FEE_UPDATE_FRACTION.wrapping_mul(index)
        product: U256 = accumulator.wrapping_mul(numerator)
        accumulator = product // denominator if denominator else U256(0)
        index = index.wrapping_add(U256(1))
    return output // FEE_UPDATE_FRACTION


def counted_excess(excess: U256, count: U256, target: int) -> U256:
    """Include admissions above target with the EVM's wrapping sum."""
    return excess.wrapping_add(
        count - U256(target) if count > U256(target) else U256(0)
    )


def decayed_excess(excess: U256, count: U256, decay: U256) -> U256:
    """Wrap the demand sum, then clamp subtraction at zero."""
    total: U256 = excess.wrapping_add(count)
    return total - decay if total > decay else U256(0)


def get_fee(evm: Evm, target: int) -> U256:
    """Quote count-inclusive dynamic pricing without changing state."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    require(excess != INHIBITOR, "queue inhibited")
    return fake_exponential(
        counted_excess(excess, read_storage(evm, COUNT_SLOT), target)
    )


def finish_block(
    evm: Evm, target: int, *, reset_threshold: U256 = INHIBITOR
) -> None:
    """Update demand on system processing; clear selected startup sentinels."""
    excess: U256 = read_storage(evm, EXCESS_SLOT)
    if evm.message.data:
        updated: U256 = INHIBITOR
    elif excess >= reset_threshold:
        updated = U256(0)
    else:
        updated = decayed_excess(
            excess, read_storage(evm, COUNT_SLOT), U256(target)
        )
    write_storage(evm, EXCESS_SLOT, updated)
    write_storage(evm, COUNT_SLOT, U256(0))
