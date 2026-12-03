"""Shared U256 fee arithmetic; contracts select their own admission policy.

The factor-one exponential with update fraction17 is common to the pinned
withdrawal, consolidation, builder and PQ specifications. Sentinels, targets,
counting and timing rules stay in the relevant fork/domain policy modules.
"""

from ethereum_types.numeric import U256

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
