"""Explicit reference registries; EELS owns execution and its journal."""

from collections.abc import Callable
from enum import StrEnum

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address

from .forks.amsterdam import builder_deposits, builder_exits
from .forks.cancun import beacon_roots as cancun_beacon_roots
from .forks.cancun import deposit as cancun_deposit
from .forks.prague import (
    beacon_roots,
    consolidations,
    deposit,
    history,
    withdrawals,
)

Handler = Callable[[Evm], None]


class Fork(StrEnum):
    """Name a supported protocol rule set; never infer it from wall time."""

    CANCUN = "cancun"
    PRAGUE = "prague"


CONTRACTS: dict[Fork, dict[Address, Handler]] = {
    Fork.CANCUN: {
        cancun_beacon_roots.ADDRESS: cancun_beacon_roots.execute,
        cancun_deposit.ADDRESS: cancun_deposit.execute,
    },
    Fork.PRAGUE: {
        beacon_roots.ADDRESS: beacon_roots.execute,
        deposit.ADDRESS: deposit.execute,
        history.ADDRESS: history.execute,
        withdrawals.ADDRESS: withdrawals.execute,
        consolidations.ADDRESS: consolidations.execute,
    },
}


# Deployed accounts may be callable before their privileged hooks activate.
# These are opt-in call references, not an Amsterdam block-processing profile.
BUILDER_REFERENCES: dict[Address, Handler] = {
    builder_deposits.ADDRESS: builder_deposits.execute,
    builder_exits.ADDRESS: builder_exits.execute,
}
