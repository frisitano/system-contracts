"""Explicit contract references, separate from EELS execution machinery.

A registry selects existing Python definitions for an explicitly requested
fork;
it does not run block processing, infer activation from dates or deploy code.
Unchanged contracts are imported from their original definition. A future
behavior change needs a new version and an explicit registry selection.

The Cancun/Prague registries reuse deposit and beacon handlers. Builders remain
opt-in call references, outside the active Prague hook set; PQ drafts are
absent.
EELS owns the frame, transaction journal, value movement and error lifecycle.
"""

from collections.abc import Callable
from enum import StrEnum

from ethereum.forks.prague.vm import Evm
from ethereum.state import Address

from .forks.amsterdam.builders.deposits import spec as builder_deposits
from .forks.amsterdam.builders.exits import spec as builder_exits
from .forks.cancun.history.beacon_roots import spec as beacon_roots
from .forks.muir_glacier.validators.deposit import spec as deposit
from .forks.prague.history.block_hashes import spec as history
from .forks.prague.validators.consolidations import spec as consolidations
from .forks.prague.validators.withdrawals import spec as withdrawals

Handler = Callable[[Evm], None]


class Fork(StrEnum):
    """Name a supported protocol rule set; never infer it from wall time."""

    CANCUN = "cancun"
    PRAGUE = "prague"


CONTRACTS: dict[Fork, dict[Address, Handler]] = {
    Fork.CANCUN: {
        beacon_roots.ADDRESS: beacon_roots.execute,
        deposit.ADDRESS: deposit.execute,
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
