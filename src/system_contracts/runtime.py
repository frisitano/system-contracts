"""Run semantic reference handlers with EELS state and atomic rollback."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from ethereum.forks.prague.blocks import Log
from ethereum.forks.prague.state_tracker import (
    TransactionState,
    copy_tx_state,
    get_account,
    move_ether,
    restore_tx_state,
)
from ethereum.state import Address

from .context import Call, Context, Revert, StaticViolation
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

Handler = Callable[[Context], bytes]


class Fork(StrEnum):
    """Name a supported protocol rule set; never infer it from wall time."""

    CANCUN = "cancun"
    PRAGUE = "prague"


class Error(StrEnum):
    """Classify modeled call failures without inventing revert payloads."""

    REVERT = "revert"
    STATIC_VIOLATION = "static_violation"
    INSUFFICIENT_BALANCE = "insufficient_balance"


@dataclass(frozen=True)
class Result:
    """Return semantic call output, explicitly excluding EVM gas accounting."""

    output: bytes = b""
    logs: tuple[Log, ...] = ()
    error: Error | None = None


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


def execute(state: TransactionState, fork: Fork, call: Call) -> Result:
    """Execute a modeled call, committing only on success.

    Use CALL-frame semantics at the selected contract address. This is not
    an EELS interpreter patch, a transaction processor, or gas-equivalent
    native substitution. Unknown addresses raise KeyError, not fake success.
    """
    return execute_handler(state, call, CONTRACTS[fork][call.address])


def execute_handler(
    state: TransactionState, call: Call, handler: Handler
) -> Result:
    """Execute an explicitly selected reference handler atomically.

    Permit opt-in draft handlers without adding them to a deployed fork's
    address registry. This wrapper does not perform gas metering.
    """
    pending = copy_tx_state(state)
    ctx = Context(pending, call)
    try:
        if call.value:
            ctx.require_writable()
            if get_account(pending, call.caller).balance < call.value:
                return Result(error=Error.INSUFFICIENT_BALANCE)
            move_ether(pending, call.caller, call.address, call.value)
        output = handler(ctx)
    except Revert:
        return Result(error=Error.REVERT)
    except StaticViolation:
        return Result(error=Error.STATIC_VIOLATION)
    restore_tx_state(state, pending)
    return Result(output, tuple(ctx.logs))
