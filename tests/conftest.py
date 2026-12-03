"""Provide independent EELS states for semantic and bytecode execution."""

from importlib.resources import files as runtime_files

import pytest
from ethereum.forks.prague.state_tracker import (
    BlockState,
    TransactionState,
    set_account,
    set_code,
)
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum.state_mpt import State
from ethereum_types.numeric import U256, Uint

from system_contracts import CONTRACTS, Fork
from system_contracts.bytecode import CONTRACT_PACKAGES
from system_contracts.forks.cancun.history.beacon_roots import (
    spec as beacon_roots,
)
from system_contracts.forks.muir_glacier.validators.deposit import (
    spec as deposit,
)
from system_contracts.forks.prague.history.block_hashes import spec as history
from system_contracts.forks.prague.validators.consolidations import (
    spec as consolidations,
)
from system_contracts.forks.prague.validators.withdrawals import (
    spec as withdrawals,
)

USER = Address(b"\x12" * 20)
OTHER = Address(b"\x34" * 20)
CODE = {
    module.ADDRESS: bytes.fromhex(
        runtime_files(CONTRACT_PACKAGES[name])
        .joinpath("runtime.hex")
        .read_text()
    )
    for name, module in [
        ("beacon_roots", beacon_roots),
        ("deposit", deposit),
        ("history", history),
        ("withdrawals", withdrawals),
        ("consolidations", consolidations),
    ]
}


def new_state() -> TransactionState:
    state = TransactionState(BlockState(State()))
    for address in [USER, OTHER, *CONTRACTS[Fork.PRAGUE]]:
        set_account(
            state, address, Account(Uint(1), U256(10**18), EMPTY_CODE_HASH)
        )
    for address, code in CODE.items():
        set_code(state, address, code)
    return state


@pytest.fixture
def state() -> TransactionState:
    return new_state()
