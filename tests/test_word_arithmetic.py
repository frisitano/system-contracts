"""Compare wrapped queue addressing with deployed EVM bytecode."""

import pytest
from ethereum.forks.prague.state_tracker import copy_tx_state

from system_contracts import CONTRACTS, SYSTEM_ADDRESS, Fork
from system_contracts.bytecode import CODE as RUNTIME
from system_contracts.forks.amsterdam.builders.deposits import spec as deposits
from system_contracts.forks.amsterdam.builders.exits import spec as exits
from system_contracts.forks.prague.validators.consolidations import (
    spec as consolidations,
)
from system_contracts.forks.prague.validators.withdrawals import (
    spec as withdrawals,
)

from .conftest import CODE, USER, new_state
from .evm import run_bytecode
from .helpers import Call, Storage, execute


@pytest.mark.parametrize(
    "module,name,stride",
    [
        (withdrawals, "withdrawals", 3),
        (consolidations, "consolidations", 4),
        (deposits, "builder_deposits", 6),
        (exits, "builder_exits", 3),
    ],
)
def test_queue_record_slot_multiplication_wraps(
    module, name, stride, monkeypatch
):
    # Large synthetic queue indices exercise word overflow independently of
    # normal workloads; the canonical bytecode determines expected effects.
    monkeypatch.setitem(CONTRACTS[Fork.PRAGUE], module.ADDRESS, module.execute)
    monkeypatch.setitem(CODE, module.ADDRESS, RUNTIME[name])
    state = new_state()
    storage = Storage(state, Call(module.ADDRESS, USER))
    head = 2**256 - 10
    storage.sstore(2, head)
    storage.sstore(3, head + 2)
    for record in range(2):
        slot = (4 + (head + record) * stride) % 2**256
        for offset in range(stride):
            storage.sstore(slot + offset, record * stride + offset + 1)
    oracle_state = copy_tx_state(state)
    call = Call(module.ADDRESS, SYSTEM_ADDRESS)
    actual = execute(state, Fork.PRAGUE, call)
    oracle = run_bytecode(oracle_state, call)
    assert actual.error is None and oracle.error is None
    assert actual.output == oracle.return_data
    assert state.storage_writes == oracle_state.storage_writes
    assert state.account_writes == oracle_state.account_writes
