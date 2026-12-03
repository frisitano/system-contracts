"""Check boundaries and stateful traces against canonical EELS bytecode."""

from dataclasses import replace

import pytest
from ethereum.forks.prague.state_tracker import copy_tx_state
from ethereum_types.numeric import U256

from system_contracts import CONTRACTS, SYSTEM_ADDRESS, Fork
from system_contracts.forks.cancun.history.beacon_roots import (
    spec as beacon_roots,
)
from system_contracts.forks.prague.history.block_hashes import spec as history
from system_contracts.forks.prague.validators.consolidations import (
    spec as consolidations,
)
from system_contracts.forks.prague.validators.queue import INHIBITOR
from system_contracts.forks.prague.validators.withdrawals import (
    spec as withdrawals,
)

from .conftest import OTHER, USER, new_state
from .evm import run_bytecode
from .helpers import Call, Error, Storage, execute, word


def compare_trace(calls, prepare=None):
    """Compare output, success, logs, accounts and storage after each call."""
    reference = new_state()
    if prepare is not None:
        prepare(reference)
    bytecode = copy_tx_state(reference)
    for call in calls:
        actual = execute(reference, Fork.PRAGUE, call)
        expected = run_bytecode(bytecode, call)
        assert (actual.error is None) == (expected.error is None)
        assert actual.output == expected.return_data
        assert actual.logs == expected.logs
        assert reference.storage_writes == bytecode.storage_writes
        assert reference.account_writes == bytecode.account_writes
    return reference


@pytest.mark.parametrize("size", [0, 1, 31, 33, 64])
def test_root_bad_lookup_length(size):
    compare_trace([Call(beacon_roots.ADDRESS, USER, bytes(size))])


def test_root_ring_overwrite_and_value():
    address = beacon_roots.ADDRESS
    compare_trace(
        [
            Call(address, SYSTEM_ADDRESS, b"\xab" * 32, timestamp=U256(42)),
            Call(address, USER, word(42), value=U256(2)),
            Call(address, USER, word(0)),
            Call(address, USER, word(41)),
            Call(address, SYSTEM_ADDRESS, b"\xcd" * 32, timestamp=U256(8233)),
            Call(address, USER, word(42)),
            Call(address, USER, word(8233)),
        ]
    )


@pytest.mark.parametrize("data", [b"", b"\xaa", b"\xaa" * 40])
def test_system_calldata_padding(data):
    compare_trace(
        [
            Call(
                beacon_roots.ADDRESS, SYSTEM_ADDRESS, data, timestamp=U256(4)
            ),
            Call(beacon_roots.ADDRESS, USER, word(4)),
            Call(history.ADDRESS, SYSTEM_ADDRESS, data, block_number=U256(9)),
            Call(history.ADDRESS, USER, word(8), block_number=U256(9)),
        ]
    )


def test_history_window_boundaries():
    address = history.ADDRESS
    compare_trace(
        [
            Call(address, SYSTEM_ADDRESS, b"\xab" * 32, block_number=U256(10)),
            Call(address, USER, word(9), block_number=U256(10)),
            Call(address, USER, word(10), block_number=U256(10)),
            Call(address, USER, word(9), block_number=U256(8200)),
            Call(address, USER, word(9), block_number=U256(8201)),
            Call(address, USER, b"bad", block_number=U256(10)),
        ]
    )


@pytest.mark.parametrize(
    "module,size", [(withdrawals, 56), (consolidations, 96)]
)
def test_request_trace_and_backlog(module, size):
    payload = bytes(range(size))
    calls = [Call(module.ADDRESS, USER)]
    calls += [
        Call(module.ADDRESS, USER if i % 2 else OTHER, payload, value=U256(10))
        for i in range(module.MAX_REQUESTS_PER_BLOCK + 3)
    ]
    calls += [
        Call(module.ADDRESS, SYSTEM_ADDRESS),
        Call(module.ADDRESS, USER),
        Call(module.ADDRESS, SYSTEM_ADDRESS),
        Call(module.ADDRESS, SYSTEM_ADDRESS),
    ]
    compare_trace(calls)


@pytest.mark.parametrize(
    "module,size", [(withdrawals, 56), (consolidations, 96)]
)
def test_admission_reverts_and_fee_getter(module, size):
    compare_trace(
        [
            Call(module.ADDRESS, USER, b"\xaa" * size),
            Call(module.ADDRESS, USER, value=U256(1)),
            Call(module.ADDRESS, USER, b"\xaa" * (size - 1), value=U256(1)),
            Call(module.ADDRESS, USER, b"\xaa" * (size + 1), value=U256(1)),
        ]
    )


@pytest.mark.parametrize(
    "module,size", [(withdrawals, 56), (consolidations, 96)]
)
def test_inhibitor_activation_and_static(module, size):
    def prepare(state):
        Storage(state, Call(module.ADDRESS, USER)).sstore(0, INHIBITOR)

    compare_trace(
        [
            Call(module.ADDRESS, USER),
            Call(module.ADDRESS, USER, bytes(size), value=U256(1)),
            Call(module.ADDRESS, SYSTEM_ADDRESS),
            Call(module.ADDRESS, USER, is_static=True),
            Call(module.ADDRESS, USER, bytes(size), value=U256(1)),
            Call(module.ADDRESS, SYSTEM_ADDRESS, is_static=True),
            Call(module.ADDRESS, SYSTEM_ADDRESS),
        ],
        prepare,
    )


@pytest.mark.parametrize("excess", [1, 17, 34, 100, 500])
def test_fee_curve(excess):
    def prepare(state):
        Storage(state, Call(withdrawals.ADDRESS, USER)).sstore(0, excess)

    compare_trace([Call(withdrawals.ADDRESS, USER)], prepare)


def test_value_and_storage_roll_back_on_revert():
    state = new_state()
    before = copy_tx_state(state)
    result = execute(
        state,
        Fork.PRAGUE,
        Call(withdrawals.ADDRESS, USER, b"invalid", value=U256(10)),
    )
    assert result.error == Error.REVERT
    assert state == before
    assert not result.logs


def test_static_system_write_is_atomic():
    state = new_state()
    before = copy_tx_state(state)
    call = Call(
        beacon_roots.ADDRESS,
        SYSTEM_ADDRESS,
        b"\xab" * 32,
        timestamp=U256(10),
        is_static=True,
    )
    assert execute(state, Fork.PRAGUE, call).error == Error.STATIC_VIOLATION
    assert state == before


def test_explicit_fork_activation(monkeypatch):
    state = new_state()
    assert withdrawals.ADDRESS not in CONTRACTS[Fork.CANCUN]
    assert beacon_roots.ADDRESS in CONTRACTS[Fork.CANCUN]
    # Exercise the historical handler in the supported Prague frame harness.
    # This selects handler rules, without asserting Cancun VM execution.
    monkeypatch.setitem(
        CONTRACTS[Fork.PRAGUE],
        beacon_roots.ADDRESS,
        CONTRACTS[Fork.CANCUN][beacon_roots.ADDRESS],
    )
    call = Call(
        beacon_roots.ADDRESS, SYSTEM_ADDRESS, word(3), timestamp=U256(5)
    )
    assert execute(state, Fork.PRAGUE, call).error is None
    assert execute(
        state, Fork.PRAGUE, replace(call, caller=USER, data=word(5))
    ).output == word(3)
