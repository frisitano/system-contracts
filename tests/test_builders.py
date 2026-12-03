"""Compare deployed builder runtimes with gas-independent handlers in EELS."""

import hashlib
import json
from importlib.resources import files as runtime_files
from pathlib import Path

import pytest
from ethereum.forks.prague.state_tracker import copy_tx_state, set_account
from ethereum.state import EMPTY_CODE_HASH, Account
from ethereum_types.numeric import U256, Uint

from system_contracts import CONTRACTS, SYSTEM_ADDRESS, Fork
from system_contracts.bytecode import CONTRACT_PACKAGES
from system_contracts.forks.amsterdam.builders.deposits import (
    spec as builder_deposits,
)
from system_contracts.forks.amsterdam.builders.exits import (
    spec as builder_exits,
)
from system_contracts.forks.amsterdam.builders.queue import INHIBITOR

from .conftest import CODE, OTHER, USER, new_state
from .evm import run_bytecode
from .helpers import Call, Storage, execute, word

MODULES = [builder_deposits, builder_exits]
RUNTIME_NAMES = {
    builder_deposits: "builder_deposits",
    builder_exits: "builder_exits",
}
FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def isolated_builder_dispatch(monkeypatch):
    """Select handlers only for these isolated Prague-opcode VM comparisons.

    This temporary test registration does not activate block processing or
    assert that Amsterdam is live on mainnet.
    """
    for module in MODULES:
        name = RUNTIME_NAMES[module]
        code = bytes.fromhex(
            runtime_files(CONTRACT_PACKAGES[name])
            .joinpath("runtime.hex")
            .read_text()
        )
        monkeypatch.setitem(CODE, module.ADDRESS, code)
        monkeypatch.setitem(
            CONTRACTS[Fork.PRAGUE], module.ADDRESS, module.execute
        )


def compare(calls, prepare=None):
    """Compare success, data, logs and every modeled write after each call."""
    reference = new_state()
    for caller in [USER, OTHER, SYSTEM_ADDRESS]:
        set_account(
            reference, caller, Account(Uint(1), U256(10**30), EMPTY_CODE_HASH)
        )
    if prepare:
        prepare(reference)
    bytecode = copy_tx_state(reference)
    results = []
    for call in calls:
        actual = execute(reference, Fork.PRAGUE, call)
        expected = run_bytecode(bytecode, call)
        assert (actual.error is None) == (expected.error is None)
        assert actual.output == expected.return_data
        assert actual.logs == expected.logs
        assert reference.storage_writes == bytecode.storage_writes
        assert reference.account_writes == bytecode.account_writes
        results.append(actual)
    return reference, results


def deposit(amount=10**9, prefix=0xB0, signature=None):
    """Build a patterned raw record with a big-endian uint64 gwei amount."""
    return (
        bytes(range(48))
        + bytes([prefix])
        + bytes(range(31))
        + amount.to_bytes(8, "big")
        + (bytes(range(96)) if signature is None else signature)
    )


def request(module, caller=USER, payload=None, value=None, **kwargs):
    if payload is None:
        payload = deposit() if module == builder_deposits else bytes(range(48))
    if value is None:
        value = 10**18 + 1000 if module == builder_deposits else 1000
    return Call(module.ADDRESS, caller, payload, value=U256(value), **kwargs)


def test_fixture_provenance():
    sources = json.loads((FIXTURES / "builders-sources.json").read_text())
    for name, source in sources.items():
        code = bytes.fromhex(
            runtime_files(CONTRACT_PACKAGES[name])
            .joinpath("runtime.hex")
            .read_text()
        )
        assert hashlib.sha256(code).hexdigest() == source["sha256"]
        assert source["mainnet_block"] == 26548293


@pytest.mark.parametrize("module", MODULES)
def test_admission_and_serialization(module):
    address = module.ADDRESS
    state, results = compare(
        [request(module), Call(address, SYSTEM_ADDRESS), Call(address, USER)]
    )
    payload = deposit() if module == builder_deposits else bytes(range(48))
    expected = (
        payload[:80] + payload[80:88][::-1] + payload[88:]
        if module == builder_deposits
        else bytes(USER) + payload
    )
    assert results[1].output == expected
    assert results[0].logs[0].data == (
        payload if module == builder_deposits else bytes(USER) + payload
    )
    ctx = Storage(state, Call(address, USER))
    assert ctx.sload(1) == ctx.sload(2) == ctx.sload(3) == 0
    assert ctx.sload(4) != 0  # Dequeued storage remains in place.


@pytest.mark.parametrize("module", MODULES)
def test_backlog_fees_and_inhibit_drain_reenable(module):
    address = module.ADDRESS
    calls = []
    for index in range(module.MAX_REQUESTS_PER_BLOCK + 3):
        calls += [
            request(module, caller=USER if index % 2 else OTHER),
            Call(address, USER),
        ]
    calls += [
        Call(address, SYSTEM_ADDRESS, b"disable"),
        Call(address, USER),
        request(module),
        Call(address, SYSTEM_ADDRESS, b"continue draining"),
        Call(address, SYSTEM_ADDRESS),
        Call(address, USER),
        request(module),
        Call(address, SYSTEM_ADDRESS),
    ]
    _, results = compare(calls)
    record_size = 184 if module == builder_deposits else 68
    system_index = 2 * (module.MAX_REQUESTS_PER_BLOCK + 3)
    assert len(results[system_index].output) == (
        record_size * module.MAX_REQUESTS_PER_BLOCK
    )
    assert len(results[system_index + 3].output) == record_size * 3
    assert results[system_index + 1].error is not None
    assert results[system_index + 2].error is not None
    assert results[system_index + 5].output == word(1)
    # The count-inclusive fee rises within one block, before any system call.
    assert int.from_bytes(results[system_index - 1].output) > 1


@pytest.mark.parametrize("module", MODULES)
@pytest.mark.parametrize("size", [1, 47, 49, 183, 185])
def test_bad_lengths_and_value_rollback(module, size):
    _, results = compare(
        [request(module, payload=bytes(size)), Call(module.ADDRESS, USER)]
    )
    assert results[0].error is not None
    assert results[1].output == word(1)
    assert not results[0].logs


@pytest.mark.parametrize("module", MODULES)
def test_fee_query_value_and_underpayment(module):
    _, results = compare(
        [Call(module.ADDRESS, USER, value=U256(1)), request(module, value=0)]
    )
    assert all(result.error is not None for result in results)


@pytest.mark.parametrize("amount", [0, 10**9 - 1, 10**9, 2**64 - 1])
def test_deposit_amount_boundaries(amount):
    value = amount * 10**9 + 1
    _, results = compare(
        [request(builder_deposits, payload=deposit(amount), value=value)]
    )
    assert (results[0].error is None) == (amount >= 10**9)


@pytest.mark.parametrize("value", [1, 10**18 - 1, 10**18, 10**18 + 1])
def test_deposit_stake_and_fee(value):
    _, results = compare([request(builder_deposits, value=value)])
    assert (results[0].error is None) == (value >= 10**18 + 1)


@pytest.mark.parametrize("prefix", [0, 1, 0xB0, 0xFF])
def test_deposit_el_does_not_verify_prefix_or_bls(prefix):
    _, results = compare(
        [
            request(
                builder_deposits,
                payload=deposit(prefix=prefix, signature=bytes(96)),
            )
        ]
    )
    assert results[0].error is None


@pytest.mark.parametrize("module", MODULES)
def test_constructor_inhibitor_and_static_rollback(module):
    def prepare(state):
        Storage(state, Call(module.ADDRESS, USER)).sstore(0, INHIBITOR)

    _, results = compare(
        [
            Call(module.ADDRESS, USER),
            request(module),
            Call(module.ADDRESS, SYSTEM_ADDRESS, is_static=True),
            Call(module.ADDRESS, USER),
            Call(module.ADDRESS, SYSTEM_ADDRESS),
            Call(module.ADDRESS, USER, is_static=True),
            request(module, is_static=True),
            request(module),
            Call(module.ADDRESS, SYSTEM_ADDRESS, is_static=True),
            Call(module.ADDRESS, SYSTEM_ADDRESS),
        ],
        prepare,
    )
    assert all(results[i].error is not None for i in [0, 1, 2, 3, 6, 8])
    assert results[5].output == word(1)
    assert results[9].output


@pytest.mark.parametrize("module", MODULES)
@pytest.mark.parametrize(
    "excess,count", [(17, 0), (34, 20), (100, 1), (0, 40)]
)
def test_fee_state_and_inhibitor_reset(module, excess, count):
    def prepare(state):
        ctx = Storage(state, Call(module.ADDRESS, USER))
        ctx.sstore(0, excess)
        ctx.sstore(1, count)

    compare(
        [
            Call(module.ADDRESS, USER),
            Call(module.ADDRESS, SYSTEM_ADDRESS, b"x"),
            Call(module.ADDRESS, SYSTEM_ADDRESS),
            Call(module.ADDRESS, USER),
        ],
        prepare,
    )


@pytest.mark.parametrize("module", MODULES)
def test_system_value_and_nonempty_inhibition(module):
    _, results = compare(
        [
            request(module),
            Call(module.ADDRESS, SYSTEM_ADDRESS, b"x", value=U256(3)),
            Call(module.ADDRESS, USER),
            Call(module.ADDRESS, SYSTEM_ADDRESS, value=U256(2)),
            Call(module.ADDRESS, USER),
        ]
    )
    assert results[1].output
    assert results[2].error is not None
    assert results[4].output == word(1)


@pytest.mark.parametrize("module", MODULES)
def test_empty_system_call_resets_inhibitor_without_adding_count(module):
    def prepare(state):
        ctx = Storage(state, Call(module.ADDRESS, USER))
        ctx.sstore(0, INHIBITOR)
        ctx.sstore(1, 50)

    state, _ = compare([Call(module.ADDRESS, SYSTEM_ADDRESS)], prepare)
    ctx = Storage(state, Call(module.ADDRESS, USER))
    assert ctx.sload(0) == ctx.sload(1) == 0


@pytest.mark.parametrize("module", MODULES)
def test_fee_word_addition_wrap(module):
    def prepare(state):
        ctx = Storage(state, Call(module.ADDRESS, USER))
        ctx.sstore(0, INHIBITOR - U256(1))
        ctx.sstore(1, module.TARGET_REQUESTS_PER_BLOCK + 3)

    _, results = compare([Call(module.ADDRESS, USER)], prepare)
    assert results[0].output == word(1)
