"""Compare readable factory logic with pinned EIP-7997 bytecode."""

from importlib.resources import files as runtime_files

import pytest
from ethereum.forks.prague import vm
from ethereum.forks.prague.state_tracker import (
    TransactionState,
    set_account,
    set_code,
)
from ethereum.forks.prague.vm.interpreter import process_message_call
from ethereum.forks.prague.vm.precompiled_contracts.mapping import (
    PRE_COMPILED_CONTRACTS,
)
from ethereum.state import EMPTY_CODE_HASH, Account
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256, Uint

from system_contracts.bytecode import CONTRACT_PACKAGES
from system_contracts.forks.prague.deployment.factory import spec as factory

from .conftest import USER, new_state
from .helpers import Call


def run_factory(state: TransactionState, call: Call, gas=30_000_000):
    block = vm.BlockEnvironment(
        chain_id=U64(1),
        state=state.parent,
        block_gas_limit=Uint(60_000_000),
        block_hashes=[],
        coinbase=USER,
        number=Uint(call.block_number),
        base_fee_per_gas=Uint(0),
        time=call.timestamp,
        prev_randao=Bytes32(b"\0" * 32),
        excess_blob_gas=U64(0),
        parent_beacon_block_root=Bytes32(b"\0" * 32),
    )
    tx = vm.TransactionEnvironment(
        origin=call.caller,
        gas_price=Uint(0),
        gas=Uint(30_000_000),
        access_list_addresses=set(),
        access_list_storage_keys=set(),
        state=state,
        blob_versioned_hashes=(),
        authorizations=(),
        index_in_block=None,
        tx_hash=None,
    )
    message = vm.Message(
        block_env=block,
        tx_env=tx,
        caller=call.caller,
        target=call.address,
        current_target=call.address,
        gas=Uint(gas),
        value=U256(call.value),
        data=call.data,
        code_address=call.address,
        code=factory.RUNTIME,
        depth=Uint(0),
        should_transfer_value=True,
        is_static=call.is_static,
        accessed_addresses=set(),
        accessed_storage_keys=set(),
        disable_precompiles=False,
        parent_evm=None,
    )
    return process_message_call(message)


def factory_state():
    state = new_state()
    set_account(
        state, factory.ADDRESS, Account(Uint(1), U256(0), EMPTY_CODE_HASH)
    )
    set_code(state, factory.ADDRESS, factory.RUNTIME)
    return state


def compare(calls, monkeypatch, gas=30_000_000, prepare=None):
    oracle = factory_state()
    actual = factory_state()
    if prepare is not None:
        prepare(oracle)
        prepare(actual)
    for call in calls:
        expected = run_factory(oracle, call, gas)
        with monkeypatch.context() as patch:
            patch.setitem(
                PRE_COMPILED_CONTRACTS, factory.ADDRESS, factory.execute
            )
            result = run_factory(actual, call, gas)
        assert type(result.error) is type(expected.error)
        assert result.gas_left == expected.gas_left
        assert result.refund_counter == expected.refund_counter
        assert result.return_data == expected.return_data
        assert result.logs == expected.logs
        assert result.accounts_to_delete == expected.accounts_to_delete
        for name in (
            "account_writes",
            "storage_writes",
            "code_writes",
            "storage_clears",
            "transient_storage",
            "created_accounts",
        ):
            assert getattr(actual, name) == getattr(oracle, name)
    return result, actual


# A constructor returns a single STOP byte as runtime.
RETURN_STOP = bytes.fromhex("600060005360016000f3")


@pytest.mark.parametrize(
    "initcode",
    [
        b"",
        b"\x00",
        RETURN_STOP,
        bytes.fromhex("600160005560006000f3"),  # persistent constructor write
        bytes.fromhex("600160005360016000fd"),  # constructor reverts with data
        bytes.fromhex("fe"),  # invalid constructor opcode
        bytes.fromhex("3360005260206000f3"),  # constructor returns CALLER
        bytes.fromhex("3460005260206000f3"),  # constructor returns CALLVALUE
    ],
)
def test_constructor_semantics(initcode, monkeypatch):
    compare(
        [Call(factory.ADDRESS, USER, bytes(32) + initcode, value=U256(7))],
        monkeypatch,
    )


def test_success_then_collision(monkeypatch):
    call = Call(factory.ADDRESS, USER, bytes(32) + RETURN_STOP, value=U256(11))
    result, state = compare([call, call], monkeypatch)
    assert result.error is not None
    assert result.return_data == b""


@pytest.mark.parametrize("size", [0, 1, 31, 32, 33, 63, 64])
def test_calldata_boundaries(size, monkeypatch):
    compare(
        [Call(factory.ADDRESS, USER, bytes(size), value=U256(1))], monkeypatch
    )


def test_static_rejection(monkeypatch):
    compare(
        [Call(factory.ADDRESS, USER, bytes(32) + RETURN_STOP, is_static=True)],
        monkeypatch,
    )


@pytest.mark.parametrize("gas", [0, 20, 37, 100, 32000, 33000, 60000])
def test_gas_boundaries(gas, monkeypatch):
    compare(
        [Call(factory.ADDRESS, USER, bytes(32) + RETURN_STOP, value=U256(1))],
        monkeypatch,
        gas=gas,
    )


def test_distinct_salts(monkeypatch):
    calls = [
        Call(factory.ADDRESS, USER, salt.to_bytes(32, "big") + RETURN_STOP)
        for salt in (0, 1, 2**256 - 1)
    ]
    result, _ = compare(calls, monkeypatch)
    assert result.error is None
    assert len(result.return_data) == 20


def test_prefunded_storage_only_destination(monkeypatch):
    from ethereum.forks.prague.state_tracker import set_storage
    from ethereum.forks.prague.utils.address import (
        compute_create2_contract_address,
    )

    destination = compute_create2_contract_address(
        factory.ADDRESS, Bytes32(bytes(32)), RETURN_STOP
    )

    def prepare(state):
        set_account(
            state, destination, Account(Uint(0), U256(99), EMPTY_CODE_HASH)
        )
        set_storage(state, destination, Bytes32(bytes(32)), U256(42))

    result, state = compare(
        [Call(factory.ADDRESS, USER, bytes(32) + RETURN_STOP)],
        monkeypatch,
        prepare=prepare,
    )
    assert result.error is None
    assert result.return_data == bytes(destination)
    assert destination in state.storage_clears


def test_fixture_source_provenance():
    import hashlib
    import json
    from pathlib import Path

    fixture_dir = Path(__file__).parent / "fixtures"
    fixture = bytes.fromhex(
        runtime_files(CONTRACT_PACKAGES["factory"])
        .joinpath("runtime.hex")
        .read_text()
    )
    provenance = json.loads((fixture_dir / "factory-sources.json").read_text())
    assert factory.RUNTIME == fixture
    assert hashlib.sha256(fixture).hexdigest() == provenance["runtime_sha256"]
