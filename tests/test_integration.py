"""Check integrated EELS-frame routing and fixed-block coverage."""

import json
from dataclasses import replace
from pathlib import Path

import pytest
from ethereum.crypto.hash import keccak256
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    set_account,
    set_code,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.state import EMPTY_CODE_HASH, Account
from ethereum_types.numeric import U256, Uint

from system_contracts import Fork
from system_contracts.bytecode import CODE
from system_contracts.eels import (
    CANONICAL,
    INFRASTRUCTURE,
    Contract,
    installed,
)
from system_contracts.forks.amsterdam.builders.deposits import (
    spec as builder_deposits,
)
from system_contracts.forks.amsterdam.builders.exits import (
    spec as builder_exits,
)
from system_contracts.forks.muir_glacier.validators.deposit import (
    spec as deposit,
)
from system_contracts.forks.prague.deployment.factory import spec as factory
from system_contracts.primitives import write_storage
from system_contracts.runtime import BUILDER_REFERENCES

from .conftest import CODE as FIXTURE_CODE
from .conftest import USER, new_state
from .helpers import Call, message_for
from .test_deposit import VALUE, calldata, h


def test_inventory_matches_all_eight_runtime_fixtures():
    root = Path(__file__).parents[1]
    inventory = json.loads((root / "api/mainnet-inventory.json").read_text())
    assert len(inventory["accounts"]) == 8
    for account in inventory["accounts"]:
        code = bytes.fromhex((root / account["fixture"]).read_text())
        assert len(code) == account["code_bytes"]
        assert "0x" + keccak256(code).hex() == account["code_keccak256"]
    assert builder_deposits.ADDRESS not in CANONICAL
    assert builder_exits.ADDRESS not in CANONICAL
    assert set(BUILDER_REFERENCES) == {
        builder_deposits.ADDRESS,
        builder_exits.ADDRESS,
    }


@pytest.mark.parametrize("data,value", [(calldata(), VALUE), (b"bad", 0)])
def test_deposit_through_verified_real_eels_frames(data, value):
    state = new_state()
    set_account(state, USER, Account(Uint(1), U256(10**25), EMPTY_CODE_HASH))
    # Deployment's constructor initializes empty Merkle subtrees.
    message = message_for(state, Call(deposit.ADDRESS, USER))

    def initialize(evm):
        zero = bytes(32)
        for height in range(32):
            write_storage(evm, U256(33 + height), U256.from_be_bytes(zero))
            zero = h(zero + zero)

    with installed(
        Fork.PRAGUE,
        {deposit.ADDRESS: Contract(initialize, CODE["deposit"])},
        verify=False,
    ):
        interpreter.process_message_call(message)
    oracle_state = copy_tx_state(state)
    call = Call(deposit.ADDRESS, USER, data, U256(value))
    oracle = interpreter.process_message_call(message_for(oracle_state, call))
    with installed(Fork.PRAGUE):
        actual = interpreter.process_message_call(message_for(state, call))
    assert type(actual.error) is type(oracle.error)
    assert actual.return_data == oracle.return_data
    assert actual.logs == oracle.logs
    assert actual.gas_left == oracle.gas_left
    assert state == oracle_state


@pytest.mark.parametrize("verify", [False, True])
def test_factory_uses_same_evm_executor_adapter(monkeypatch, verify):
    state = new_state()
    set_code(state, factory.ADDRESS, factory.RUNTIME)
    monkeypatch.setitem(FIXTURE_CODE, factory.ADDRESS, factory.RUNTIME)
    # Constructor returns one STOP byte.
    data = bytes(32) + bytes.fromhex("6001600c60003960016000f300")
    call = Call(factory.ADDRESS, USER, data)
    oracle_state = copy_tx_state(state)
    oracle = interpreter.process_message_call(message_for(oracle_state, call))
    with installed(Fork.PRAGUE, INFRASTRUCTURE, verify=verify):
        actual = interpreter.process_message_call(message_for(state, call))
    assert actual.error is None and oracle.error is None
    assert actual.return_data == oracle.return_data
    assert actual.gas_left == oracle.gas_left
    assert state == oracle_state


def test_native_callback_removed_before_disabled_nested_frame():
    state = new_state()
    message = message_for(state, Call(deposit.ADDRESS, USER, deposit.GET_ROOT))
    calls = []

    def handler(evm):
        calls.append(evm.message.caller)
        nested = replace(evm.message, disable_precompiles=True)
        # This must execute ordinary deposit bytecode, not skip its runtime.
        result = interpreter.process_message(nested)
        assert result.error is None
        assert len(result.output) == 32
        evm.output = result.output

    with installed(
        Fork.PRAGUE,
        {deposit.ADDRESS: Contract(handler, CODE["deposit"])},
        verify=False,
    ):
        result = interpreter.process_message_call(message)
    assert result.error is None
    assert len(result.return_data) == 32
    assert len(calls) == 1
