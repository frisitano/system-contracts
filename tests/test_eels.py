"""Exercise real EELS frames through the scoped verification hook."""

from dataclasses import replace

import pytest
from ethereum.forks.prague import vm
from ethereum.forks.prague.state_tracker import (
    TransactionState,
    copy_tx_state,
    set_code,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.state import Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256, Uint

from system_contracts import SYSTEM_ADDRESS, Call, Fork
from system_contracts.eels import CANONICAL, Contract, installed
from system_contracts.forks.prague import (
    beacon_roots,
    consolidations,
    history,
    withdrawals,
)

from .conftest import CODE, OTHER, USER, new_state


def message_for(state: TransactionState, call: Call):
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
        gas=Uint(30_000_000),
        value=U256(call.value),
        data=call.data,
        code_address=call.address,
        code=CODE[call.address],
        depth=Uint(0),
        should_transfer_value=True,
        is_static=call.is_static,
        accessed_addresses=set(),
        accessed_storage_keys=set(),
        disable_precompiles=False,
        parent_evm=None,
    )
    return message


@pytest.mark.parametrize(
    "call",
    [
        Call(
            beacon_roots.ADDRESS, SYSTEM_ADDRESS, b"a" * 32, timestamp=U256(42)
        ),
        Call(history.ADDRESS, SYSTEM_ADDRESS, b"b" * 32, block_number=U256(4)),
        Call(consolidations.ADDRESS, USER, bytes(96), value=U256(1)),
        Call(withdrawals.ADDRESS, USER),
        Call(withdrawals.ADDRESS, USER, bytes(56), value=U256(1)),
        Call(withdrawals.ADDRESS, USER, b"bad", value=U256(7)),
        Call(
            withdrawals.ADDRESS, USER, bytes(56), value=U256(1), is_static=True
        ),
    ],
)
def test_actual_message_call_matches_oracle(call):
    expected_state = new_state()
    actual_state = copy_tx_state(expected_state)
    expected = interpreter.process_message_call(
        message_for(expected_state, call)
    )
    with installed(Fork.PRAGUE):
        actual = interpreter.process_message_call(
            message_for(actual_state, call)
        )
    assert actual.gas_left == expected.gas_left
    assert type(actual.error) is type(expected.error)
    assert actual.return_data == expected.return_data
    assert actual.logs == expected.logs
    assert actual.refund_counter == expected.refund_counter
    assert actual_state == expected_state


def test_oog_rolls_back_value_and_storage():
    state = new_state()
    before = copy_tx_state(state)
    message = message_for(
        state, Call(withdrawals.ADDRESS, USER, bytes(56), value=U256(1))
    )
    message.gas = Uint(100)
    with installed(Fork.PRAGUE):
        result = interpreter.process_message_call(message)
    assert result.error is not None
    assert result.gas_left == 0
    assert state == before


def test_guard_mismatch_and_exception_restore():
    original = interpreter.process_message
    state = new_state()
    call = Call(withdrawals.ADDRESS, USER)
    message = message_for(state, call)
    message.code = b"\x00"
    with pytest.raises(ValueError), installed(Fork.PRAGUE):
        interpreter.process_message_call(message)
    assert interpreter.process_message is original
    set_code(state, call.address, b"\x00")
    message = message_for(state, call)
    with pytest.raises(ValueError), installed(Fork.PRAGUE):
        interpreter.process_message_call(message)
    assert interpreter.process_message is original


def test_handler_mismatch_restores_state():
    state = new_state()
    before = copy_tx_state(state)
    contract = CANONICAL[withdrawals.ADDRESS]
    selected = {
        withdrawals.ADDRESS: Contract(lambda ctx: b"wrong", contract.code)
    }
    with pytest.raises(RuntimeError), installed(Fork.PRAGUE, selected):
        interpreter.process_message_call(
            message_for(state, Call(withdrawals.ADDRESS, USER))
        )
    assert state == before


def test_nested_scope_and_explicit_fork():
    with pytest.raises(ValueError), installed(Fork.CANCUN):
        pass
    with installed(Fork.PRAGUE):
        with pytest.raises(RuntimeError), installed(Fork.PRAGUE):
            pass


def test_unrecognized_and_builtin_precompile():
    for address, code, data in [
        (OTHER, b"\x00", b""),
        (Address((4).to_bytes(20, "big")), b"", b"identity"),
    ]:
        message = message_for(new_state(), Call(withdrawals.ADDRESS, USER))
        message = replace(
            message,
            target=address,
            current_target=address,
            code_address=address,
            code=code,
            data=data,
        )
        with installed(Fork.PRAGUE):
            result = interpreter.process_message_call(message)
        assert result.error is None
        assert result.return_data == data


def test_delegated_frame_uses_bytecode_without_handler():
    def forbidden(ctx):
        raise AssertionError("must not dispatch delegated frame")

    contract = CANONICAL[withdrawals.ADDRESS]
    selected = {withdrawals.ADDRESS: Contract(forbidden, contract.code)}
    message = message_for(new_state(), Call(withdrawals.ADDRESS, USER))
    message = replace(message, target=OTHER, current_target=OTHER)
    with installed(Fork.PRAGUE, selected):
        result = interpreter.process_message_call(message)
    assert result.error is None


def test_nested_call_enters_handler_and_outer_revert_rolls_back():
    state = new_state()
    calls = []
    contract = CANONICAL[withdrawals.ADDRESS]

    def tracked(ctx):
        calls.append(ctx.call.caller)
        return contract.handler(ctx)

    # CALL with a payable 56-byte request, then outer REVERT.
    code = (
        bytes.fromhex("5f5f60385f600173")
        + bytes(withdrawals.ADDRESS)
        + bytes.fromhex("620186a0f1505f5ffd")
    )
    message = message_for(state, Call(withdrawals.ADDRESS, USER))
    message = replace(
        message,
        target=OTHER,
        current_target=OTHER,
        code_address=OTHER,
        code=code,
    )
    before = copy_tx_state(state)
    selected = {withdrawals.ADDRESS: Contract(tracked, contract.code)}
    with installed(Fork.PRAGUE, selected):
        result = interpreter.process_message_call(message)
    assert result.error is not None
    assert calls == [OTHER]
    assert state == before


def test_bundled_runtime_matches_pinned_fixtures():
    assert {
        address: contract.code for address, contract in CANONICAL.items()
    } == CODE


def test_disabled_frame_does_not_dispatch_python():
    def forbidden(ctx):
        raise AssertionError("disabled frame entered handler")

    contract = CANONICAL[withdrawals.ADDRESS]
    selected = {withdrawals.ADDRESS: Contract(forbidden, contract.code)}
    message = message_for(new_state(), Call(withdrawals.ADDRESS, USER))
    message.disable_precompiles = True
    with installed(Fork.PRAGUE, selected):
        result = interpreter.process_message_call(message)
    assert result.error is None


def test_builtin_override_is_rejected():
    identity = Address((4).to_bytes(20, "big"))
    with (
        pytest.raises(ValueError),
        installed(Fork.PRAGUE, {identity: Contract(lambda ctx: b"", b"")}),
    ):
        pass


def test_concurrent_interpreter_entry_is_rejected():
    from concurrent.futures import ThreadPoolExecutor

    message = message_for(new_state(), Call(withdrawals.ADDRESS, USER))
    with installed(Fork.PRAGUE), ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(interpreter.process_message_call, message)
        with pytest.raises(RuntimeError, match="concurrent EELS"):
            future.result()
