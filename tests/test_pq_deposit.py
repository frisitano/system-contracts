"""Exercise the PQ deposit draft through the EELS call boundary."""

import json
from dataclasses import replace
from functools import partial
from pathlib import Path

import pytest
from eth_abi.abi import encode
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    get_account,
    get_storage,
    set_account,
    set_account_balance,
    set_code,
    set_storage,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256, Uint

from system_contracts import Fork
from system_contracts.bytecode import load_runtime
from system_contracts.drafts.leanxmss.spec import XmssPubkey, XmssSignature
from system_contracts.drafts.validators import pq_deposit as pq
from system_contracts.drafts.validators import pq_registry as registry
from system_contracts.eels import Contract, installed
from system_contracts.utils.helpers import SYSTEM_ADDRESS

from .conftest import CODE, OTHER, USER, new_state
from .helpers import Call, message_for

VECTOR = json.loads(
    (Path(__file__).parent / "fixtures/pq_deposit_vector.json").read_text()
)
ADDRESS = Address(bytes.fromhex(VECTOR["contract_address"]))
REGISTRY_ADDRESS = Address(b"\x67" * 20)
REGISTRY_RUNTIME = load_runtime("pq_registry")
CHAIN_ID = U64(VECTOR["chain_id"])
PRINCIPAL = U256(10**9)
ZERO_VALUE = U256(0)
REQUEST = pq.DepositInput(
    XmssPubkey.decode(bytes.fromhex(VECTOR["public_key"]), byteorder="little"),
    pq.VrfMaterial(bytes.fromhex(VECTOR["vrf_material"])),
    Bytes32(bytes.fromhex(VECTOR["withdrawal_credential"])),
    U64(VECTOR["sweep_threshold_gwei"]),
    U64(1),
    XmssSignature.decode(bytes.fromhex(VECTOR["signature"])),
)


@pytest.fixture(params=["python", "bytecode"])
def deposit_state(monkeypatch, request):
    monkeypatch.setitem(CODE, ADDRESS, b"")
    state = new_state()
    set_account(state, ADDRESS, Account(Uint(1), ZERO_VALUE, EMPTY_CODE_HASH))
    set_storage(
        state, ADDRESS, pq.INHIBITOR_SLOT.to_be_bytes32(), pq.INHIBITOR
    )
    monkeypatch.setitem(CODE, REGISTRY_ADDRESS, REGISTRY_RUNTIME)
    set_account(
        state, REGISTRY_ADDRESS, Account(Uint(1), ZERO_VALUE, EMPTY_CODE_HASH)
    )
    set_code(state, REGISTRY_ADDRESS, REGISTRY_RUNTIME)
    registry.initialize_storage(state, REGISTRY_ADDRESS)
    contracts = {
        ADDRESS: Contract(
            partial(pq.execute, registry_address=REGISTRY_ADDRESS), b""
        )
    }
    if request.param == "python":
        contracts[REGISTRY_ADDRESS] = Contract(
            registry.execute, REGISTRY_RUNTIME
        )
    with installed(Fork.PRAGUE, contracts, verify=False):
        assert grant_deposit_writer(state, True).error is None
        yield state


def call(
    state, data=b"", *, caller=USER, value=ZERO_VALUE, block=1, address=ADDRESS
):
    message = message_for(
        state,
        Call(address, caller, data, value=value, block_number=U256(block)),
    )
    message.block_env.chain_id = CHAIN_ID
    return interpreter.process_message_call(message)


def grant_deposit_writer(state, enabled):
    data = registry.SET_AUTHORITY + encode(
        ("address", "bool"), (ADDRESS, enabled)
    )
    return call(state, data, caller=SYSTEM_ADDRESS, address=REGISTRY_ADDRESS)


def registry_key(key):
    return registry.RegistryKey(key.encode(byteorder="little"))


def set_registry_value(state, key, value):
    data = registry.encode_set_value(registry_key(key), value)
    result = call(state, data, caller=SYSTEM_ADDRESS, address=REGISTRY_ADDRESS)
    assert result.error is None


def get_registry_value(state, key):
    data = registry.encode_get_value(registry_key(key))
    result = call(state, data, address=REGISTRY_ADDRESS)
    assert result.error is None
    return registry.decode_value(result.return_data)


def deposit_data(request=REQUEST):
    return pq.DEPOSIT + request.encode(byteorder="little")


def preregister_data(request=REQUEST):
    record = pq.PreregisterInput(
        request.public_key,
        request.vrf_material,
        request.withdrawal_credential,
        request.sweep_threshold_gwei,
        request.signature,
    )
    return pq.PREREGISTER + record.encode(byteorder="little")


def finalize_data(request=REQUEST):
    record = pq.FinalizePreregistrationInput(
        request.public_key,
        request.vrf_material,
        request.withdrawal_credential,
        request.sweep_threshold_gwei,
        request.amount_gwei,
    )
    return pq.FINALIZE_PREREGISTRATION + record.encode(byteorder="little")


def top_up_data(key):
    return pq.TOP_UP + pq.TopUpInput(key, U64(1)).encode(byteorder="little")


def test_deposit_locks_value_and_duplicate_reverts_before_verification(
    deposit_state, monkeypatch
):
    state = deposit_state
    set_account_balance(state, ADDRESS, U256(123))
    before = copy_tx_state(state)
    assert isinstance(
        call(state, deposit_data(), value=PRINCIPAL).error, Revert
    )
    assert state == before
    assert call(state, caller=SYSTEM_ADDRESS).error is None

    result = call(state, deposit_data(), caller=OTHER, value=PRINCIPAL)
    assert result.error is None
    record = pq.DepositRequest(
        REQUEST.public_key,
        REQUEST.vrf_material,
        REQUEST.withdrawal_credential,
        REQUEST.sweep_threshold_gwei,
        U64(1),
    )
    expected = pq.DEPOSIT + record.encode(byteorder="little")
    assert result.logs[0].data == expected
    assert get_registry_value(state, REQUEST.public_key) == registry.OCCUPIED
    assert get_account(state, ADDRESS).balance == U256(123) + PRINCIPAL
    assert get_account(state, OTHER).balance == U256(10**18) - PRINCIPAL

    def unexpected_verification(*args):
        pytest.fail("duplicate admission reached signature verification")

    monkeypatch.setattr(XmssPubkey, "verify", unexpected_verification)
    before = copy_tx_state(state)
    duplicate = call(state, deposit_data(), value=PRINCIPAL)
    assert isinstance(duplicate.error, Revert) and state == before
    assert not duplicate.logs


def test_migrated_keys_are_seeded_in_registry(deposit_state):
    state = deposit_state
    key = REQUEST.public_key
    unseeded = XmssPubkey(key.parameter, key.root)
    previous_seed = b"\x02" + registry_key(key)
    before = copy_tx_state(state)
    assert isinstance(
        call(state, previous_seed, caller=SYSTEM_ADDRESS).error, Revert
    )
    assert state == before

    set_registry_value(state, key, registry.OCCUPIED)
    assert get_registry_value(state, key) == registry.OCCUPIED
    assert (
        get_storage(state, ADDRESS, pq.INHIBITOR_SLOT.to_be_bytes32())
        == pq.INHIBITOR
    )
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    assert get_storage(
        state, ADDRESS, pq.INHIBITOR_SLOT.to_be_bytes32()
    ) == U256(0)
    assert isinstance(
        call(state, deposit_data(), value=PRINCIPAL).error, Revert
    )
    assert isinstance(
        call(state, top_up_data(unseeded), value=PRINCIPAL).error, Revert
    )
    assert call(state, top_up_data(key), value=PRINCIPAL).error is None


def test_preregistration_and_finalization(deposit_state, monkeypatch):
    state = deposit_state
    key = REQUEST.public_key
    assert isinstance(call(state, preregister_data()).error, Revert)
    assert call(state, caller=SYSTEM_ADDRESS).error is None

    before = copy_tx_state(state)
    invalid_proof = replace(
        REQUEST, sweep_threshold_gwei=REQUEST.sweep_threshold_gwei + U64(1)
    )
    for data, value in (
        (finalize_data(), PRINCIPAL),
        (preregister_data(), PRINCIPAL),
        (preregister_data(invalid_proof), ZERO_VALUE),
        (preregister_data() + b"\0", ZERO_VALUE),
    ):
        assert isinstance(call(state, data, value=value).error, Revert)
        assert state == before

    pending = call(state, preregister_data())
    assert pending.error is None and not pending.logs
    assert pending.return_data == b""
    assert get_account(state, ADDRESS).balance == ZERO_VALUE
    assert (
        get_storage(
            state, ADDRESS, pq.BLOCK_REQUEST_COUNT_SLOT.to_be_bytes32()
        )
        == ZERO_VALUE
    )
    message = pq.deposit_message(
        U256(CHAIN_ID),
        ADDRESS,
        key,
        REQUEST.vrf_material,
        REQUEST.withdrawal_credential,
        REQUEST.sweep_threshold_gwei,
    )
    assert get_registry_value(state, key) == message

    def unexpected_verification(*args):
        pytest.fail("finalization or a duplicate reached proof verification")

    monkeypatch.setattr(XmssPubkey, "verify", unexpected_verification)
    before = copy_tx_state(state)
    for data, value in (
        (preregister_data(), ZERO_VALUE),
        (deposit_data(), PRINCIPAL),
        (top_up_data(key), PRINCIPAL),
        (finalize_data(invalid_proof), PRINCIPAL),
        (finalize_data(), ZERO_VALUE),
        (finalize_data() + b"\0", PRINCIPAL),
    ):
        assert isinstance(call(state, data, value=value).error, Revert)
        assert state == before

    wrong_tail = registry.RegistryValue(message[:-1] + b"\xff")
    set_registry_value(state, key, wrong_tail)
    before = copy_tx_state(state)
    assert isinstance(
        call(state, finalize_data(), value=PRINCIPAL).error, Revert
    )
    assert state == before
    set_registry_value(state, key, registry.RegistryValue(message))

    funded = replace(REQUEST, amount_gwei=U64(2))
    value = PRINCIPAL * U256(2)
    result = call(state, finalize_data(funded), caller=OTHER, value=value)
    assert result.error is None and len(result.logs) == 1
    expected = pq.DepositRequest(
        funded.public_key,
        funded.vrf_material,
        funded.withdrawal_credential,
        funded.sweep_threshold_gwei,
        funded.amount_gwei,
    )
    assert result.logs[0].data == pq.DEPOSIT + expected.encode(
        byteorder="little"
    )
    assert get_account(state, ADDRESS).balance == value
    assert get_registry_value(state, key) == registry.OCCUPIED
    assert isinstance(
        call(state, finalize_data(), value=PRINCIPAL).error, Revert
    )


def test_preregistration_does_not_consume_funding_capacity(deposit_state):
    state = deposit_state
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    count_slot = pq.BLOCK_REQUEST_COUNT_SLOT.to_be_bytes32()
    set_storage(state, ADDRESS, count_slot, U256(pq.MAX_REQUESTS_PER_BLOCK))
    result = call(state, preregister_data())
    assert result.error is None and not result.logs
    assert get_storage(state, ADDRESS, count_slot) == U256(
        pq.MAX_REQUESTS_PER_BLOCK
    )

    before = copy_tx_state(state)
    assert isinstance(
        call(state, finalize_data(), value=PRINCIPAL).error, Revert
    )
    assert state == before
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    assert call(state, finalize_data(), value=PRINCIPAL).error is None


@pytest.mark.parametrize("reserved", [registry.UNUSED, registry.OCCUPIED])
def test_preregistration_rejects_reserved_values(
    deposit_state, monkeypatch, reserved
):
    state = deposit_state
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    monkeypatch.setattr(pq, "signed_message", lambda *_: reserved)
    before = copy_tx_state(state)
    result = call(state, preregister_data())
    assert isinstance(result.error, Revert)
    assert result.error.args == ("reserved preregistration commitment",)
    assert state == before


def test_registry_write_failure_rolls_back_deposit(deposit_state):
    state = deposit_state
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    assert grant_deposit_writer(state, False).error is None
    before = copy_tx_state(state)
    result = call(state, deposit_data(), value=PRINCIPAL)
    assert isinstance(result.error, Revert)
    assert not result.logs and state == before
    assert get_registry_value(state, REQUEST.public_key) == registry.UNUSED


def test_signature_and_invalid_principal_leave_key_unoccupied(deposit_state):
    state = deposit_state
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    before = copy_tx_state(state)
    wrong_threshold = replace(REQUEST, sweep_threshold_gwei=U64(1))
    unsigned_credential_change = replace(
        REQUEST, withdrawal_credential=Bytes32(bytes(32))
    )
    for request, value in (
        (wrong_threshold, PRINCIPAL),
        (unsigned_credential_change, PRINCIPAL),
        (replace(REQUEST, amount_gwei=U64(0)), ZERO_VALUE),
        (replace(REQUEST, amount_gwei=U64(2)), PRINCIPAL),
        (REQUEST, ZERO_VALUE),
        (REQUEST, PRINCIPAL + U256(1)),
    ):
        assert isinstance(
            call(state, deposit_data(request), value=value).error, Revert
        )
        assert state == before
    assert get_registry_value(state, REQUEST.public_key) == registry.UNUSED


def test_requests_share_a_block_cap_without_queue_storage(
    deposit_state,
):
    state = deposit_state
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    initial = call(state, deposit_data(), value=PRINCIPAL)
    assert initial.error is None
    assert len(initial.logs) == 1
    assert initial.logs[0].address == ADDRESS
    assert initial.logs[0].data[:1] == pq.DEPOSIT

    stored = dict(copy_tx_state(state).storage_writes[ADDRESS])
    count_slot = pq.BLOCK_REQUEST_COUNT_SLOT.to_be_bytes32()
    data = top_up_data(REQUEST.public_key)
    top_up = pq.TOP_UP + pq.TopUpRequest(REQUEST.public_key, U64(1)).encode(
        byteorder="little"
    )
    for _ in range(pq.MAX_REQUESTS_PER_BLOCK - 1):
        result = call(state, data, value=PRINCIPAL)
        assert result.error is None
        assert len(result.logs) == 1
        assert result.logs[0].address == ADDRESS
        assert result.logs[0].data == top_up

    before = copy_tx_state(state)
    excess = call(state, data, value=PRINCIPAL)
    assert isinstance(excess.error, Revert)
    assert not excess.logs and state == before
    stored[count_slot] = U256(pq.MAX_REQUESTS_PER_BLOCK)
    assert state.storage_writes[ADDRESS] == stored
    assert get_account(state, ADDRESS).balance == (
        PRINCIPAL * U256(pq.MAX_REQUESTS_PER_BLOCK)
    )

    end_of_block = call(state, caller=SYSTEM_ADDRESS)
    assert end_of_block.error is None
    assert not end_of_block.logs and end_of_block.return_data == b""
    assert get_storage(state, ADDRESS, count_slot) == ZERO_VALUE

    next_block = call(state, data, value=PRINCIPAL, block=2)
    assert next_block.error is None and next_block.logs[0].data == top_up
    stored[count_slot] = U256(1)
    assert state.storage_writes[ADDRESS] == stored


def test_log_failure_rolls_back_reservation_and_payment(
    deposit_state, monkeypatch
):
    state = deposit_state
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    key = REQUEST.public_key
    assert call(state, preregister_data()).error is None
    pending = get_registry_value(state, key)
    before = copy_tx_state(state)

    def fail_log(*args):
        raise Revert("forced log failure")

    monkeypatch.setattr(pq, "emit_log", fail_log)
    assert isinstance(
        call(state, finalize_data(), value=PRINCIPAL).error, Revert
    )
    assert state == before
    assert get_registry_value(state, key) == pending


def test_deposit_forwards_opaque_signed_credential(deposit_state, monkeypatch):
    state = deposit_state
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    credential = Bytes32(b"\x7f" * 32)
    request = replace(REQUEST, withdrawal_credential=credential)
    expected_message = pq.deposit_message(
        U256(CHAIN_ID),
        ADDRESS,
        request.public_key,
        request.vrf_material,
        credential,
        request.sweep_threshold_gwei,
    )

    def verify(key, message, signature):
        assert key == request.public_key
        assert message == expected_message
        assert signature == request.signature
        return True

    monkeypatch.setattr(XmssPubkey, "verify", verify)
    result = call(state, deposit_data(request), value=PRINCIPAL)
    assert result.error is None
    record = pq.DepositRequest.decode(
        result.logs[0].data[1:], byteorder="little"
    )
    assert record.withdrawal_credential == credential


def test_funder_can_choose_deposit_amount(deposit_state):
    state = deposit_state
    assert call(state, caller=SYSTEM_ADDRESS).error is None
    request = replace(REQUEST, amount_gwei=U64(2))
    value = PRINCIPAL * U256(2)
    result = call(state, deposit_data(request), caller=OTHER, value=value)
    assert result.error is None
    record = pq.DepositRequest.decode(
        result.logs[0].data[1:], byteorder="little"
    )
    assert record.amount_gwei == U64(2)
    assert get_account(state, OTHER).balance == U256(10**18) - value
