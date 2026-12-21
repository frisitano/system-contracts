"""Compare EIP-8483 registration requests with pinned sys-asm bytecode."""

import json
from pathlib import Path

import pytest
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    get_storage,
    set_storage,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256

from system_contracts import Fork
from system_contracts.bytecode import load_runtime
from system_contracts.drafts import registration
from system_contracts.drafts.builders import pq_registration as builder
from system_contracts.drafts.leanxmss.spec import XmssSignature
from system_contracts.drafts.validators import pq_registration as validator
from system_contracts.eels import Contract, installed
from system_contracts.utils.fees import INHIBITOR
from system_contracts.utils.helpers import SYSTEM_ADDRESS
from system_contracts.utils.queue import HEAD_SLOT, TAIL_SLOT

from .conftest import CODE, OTHER, USER, new_state
from .helpers import Call, message_for, word

VECTORS = json.loads(
    (
        Path(__file__).parent / "fixtures/pq_registration_vectors.json"
    ).read_text()
)
ADDRESS = Address(b"\xbd" * 20)
VERIFIER_ADDRESS = Address(
    bytes.fromhex("55a0529f56631235589839885be55f8a40f704f8")
)
CHAIN_ID = U64(VECTORS["chainId"])
ZERO_VALUE = U256(0)


@pytest.fixture(params=["validator", "builder"])
def role(request):
    return validator if request.param == "validator" else builder


def setup(role, monkeypatch):
    name = "validator" if role is validator else "builder"
    runtime = load_runtime(f"pq_{name}_registration")
    monkeypatch.setitem(CODE, ADDRESS, runtime)
    monkeypatch.setitem(
        CODE, VERIFIER_ADDRESS, load_runtime("leanxmss_current")
    )
    return new_state(), Contract(role.execute, runtime)


def run(
    state, contract, data=b"", caller=USER, value=ZERO_VALUE, chain_id=CHAIN_ID
):
    message = message_for(state, Call(ADDRESS, caller, data, value=value))
    message.block_env.chain_id = chain_id
    with installed(Fork.PRAGUE, {ADDRESS: contract}):
        return interpreter.process_message_call(message)


def request_data(role, index=0):
    vector = VECTORS["proofs"][index]
    prefix = bytes.fromhex(vector["blsPubkey"] + vector["xmssPubkey"])
    if role is validator:
        prefix += bytes(range(40)) + b"\x34\x12"
    return prefix + bytes.fromhex(vector["signature"]), USER + prefix


@pytest.mark.parametrize("index", [0, 1])
def test_registration_admission_and_drain(role, monkeypatch, index):
    state, contract = setup(role, monkeypatch)
    data, record = request_data(role, index)
    assert len(data) == role.REQUEST_LENGTH
    assert run(state, contract).return_data == word(registration.FEE)
    output = run(state, contract, data, value=registration.FEE)
    assert output.error is None
    assert output.logs[0].data == record
    assert len(record) == role.RECORD_LENGTH
    assert run(state, contract, caller=SYSTEM_ADDRESS).return_data == record
    assert run(state, contract, caller=SYSTEM_ADDRESS).return_data == b""


def test_bad_proof_wrong_chain_and_underpayment_revert(role, monkeypatch):
    state, contract = setup(role, monkeypatch)
    data, _ = request_data(role)
    bad_proof = data[:-1] + bytes([data[-1] ^ 1])
    before = copy_tx_state(state)
    for payload, fee, chain_id in (
        (bad_proof, registration.FEE, CHAIN_ID),
        (data, registration.FEE, CHAIN_ID + U64(1)),
        (data, registration.FEE - U256(1), CHAIN_ID),
        (data[:-1], registration.FEE, CHAIN_ID),
        (data + b"\0", registration.FEE, CHAIN_ID),
        (b"", registration.FEE, CHAIN_ID),
    ):
        assert isinstance(
            run(state, contract, payload, value=fee, chain_id=chain_id).error,
            Revert,
        )
        assert state == before


def test_inhibitor_and_slot_one(role, monkeypatch):
    state, contract = setup(role, monkeypatch)
    data, record = request_data(role)
    set_storage(state, ADDRESS, Bytes32(word(1)), U256(9))
    assert run(state, contract, data, value=registration.FEE).error is None
    assert (
        run(state, contract, b"disable", SYSTEM_ADDRESS).return_data == record
    )
    assert get_storage(state, ADDRESS, Bytes32(word(0))) == INHIBITOR
    assert isinstance(run(state, contract).error, Revert)
    assert run(state, contract, caller=SYSTEM_ADDRESS).error is None
    assert run(state, contract).return_data == word(registration.FEE)
    assert get_storage(state, ADDRESS, Bytes32(word(1))) == U256(9)


def test_fifo_limit(role, monkeypatch):
    state, contract = setup(role, monkeypatch)
    data, record = request_data(role)
    assert run(state, contract, data, value=registration.FEE).error is None
    # Extend the queue with zero-filled records to exercise the drain cap.
    set_storage(state, ADDRESS, Bytes32(word(TAIL_SLOT)), U256(1025))
    output = run(state, contract, caller=SYSTEM_ADDRESS)
    assert output.error is None
    assert output.return_data.startswith(record)
    assert len(output.return_data) == 1024 * role.RECORD_LENGTH
    assert get_storage(state, ADDRESS, Bytes32(word(HEAD_SLOT))) == U256(1024)
    assert len(run(state, contract, caller=SYSTEM_ADDRESS).return_data) == (
        role.RECORD_LENGTH
    )
    assert get_storage(state, ADDRESS, Bytes32(word(TAIL_SLOT))) == U256(0)


def test_validator_consolidation_and_marker(monkeypatch):
    state, contract = setup(validator, monkeypatch)
    key = bytes([1]) * 48
    target = bytes([2]) * 48
    payload = key + bytes(32) + target
    invalid = key + bytes([1]) + bytes(31) + target
    assert isinstance(
        run(state, contract, invalid, value=registration.FEE).error, Revert
    )
    output = run(state, contract, payload, value=registration.FEE)
    assert output.error is None
    assert output.logs[0].data == USER + payload + bytes(2)
    assert run(state, contract, caller=SYSTEM_ADDRESS).return_data == (
        USER + payload + bytes(2)
    )


@pytest.mark.parametrize("field", ["bls_key", "xmss_key", "leaf", "proof"])
def test_tampered_field_reverts_atomically(role, monkeypatch, field):
    state, contract = setup(role, monkeypatch)
    data = bytearray(request_data(role)[0])
    proof_offset = len(data) - XmssSignature.byte_length()
    offset = {
        "bls_key": 0,
        "xmss_key": 48,
        "leaf": proof_offset,
        "proof": proof_offset + 24,
    }[field]
    data[offset] ^= 0x80
    before = copy_tx_state(state)
    result = run(state, contract, bytes(data), value=registration.FEE)
    assert isinstance(result.error, Revert)
    assert not result.logs and state == before


def test_registration_fifo_and_relay(role, monkeypatch):
    state, contract = setup(role, monkeypatch)
    first, first_record = request_data(role, 0)
    second, second_record = request_data(role, 1)
    assert run(state, contract, first, value=registration.FEE).error is None
    second_result = run(
        state, contract, second, OTHER, registration.FEE + U256(1)
    )
    assert second_result.error is None
    relayed_record = OTHER + second_record[20:]
    assert second_result.logs[0].data == relayed_record
    output = run(state, contract, caller=SYSTEM_ADDRESS)
    assert output.return_data == first_record + relayed_record


def test_validator_threshold_and_opaque_material_are_outside_proof(
    monkeypatch,
):
    state, contract = setup(validator, monkeypatch)
    data = bytearray(request_data(validator)[0])
    data[88] ^= 1
    data[129] ^= 1
    result = run(state, contract, bytes(data), value=registration.FEE)
    assert result.error is None
    assert result.logs[0].data == USER + data[:130]


def test_validator_zero_registration_marker_is_rejected(monkeypatch):
    state, contract = setup(validator, monkeypatch)
    data = bytearray(request_data(validator)[0])
    data[48:80] = bytes(32)
    assert isinstance(
        run(state, contract, bytes(data), value=registration.FEE).error, Revert
    )
