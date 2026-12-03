"""Check the draft's encoding and state rules with a fixture-only verifier.

The callback below recognizes exact published fixture tuples. It is NOT an
XMSS implementation, and these tests establish no cryptographic correctness.
"""

import json
from dataclasses import replace
from functools import partial
from pathlib import Path

import pytest
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    get_account,
    get_storage,
    set_account,
    set_storage,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import Revert, WriteInStaticContext
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum_types.bytes import Bytes32, Bytes48
from ethereum_types.numeric import U64, U256, Uint

from system_contracts import CONTRACTS, Fork
from system_contracts.drafts.validators.pq_validator_registration import (
    spec as pq,
)
from system_contracts.eels import Contract, installed
from system_contracts.primitives import SYSTEM_ADDRESS

from .conftest import CODE, OTHER, USER, new_state
from .helpers import Call, message_for, word

VECTORS = json.loads(
    (
        Path(__file__).parent / "fixtures/pq_registration_vectors.json"
    ).read_text()
)
# An arbitrary test address, not an allocation or deployment claim.
ADDRESS = Address(b"\xba" * 20)
CHAIN_ID = U256(VECTORS["chainId"])


@pytest.fixture(autouse=True)
def draft_code(monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, b"")


def decode_hex(value):
    return bytes.fromhex(value.removeprefix("0x"))


def request(index=0):
    vector = VECTORS["proofs"][index]
    return (
        decode_hex(vector["blsPubkey"])
        + decode_hex(vector["xmssPubkey"])
        + bytes.fromhex("ab" * 32)
        + decode_hex(vector["signature"])
    )


def fixture_verifier(key, message, signature):
    """Recognize only exact fixture tuples, never accept arbitrary proofs."""
    return any(
        key == decode_hex(v["xmssPubkey"])
        and message == decode_hex(v["message"])
        and signature == decode_hex(v["signature"])
        for v in VECTORS["proofs"]
    )


def setup():
    state = new_state()
    set_account(state, ADDRESS, Account(Uint(1), U256(0), EMPTY_CODE_HASH))
    return state


def invoke(state, call, *, chain_id=CHAIN_ID, verify_xmss=fixture_verifier):
    message = message_for(state, call)
    message.block_env.chain_id = U64(chain_id)
    message.code = b""
    handler = partial(pq.execute, verify_xmss=verify_xmss)
    with installed(
        Fork.PRAGUE, {ADDRESS: Contract(handler, b"")}, verify=False
    ):
        return interpreter.process_message_call(message)


def run(state, data=b"", caller=USER, value=0, block=1, **kwargs):
    call = Call(
        ADDRESS, caller, data, value=U256(value), block_number=U256(block)
    )
    return invoke(state, call, **kwargs)


def load(state, slot):
    return int(get_storage(state, ADDRESS, Bytes32(word(slot))))


def store(state, slot, value):
    set_storage(state, ADDRESS, Bytes32(word(slot)), U256(value))


@pytest.mark.parametrize("index", [0, 1])
def test_message_matches_published_vector(index):
    assert pq.POP_DOMAIN == decode_hex(VECTORS["popDomain"])
    assert pq.registration_message(
        CHAIN_ID, Bytes48(request(index)[:48]), Bytes32(request(index)[48:80])
    ) == decode_hex(VECTORS["proofs"][index]["message"])
    assert int.from_bytes(request(index)[112:116], "little") == 0


def test_admission_layout_log_relay_and_replay():
    state = setup()
    data = request()
    result = run(state, data, value=1)
    assert result.error is None
    assert result.logs[0].data == bytes(USER) + data[:112]
    assert len(result.logs[0].data) == 132
    assert load(state, 1) == 1 and load(state, 3) == 1 and load(state, 4) == 1
    assert load(state, 5) == int.from_bytes(USER, "big")
    assert word(load(state, 6)) == data[:32]
    assert word(load(state, 7)) == data[32:64]
    # Relay/replay is allowed; CL key and eligibility checks are separate.
    assert run(state, data, caller=OTHER, value=1).error is None
    drained = run(state, caller=SYSTEM_ADDRESS)
    assert (
        drained.return_data
        == bytes(USER) + data[:112] + bytes(OTHER) + data[:112]
    )
    assert len(drained.return_data) == 264
    assert load(state, 2) == 0 and load(state, 3) == 0
    assert load(state, 5) != 0  # Draining preserves stale record slots.


@pytest.mark.parametrize("size", [0, 1, 2515, 2517])
def test_bad_request_lengths(size):
    state = setup()
    before = copy_tx_state(state)
    if size == 0:
        assert run(state).return_data == word(1)
    else:
        assert isinstance(run(state, bytes(size), value=1).error, Revert)
    assert state == before


@pytest.mark.parametrize("field", ["leaf", "bls_key", "key", "signature"])
def test_wrong_leaf_or_binding_reverts_atomically(field):
    state = setup()
    data = bytearray(request())
    offset = {"leaf": 112, "bls_key": 0, "key": 48, "signature": 200}[field]
    data[offset] ^= 1
    before = copy_tx_state(state)
    assert isinstance(run(state, bytes(data), value=2).error, Revert)
    assert state == before


def test_other_chain_rejected():
    state = setup()
    before = copy_tx_state(state)
    result = invoke(
        state,
        Call(ADDRESS, USER, request(), value=U256(1)),
        chain_id=U256(int(CHAIN_ID) + 1),
        verify_xmss=fixture_verifier,
    )
    assert isinstance(result.error, Revert) and state == before


def test_inhibit_drain_reenable_and_admission_cap():
    state = setup()
    store(state, pq.COUNT_SLOT, 255)
    store(state, pq.LAST_BLOCK_SLOT, 1)
    fee = pq.request_fee(U256(0), U256(255))
    assert run(state, request(), value=fee).error is None
    assert load(state, pq.COUNT_SLOT) == 256
    assert isinstance(run(state, request(), value=int(fee) * 2).error, Revert)
    output = run(state, b"disable", caller=SYSTEM_ADDRESS)
    assert len(output.return_data) == 132
    assert load(state, 0) == pq.EXCESS_INHIBITOR
    assert isinstance(run(state).error, Revert)
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert load(state, 0) == 0 and load(state, 1) == 0
    assert run(state, request(), value=1, block=2).error is None
    assert isinstance(run(state, value=1).error, Revert)


def test_normal_system_call_does_not_reset_admission_fee_state():
    state = setup()
    assert run(state, request(), value=1, block=10).error is None
    assert run(state, caller=SYSTEM_ADDRESS, block=10).error is None
    assert load(state, 1) == 1 and load(state, 4) == 10
    assert run(state, block=11).return_data == word(1)


def test_static_and_missing_or_unavailable_verifier_fail_closed():
    state = setup()
    call = Call(ADDRESS, USER, request(), value=U256(1))
    before = copy_tx_state(state)
    with pytest.raises(TypeError):
        pq.execute(None)

    def unavailable(key, message, signature):
        raise RuntimeError("native verifier not supplied")

    with pytest.raises(RuntimeError, match="not supplied"):
        invoke(state, call, chain_id=CHAIN_ID, verify_xmss=unavailable)
    assert state == before
    result = invoke(
        state,
        replace(call, value=U256(0), is_static=True),
        chain_id=CHAIN_ID,
        verify_xmss=fixture_verifier,
    )
    assert isinstance(result.error, Revert)  # Fee failure precedes writes.
    result = invoke(
        state,
        Call(ADDRESS, SYSTEM_ADDRESS, is_static=True),
        chain_id=CHAIN_ID,
        verify_xmss=fixture_verifier,
    )
    assert isinstance(result.error, WriteInStaticContext)
    assert all(ADDRESS not in registry for registry in CONTRACTS.values())
    assert ADDRESS not in CONTRACTS[Fork.PRAGUE]


def test_underpayment_reverts_before_verification_and_overpay_is_retained():
    state = setup()
    before = copy_tx_state(state)

    def unexpected_verification(key, message, signature):
        raise AssertionError("underpaid calls must not invoke verification")

    result = invoke(
        state,
        Call(ADDRESS, USER, request(), block_number=U256(1)),
        chain_id=CHAIN_ID,
        verify_xmss=unexpected_verification,
    )
    assert isinstance(result.error, Revert) and state == before
    initial_balance = int(get_account(state, USER).balance)
    assert run(state, request(), value=17).error is None
    assert get_account(state, ADDRESS).balance == 17
    assert get_account(state, USER).balance == initial_balance - 17


def test_fee_rolls_forward_without_mutating_on_query():
    state = setup()
    store(state, pq.EXCESS_SLOT, 340)
    store(state, pq.COUNT_SLOT, 128)
    store(state, pq.LAST_BLOCK_SLOT, 10)
    before = copy_tx_state(state)
    # A read decays (340 + 128) by 128 * 2 without writing.
    fee = pq.request_fee(U256(212), U256(0))
    assert run(state, block=12).return_data == word(fee)
    assert state == before
    assert run(state, request(), value=fee, block=12).error is None
    assert load(state, pq.EXCESS_SLOT) == 212
    assert load(state, pq.COUNT_SLOT) == 1
    assert load(state, pq.LAST_BLOCK_SLOT) == 12


def test_fifo_drains_at_most_1024_and_retains_remaining_request():
    state = setup()
    payload = request()[:112]
    record = bytes(USER) + payload
    for index in range(1025):
        slot = 5 + index * 5
        store(state, slot, int.from_bytes(USER, "big"))
        for offset in range(4):
            store(
                state,
                slot + 1 + offset,
                int.from_bytes(
                    payload[32 * offset : 32 * (offset + 1)].ljust(32, b"\0"),
                    "big",
                ),
            )
    store(state, pq.TAIL_SLOT, 1025)
    drained = run(state, caller=SYSTEM_ADDRESS)
    assert drained.return_data == record * 1024
    assert load(state, pq.HEAD_SLOT) == 1024
    assert load(state, pq.TAIL_SLOT) == 1025
    assert run(state, caller=SYSTEM_ADDRESS).return_data == record
    assert load(state, pq.HEAD_SLOT) == load(state, pq.TAIL_SLOT) == 0


def test_leaf_rejected_before_verifier_even_if_callback_accepts():
    state = setup()
    bad_leaf = bytearray(request())
    bad_leaf[112:116] = (1).to_bytes(4, "little")

    def unexpected_verification(key, message, signature):
        raise AssertionError("leaf admission check must precede verifier")

    before = copy_tx_state(state)
    result = invoke(
        state,
        Call(ADDRESS, USER, bytes(bad_leaf), value=U256(1)),
        chain_id=CHAIN_ID,
        verify_xmss=unexpected_verification,
    )
    assert isinstance(result.error, Revert) and state == before


def test_unsigned_pq_material_and_caller_are_not_proof_bound():
    state = setup()
    data = bytearray(request())
    data[80:112] = b"\xcd" * 32
    assert run(state, bytes(data), caller=OTHER, value=1).error is None
    assert run(state, caller=SYSTEM_ADDRESS).return_data == bytes(
        OTHER
    ) + bytes(data[:112])


def test_all_four_input_words_are_retained_without_signature():
    state = setup()
    data = request()
    assert run(state, data, value=1).error is None
    payload = data[:112]
    for offset in range(4):
        expected = payload[32 * offset : 32 * (offset + 1)].ljust(32, b"\0")
        assert word(load(state, 6 + offset)) == expected
    assert pq.PQRegistrationRequest.byte_length() == 2516
    assert (
        pq.PQRegistrationRequest.decode(data, byteorder="big").encode(
            byteorder="big"
        )
        == data
    )
