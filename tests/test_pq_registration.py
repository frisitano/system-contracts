"""Check the draft's encoding and state rules with a fixture-only verifier.

The callback below recognizes exact published fixture tuples. It is NOT an
XMSS implementation, and these tests establish no cryptographic correctness.
"""

import json
from dataclasses import replace
from functools import partial
from importlib.resources import files
from pathlib import Path

import pytest
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    get_account,
    get_storage,
    set_storage,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import Revert, WriteInStaticContext
from ethereum.state import Address
from ethereum_types.bytes import Bytes32, Bytes48
from ethereum_types.numeric import U64, U256

import system_contracts.utils.fees as fees
import system_contracts.utils.queue as queue
from system_contracts import CONTRACTS, Fork
from system_contracts.drafts import registration as registration_policy
from system_contracts.drafts.validators.pq_registration import (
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
RUNTIME = bytes.fromhex(
    files("system_contracts.drafts.validators.pq_registration")
    .joinpath("runtime.hex")
    .read_text()
)


@pytest.fixture(autouse=True)
def draft_code(monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, RUNTIME)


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
    return new_state()


def invoke(
    state,
    call,
    *,
    chain_id=CHAIN_ID,
    verify_xmss=fixture_verifier,
    oracle=False,
):
    message = message_for(state, call)
    message.block_env.chain_id = U64(chain_id)
    message.code = RUNTIME
    handler = partial(pq.execute, verify_xmss=verify_xmss)
    with installed(
        Fork.PRAGUE, {ADDRESS: Contract(handler, RUNTIME)}, verify=oracle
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
    assert registration_policy.POP_DOMAIN == decode_hex(VECTORS["popDomain"])
    assert registration_policy.registration_message(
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
    assert load(state, 1) == 1 and load(state, 3) == 1
    assert load(state, 4) == int.from_bytes(USER, "big")
    assert word(load(state, 5)) == data[:32]
    assert word(load(state, 6)) == data[32:64]
    # Relay/replay is allowed; CL key and eligibility checks are separate.
    assert run(state, data, caller=OTHER, value=1).error is None
    drained = run(state, caller=SYSTEM_ADDRESS)
    assert (
        drained.return_data
        == bytes(USER) + data[:112] + bytes(OTHER) + data[:112]
    )
    assert len(drained.return_data) == 264
    assert load(state, 2) == 0 and load(state, 3) == 0
    assert load(state, 4) != 0  # Draining preserves stale record slots.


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


def test_inhibit_drain_reenable_and_no_256_admission_cap():
    state = setup()
    store(state, queue.COUNT_SLOT, 256)
    assert run(state, request(), value=1).error is None
    assert load(state, queue.COUNT_SLOT) == 257
    output = run(state, b"disable", caller=SYSTEM_ADDRESS)
    assert len(output.return_data) == 132
    assert load(state, 0) == fees.INHIBITOR
    assert load(state, 1) == 0
    assert isinstance(run(state).error, Revert)
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert load(state, 0) == 0 and load(state, 1) == 0
    assert run(state, request(), value=1).error is None


def test_system_call_updates_fee_state_and_resets_count():
    state = setup()
    store(state, fees.EXCESS_SLOT, 34)
    store(state, queue.COUNT_SLOT, 600)
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert load(state, fees.EXCESS_SLOT) == 122
    assert load(state, queue.COUNT_SLOT) == 0


def test_static_and_unavailable_verifier_fail_closed():
    state = setup()
    call = Call(ADDRESS, USER, request(), value=U256(1))
    before = copy_tx_state(state)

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


def test_fee_does_not_decay_with_block_number_or_mutate_on_query():
    state = setup()
    store(state, fees.EXCESS_SLOT, 34)
    store(state, queue.COUNT_SLOT, 550)
    before = copy_tx_state(state)
    fee = registration_policy.request_fee(
        U256(34), U256(550), pq.TARGET_REQUESTS_PER_BLOCK
    )
    assert run(state, block=12).return_data == word(fee)
    assert run(state, block=100).return_data == word(fee)
    assert state == before
    assert run(state, request(), value=fee, block=100).error is None
    assert load(state, fees.EXCESS_SLOT) == 34
    assert load(state, queue.COUNT_SLOT) == 551


def test_fifo_drains_at_most_1024_and_retains_remaining_request():
    state = setup()
    payload = request()[:112]
    record = bytes(USER) + payload
    for index in range(1025):
        slot = 4 + index * 5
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
    store(state, queue.TAIL_SLOT, 1025)
    drained = run(state, caller=SYSTEM_ADDRESS)
    assert drained.return_data == record * 1024
    assert load(state, queue.HEAD_SLOT) == 1024
    assert load(state, queue.TAIL_SLOT) == 1025
    assert run(state, caller=SYSTEM_ADDRESS).return_data == record
    assert load(state, queue.HEAD_SLOT) == load(state, queue.TAIL_SLOT) == 0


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
        assert word(load(state, 5 + offset)) == expected
    assert pq.ValidatorRegistrationRequestInput.byte_length() == 2516
    assert (
        pq.ValidatorRegistrationRequestInput.decode(
            data, byteorder="big"
        ).encode(byteorder="big")
        == data
    )


def test_fixed_pre_fork_fee_and_first_system_call_transition():
    state = setup()
    store(state, fees.EXCESS_SLOT, registration_policy.PRE_FORK)
    store(state, queue.COUNT_SLOT, 10000)
    assert run(state).return_data == word(registration_policy.PRE_FORK_FEE)
    assert isinstance(run(state, request(), value=1).error, Revert)
    assert (
        run(state, request(), value=registration_policy.PRE_FORK_FEE).error
        is None
    )
    assert load(state, queue.COUNT_SLOT) == 10001
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert load(state, fees.EXCESS_SLOT) == load(state, queue.COUNT_SLOT) == 0
    assert run(state).return_data == word(1)


@pytest.mark.parametrize("index", [0, 1, 2])
def test_selected_proofs_and_queue_effects_match_sysasm_bytecode(index):
    state = setup()
    data = request(index)
    # The oracle executes the actual inlined verifier for these tuples.
    assert run(state, data, value=1, oracle=True).error is None
    assert (
        run(state, caller=SYSTEM_ADDRESS, oracle=True).return_data
        == bytes(USER) + data[:112]
    )
    assert (
        run(state, b"disable", caller=SYSTEM_ADDRESS, oracle=True).error
        is None
    )
    assert isinstance(run(state, oracle=True).error, Revert)
    assert run(state, caller=SYSTEM_ADDRESS, oracle=True).error is None


@pytest.mark.parametrize(
    "excess,count",
    [
        (0, 550),
        (34, 600),
        (2**256 - 2, 600),
        (2**256 - 1, 600),
        (2**256 - 10, 20),
    ],
)
def test_fee_and_system_state_boundary_cases_match_bytecode(excess, count):
    state = setup()
    store(state, fees.EXCESS_SLOT, excess)
    store(state, queue.COUNT_SLOT, count)
    # Avoid astronomical dynamic fee computation on arbitrary huge excess.
    assert run(state, caller=SYSTEM_ADDRESS, oracle=True).error is None
    assert load(state, queue.COUNT_SLOT) == 0
    assert run(state, oracle=True).error is None


def test_default_python_dependency_matches_inlined_verifier():
    state = setup()
    call = Call(ADDRESS, USER, request(), value=U256(1))
    message = message_for(state, call)
    message.block_env.chain_id = U64(CHAIN_ID)
    with installed(
        Fork.PRAGUE, {ADDRESS: Contract(pq.execute, RUNTIME)}, verify=True
    ):
        result = interpreter.process_message_call(message)
    assert result.error is None
    assert result.logs[0].data == bytes(USER) + request()[:112]
