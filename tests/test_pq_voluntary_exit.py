"""Check draft exit state rules and exercise real proof verification."""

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
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64, U256, Uint

from system_contracts import CONTRACTS, Fork
from system_contracts.drafts.validators import pq_voluntary_exit as pq
from system_contracts.eels import Contract, installed
from system_contracts.utils import fees, queue
from system_contracts.utils.helpers import SYSTEM_ADDRESS

from .conftest import CODE, OTHER, USER, new_state
from .helpers import Call, message_for, word

VECTORS = json.loads(
    (
        Path(__file__).parent / "fixtures/pq_exit_pubkey_vectors.json"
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
    vector = VECTORS["exits"][index]
    return decode_hex(vector["xmssPubkey"]) + decode_hex(vector["signature"])


def fixture_verifier(key, message, signature):
    """Recognize only exact fixture tuples, never accept arbitrary proofs."""
    return any(
        key.encode(byteorder="big") == decode_hex(v["xmssPubkey"])
        and message == decode_hex(v["message"])
        and signature.encode() == decode_hex(v["signature"])
        for v in VECTORS["exits"]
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


def run(
    state, data=b"", caller=USER, value: int | U256 = 0, block=1, **kwargs
):
    call = Call(
        ADDRESS, caller, data, value=U256(value), block_number=U256(block)
    )
    return invoke(state, call, **kwargs)


def load(state, slot):
    return int(get_storage(state, ADDRESS, Bytes32(word(slot))))


def store(state, slot, value):
    set_storage(state, ADDRESS, Bytes32(word(slot)), U256(value))


@pytest.mark.parametrize("index", [0, 1])
def test_message_matches_upstream_reference_vector(index):
    assert pq.EXIT_DOMAIN == decode_hex(VECTORS["exitDomain"])
    decoded = pq.VoluntaryExitRequestInput.decode(
        request(index), byteorder="little"
    )
    assert pq.exit_message(CHAIN_ID, decoded.public_key) == decode_hex(
        VECTORS["exits"][index]["message"]
    )
    assert (
        int.from_bytes(
            request(index)[pq.INPUT_LENGTH : pq.INPUT_LENGTH + 4], "little"
        )
        == VECTORS["exits"][index]["leafIndex"]
    )


def test_admission_layout_log_relay_and_replay():
    state = setup()
    data = request()
    result = run(state, data, value=1)
    assert result.error is None
    assert result.logs[0].data == data[: pq.INPUT_LENGTH]
    assert len(result.logs[0].data) == pq.INPUT_LENGTH
    assert load(state, 1) == 1 and load(state, 3) == 1
    assert (
        word(load(state, 4)) + word(load(state, 5))[:8]
        == data[: pq.INPUT_LENGTH]
    )
    # Relay/replay is allowed; CL key and eligibility checks are separate.
    assert run(state, data, caller=OTHER, value=1).error is None
    drained = run(state, caller=SYSTEM_ADDRESS)
    assert (
        drained.return_data
        == data[: pq.INPUT_LENGTH] + data[: pq.INPUT_LENGTH]
    )
    assert len(drained.return_data) == 2 * pq.INPUT_LENGTH
    assert load(state, 2) == 0 and load(state, 3) == 0
    assert load(state, 4) != 0  # Draining preserves stale record slots.


@pytest.mark.parametrize(
    "size", [0, 1, pq.REQUEST_LENGTH - 1, pq.REQUEST_LENGTH + 1]
)
def test_bad_request_lengths(size):
    state = setup()
    before = copy_tx_state(state)
    if size == 0:
        assert run(state).return_data == word(1)
    else:
        assert isinstance(run(state, bytes(size), value=1).error, Revert)
    assert state == before


@pytest.mark.parametrize("field", ["leaf", "key", "signature"])
def test_wrong_leaf_or_binding_reverts_atomically(field):
    state = setup()
    data = bytearray(request())
    offset = {"leaf": pq.INPUT_LENGTH, "key": 0, "signature": 108}[field]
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


def test_inhibit_drain_reenable_and_fee_decay():
    state = setup()
    data = request()
    for _ in range(16):
        assert run(state, data, value=10).error is None
    assert run(state).return_data == word(
        fees.fake_exponential(fees.counted_excess(U256(0), U256(16), 2))
    )
    output = run(state, b"disable", caller=SYSTEM_ADDRESS)
    assert len(output.return_data) == 16 * pq.INPUT_LENGTH
    assert load(state, 0) == fees.INHIBITOR
    assert isinstance(run(state).error, Revert)
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert load(state, 0) == 0 and load(state, 1) == 0
    assert run(state, data, value=1, block=2).error is None
    assert run(state, data, value=1, block=3).error is None
    assert isinstance(run(state, value=1).error, Revert)


def test_system_call_updates_excess_and_resets_count():
    state = setup()
    store(state, fees.EXCESS_SLOT, 34)
    store(state, queue.COUNT_SLOT, 16)
    assert run(state, caller=SYSTEM_ADDRESS, block=10).error is None
    assert load(state, queue.COUNT_SLOT) == 0
    assert load(state, fees.EXCESS_SLOT) == 48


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


def test_fee_queries_do_not_decay_with_elapsed_blocks_or_write():
    state = setup()
    store(state, fees.EXCESS_SLOT, 34)
    store(state, queue.COUNT_SLOT, 16)
    before = copy_tx_state(state)
    fee = fees.fake_exponential(U256(48))
    assert run(state, block=12).return_data == word(fee)
    assert run(state, block=120).return_data == word(fee)
    assert state == before
    assert run(state, request(), value=fee, block=120).error is None
    assert load(state, fees.EXCESS_SLOT) == 34
    assert load(state, queue.COUNT_SLOT) == 17


def test_fifo_drains_at_most_16_and_retains_remaining_request():
    state = setup()
    first, second = request(0), request(1)
    for _ in range(16):
        assert run(state, first, value=100, block=1).error is None
    assert run(state, second, caller=OTHER, value=100, block=1).error is None
    drained = run(state, caller=SYSTEM_ADDRESS, block=2)
    assert drained.return_data == (first[: pq.INPUT_LENGTH]) * 16
    assert load(state, queue.HEAD_SLOT) == 16
    assert load(state, queue.TAIL_SLOT) == 17
    assert (
        run(state, caller=SYSTEM_ADDRESS, block=2).return_data
        == (second[: pq.INPUT_LENGTH])
    )
    assert load(state, queue.HEAD_SLOT) == load(state, queue.TAIL_SLOT) == 0


def test_leaf_rejected_before_verifier_even_if_callback_accepts():
    state = setup()
    bad_leaf = bytearray(request())
    bad_leaf[pq.INPUT_LENGTH : pq.INPUT_LENGTH + 4] = (
        pq.XMSS_RESERVED_LEAVES
    ).to_bytes(4, "little")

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


def test_default_python_dependency_verifies_generated_reserved_leaf_exit():
    state = setup()
    call = Call(ADDRESS, USER, request(), value=U256(1))
    message = message_for(state, call)
    message.block_env.chain_id = U64(CHAIN_ID)
    message.code = b""
    with installed(
        Fork.PRAGUE, {ADDRESS: Contract(pq.execute, b"")}, verify=False
    ):
        result = interpreter.process_message_call(message)
    assert result.error is None
    assert result.logs[0].data == request()[: pq.INPUT_LENGTH]


def test_shared_enqueue_and_drain_are_used():
    assert pq.enqueue is queue.enqueue
    assert pq.dequeue is queue.dequeue
