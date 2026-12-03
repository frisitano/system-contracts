"""Check the draft's encoding and state rules with a fixture-only verifier.

The callback below recognizes exact published fixture tuples. It is NOT an
XMSS implementation, and these tests establish no cryptographic correctness.
"""

import json
from dataclasses import replace
from pathlib import Path

import pytest
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    get_account,
    set_account,
)
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum_types.numeric import U256, Uint

from system_contracts import CONTRACTS, SYSTEM_ADDRESS, Call, Error, Fork
from system_contracts.context import Context, word
from system_contracts.drafts import pq_validator_exit as pq

from .conftest import OTHER, USER, new_state

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures/pq_exit_vectors.json").read_text()
)
# An arbitrary test address, not an allocation or deployment claim.
ADDRESS = Address(b"\xba" * 20)
CHAIN_ID = U256(VECTORS["chainId"])


def decode_hex(value):
    return bytes.fromhex(value.removeprefix("0x"))


def request(index=0):
    vector = VECTORS["exits"][index]
    return (
        vector["validatorIndex"].to_bytes(8, "big")
        + decode_hex(vector["xmssPubkey"])
        + decode_hex(vector["signature"])
    )


def fixture_verifier(key, message, signature):
    """Recognize only exact fixture tuples, never accept arbitrary proofs."""
    return any(
        key == decode_hex(v["xmssPubkey"])
        and message == decode_hex(v["message"])
        and signature == decode_hex(v["signature"])
        for v in VECTORS["exits"]
    )


def setup():
    state = new_state()
    set_account(state, ADDRESS, Account(Uint(1), U256(0), EMPTY_CODE_HASH))
    return state


def run(state, data=b"", caller=USER, value=0, block=1, **kwargs):
    call = Call(
        ADDRESS, caller, data, value=U256(value), block_number=U256(block)
    )
    return pq.execute_draft(
        state, call, chain_id=CHAIN_ID, verify_xmss=fixture_verifier, **kwargs
    )


@pytest.mark.parametrize("index", [0, 1])
def test_message_matches_published_vector(index):
    assert pq.EXIT_DOMAIN == decode_hex(VECTORS["exitDomain"])
    assert pq.exit_message(CHAIN_ID, request(index)[:40]) == decode_hex(
        VECTORS["exits"][index]["message"]
    )
    assert int.from_bytes(request(index)[40:44], "little") == 1


def test_admission_layout_log_relay_and_replay():
    state = setup()
    data = request()
    result = run(state, data, value=1)
    assert result.error is None
    assert result.logs[0].data == bytes(USER) + data[:40]
    assert len(result.logs[0].data) == 60
    ctx = Context(state, Call(ADDRESS, USER))
    assert ctx.sload(1) == 1 and ctx.sload(3) == 1 and ctx.sload(4) == 1
    assert ctx.sload(5) == int.from_bytes(USER, "big")
    assert word(ctx.sload(6)) == data[:32]
    assert word(ctx.sload(7)) == data[32:40].ljust(32, b"\0")
    # Relay/replay is allowed; CL key and eligibility checks are separate.
    assert run(state, data, caller=OTHER, value=1).error is None
    drained = run(state, caller=SYSTEM_ADDRESS)
    assert drained.output == bytes(USER) + data[:40] + bytes(OTHER) + data[:40]
    assert len(drained.output) == 120
    assert ctx.sload(2) == 0 and ctx.sload(3) == 0
    assert ctx.sload(5) != 0  # Draining preserves stale record slots.


@pytest.mark.parametrize("size", [0, 1, 2443, 2445])
def test_bad_request_lengths(size):
    state = setup()
    before = copy_tx_state(state)
    if size == 0:
        assert run(state).output == word(1)
    else:
        assert run(state, bytes(size), value=1).error == Error.REVERT
    assert state == before


@pytest.mark.parametrize("field", ["leaf", "index", "key", "signature"])
def test_wrong_leaf_or_binding_reverts_atomically(field):
    state = setup()
    data = bytearray(request())
    offset = {"leaf": 40, "index": 0, "key": 8, "signature": 100}[field]
    data[offset] ^= 1
    before = copy_tx_state(state)
    assert run(state, bytes(data), value=2).error == Error.REVERT
    assert state == before


def test_other_chain_rejected():
    state = setup()
    before = copy_tx_state(state)
    result = pq.execute_draft(
        state,
        Call(ADDRESS, USER, request(), value=U256(1)),
        chain_id=U256(int(CHAIN_ID) + 1),
        verify_xmss=fixture_verifier,
    )
    assert result.error == Error.REVERT and state == before


def test_inhibit_drain_reenable_and_fee_decay():
    state = setup()
    data = request()
    for _ in range(16):
        assert run(state, data, value=10).error is None
    assert run(state, data, value=10).error == Error.REVERT
    assert run(state).output == word(pq.request_fee(0, 16))
    output = run(state, b"disable", caller=SYSTEM_ADDRESS)
    assert len(output.output) == 16 * 60
    ctx = Context(state, Call(ADDRESS, USER))
    assert ctx.sload(0) == pq.EXCESS_INHIBITOR
    assert run(state).error == Error.REVERT
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert ctx.sload(0) == 0 and ctx.sload(1) == 0
    assert run(state, data, value=1, block=2).error is None
    assert run(state, data, value=1, block=3).error is None
    assert run(state, value=1).error == Error.REVERT


def test_normal_system_call_does_not_reset_admission_fee_state():
    state = setup()
    assert run(state, request(), value=1, block=10).error is None
    assert run(state, caller=SYSTEM_ADDRESS, block=10).error is None
    ctx = Context(state, Call(ADDRESS, USER))
    assert ctx.sload(1) == 1 and ctx.sload(4) == 10
    assert run(state, block=11).output == word(1)


def test_static_and_missing_or_unavailable_verifier_fail_closed():
    state = setup()
    call = Call(ADDRESS, USER, request(), value=U256(1))
    before = copy_tx_state(state)
    with pytest.raises(TypeError):
        pq.execute_draft(state, call, chain_id=CHAIN_ID)

    def unavailable(key, message, signature):
        raise RuntimeError("native verifier not supplied")

    with pytest.raises(RuntimeError, match="not supplied"):
        pq.execute_draft(
            state, call, chain_id=CHAIN_ID, verify_xmss=unavailable
        )
    assert state == before
    result = pq.execute_draft(
        state,
        replace(call, value=U256(0), is_static=True),
        chain_id=CHAIN_ID,
        verify_xmss=fixture_verifier,
    )
    assert result.error == Error.REVERT  # Fee failure precedes any write.
    result = pq.execute_draft(
        state,
        Call(ADDRESS, SYSTEM_ADDRESS, is_static=True),
        chain_id=CHAIN_ID,
        verify_xmss=fixture_verifier,
    )
    assert result.error == Error.STATIC_VIOLATION
    assert all(ADDRESS not in registry for registry in CONTRACTS.values())
    assert ADDRESS not in CONTRACTS[Fork.PRAGUE]


def test_underpayment_reverts_before_verification_and_overpay_is_retained():
    state = setup()
    before = copy_tx_state(state)

    def unexpected_verification(key, message, signature):
        raise AssertionError("underpaid calls must not invoke verification")

    result = pq.execute_draft(
        state,
        Call(ADDRESS, USER, request(), block_number=U256(1)),
        chain_id=CHAIN_ID,
        verify_xmss=unexpected_verification,
    )
    assert result.error == Error.REVERT and state == before
    initial_balance = int(get_account(state, USER).balance)
    assert run(state, request(), value=17).error is None
    assert get_account(state, ADDRESS).balance == 17
    assert get_account(state, USER).balance == initial_balance - 17


def test_fee_rolls_forward_without_mutating_on_query():
    state = setup()
    ctx = Context(state, Call(ADDRESS, USER))
    ctx.sstore(pq.EXCESS_SLOT, 34)
    ctx.sstore(pq.COUNT_SLOT, 16)
    ctx.sstore(pq.LAST_BLOCK_SLOT, 10)
    before = copy_tx_state(state)
    # A read at block 12 decays (34 + 16) by 2 * 2, but writes nothing.
    fee = pq.request_fee(46, 0)
    assert run(state, block=12).output == word(fee)
    assert state == before
    assert run(state, request(), value=fee, block=12).error is None
    assert ctx.sload(pq.EXCESS_SLOT) == 46
    assert ctx.sload(pq.COUNT_SLOT) == 1
    assert ctx.sload(pq.LAST_BLOCK_SLOT) == 12


def test_fifo_drains_at_most_16_and_retains_remaining_request():
    state = setup()
    first, second = request(0), request(1)
    for _ in range(16):
        assert run(state, first, value=100, block=1).error is None
    assert run(state, second, caller=OTHER, value=100, block=2).error is None
    drained = run(state, caller=SYSTEM_ADDRESS, block=2)
    assert drained.output == (bytes(USER) + first[:40]) * 16
    ctx = Context(state, Call(ADDRESS, USER))
    assert ctx.sload(pq.HEAD_SLOT) == 16
    assert ctx.sload(pq.TAIL_SLOT) == 17
    assert run(state, caller=SYSTEM_ADDRESS, block=2).output == (
        bytes(OTHER) + second[:40]
    )
    assert ctx.sload(pq.HEAD_SLOT) == ctx.sload(pq.TAIL_SLOT) == 0


def test_leaf_rejected_before_verifier_even_if_callback_accepts():
    state = setup()
    bad_leaf = bytearray(request())
    bad_leaf[40:44] = (0).to_bytes(4, "little")

    def unexpected_verification(key, message, signature):
        raise AssertionError("leaf admission check must precede verifier")

    before = copy_tx_state(state)
    result = pq.execute_draft(
        state,
        Call(ADDRESS, USER, bytes(bad_leaf), value=U256(1)),
        chain_id=CHAIN_ID,
        verify_xmss=unexpected_verification,
    )
    assert result.error == Error.REVERT and state == before
