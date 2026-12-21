"""Check XMSS-only exit transport and reject removed BLS admission."""

import json
from pathlib import Path

import pytest
from ethereum.forks.prague.state_tracker import copy_tx_state
from ethereum.forks.prague.vm.exceptions import Revert

from system_contracts.drafts.leanxmss import spec
from system_contracts.drafts.validators import pq_voluntary_exit as pq
from system_contracts.utils import queue
from system_contracts.utils.helpers import SYSTEM_ADDRESS

from .conftest import CODE, OTHER, USER
from .test_pq_voluntary_exit import ADDRESS, load, request, run, setup


def unhex(value):
    return bytes.fromhex(value.removeprefix("0x"))


def split_records(data):
    records = []
    while data:
        length = pq.INPUT_LENGTH
        assert len(data) >= length
        records.append(data[:length])
        data = data[length:]
    return records


@pytest.fixture(autouse=True)
def draft_code(monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, b"")


@pytest.mark.parametrize("body", [bytes(112), bytes([255]) * 112])
def test_removed_bls_requests_revert_without_verification_or_writes(body):
    state = setup()
    before = copy_tx_state(state)

    def unexpected_verification(key, message, signature):
        raise AssertionError("BLS calls must not reach XMSS verification")

    result = run(
        state, b"\0" + body, value=1, verify_xmss=unexpected_verification
    )
    assert isinstance(result.error, Revert)
    assert not result.logs
    assert state == before


@pytest.mark.parametrize("index", [0, 1])
def test_real_xmss_v1_key_bound_message_is_forwarded(index):
    state = setup()
    data = request(index)
    assert len(data) == pq.REQUEST_LENGTH
    assert (
        run(state, data, value=1, verify_xmss=spec.XmssPubkey.verify).error
        is None
    )
    assert (
        run(state, caller=SYSTEM_ADDRESS).return_data
        == (data[: pq.INPUT_LENGTH])
    )


def test_real_xmss_rejects_changed_key_and_former_epoch_input():
    state = setup()
    data = bytearray(request())
    data[0] ^= 1
    before = copy_tx_state(state)
    assert isinstance(
        run(
            state, bytes(data), value=1, verify_xmss=spec.XmssPubkey.verify
        ).error,
        Revert,
    )
    assert state == before
    old = json.loads(
        (
            Path(__file__).parent / "fixtures/pq_exit_epoch_vectors.json"
        ).read_text()
    )["exits"][0]
    body = (
        old["epoch"].to_bytes(8, "little")
        + old["validatorIndex"].to_bytes(8, "little")
        + unhex(old["xmssPubkey"])
        + unhex(old["signature"])
    )
    assert isinstance(run(state, body, value=1).error, Revert)


@pytest.mark.parametrize(
    "data",
    [
        b"\x02",
        b"\xff" + bytes(112),
        b"\0",
        b"\1",
        b"\0" + bytes(111),
        b"\0" + bytes(112),
        b"\0" + bytes(113),
        bytes(pq.REQUEST_LENGTH - 1),
        bytes(pq.REQUEST_LENGTH + 1),
    ],
)
def test_wrong_exact_length_reverts_atomically(data):
    state = setup()
    before = copy_tx_state(state)
    assert isinstance(run(state, data, value=1).error, Revert)
    assert state == before


def test_xmss_fifo_forwards_only_keys_through_bounded_drains():
    state = setup()
    expected = []
    for index in range(16):
        data = request(index % 2)
        caller = USER if index % 2 == 0 else OTHER
        assert run(state, data, caller=caller, value=100).error is None
        payload = data[: pq.INPUT_LENGTH]
        expected.append(payload)
    assert run(state, request(1), value=100, block=2).error is None
    first = run(state, caller=SYSTEM_ADDRESS, block=2).return_data
    assert split_records(first) == expected
    assert (
        load(state, queue.HEAD_SLOT) == 16
        and load(state, queue.TAIL_SLOT) == 17
    )
    assert split_records(
        run(state, caller=SYSTEM_ADDRESS, block=2).return_data
    ) == [request(1)[: pq.INPUT_LENGTH]]
    assert load(state, queue.HEAD_SLOT) == load(state, queue.TAIL_SLOT) == 0


def test_inhibition_applies_to_xmss():
    state = setup()
    assert run(state, request(), value=1).error is None
    assert run(state, request(), value=1).error is None
    inhibited = run(state, b"disable", caller=SYSTEM_ADDRESS)
    assert len(split_records(inhibited.return_data)) == 2
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert run(state, request(), value=1).error is None


@pytest.mark.parametrize("tag", [0, 1, 255])
def test_former_tagged_requests_revert_before_verification(tag):
    state = setup()
    before = copy_tx_state(state)

    def unexpected_verification(key, message, signature):
        raise AssertionError("wrong width must fail before crypto")

    result = run(
        state,
        bytes((tag,)) + request(),
        value=1,
        verify_xmss=unexpected_verification,
    )
    assert isinstance(result.error, Revert)
    assert not result.logs
    assert state == before


def test_signature_is_bound_to_v1_domain():
    from ethereum.crypto.hash import keccak256

    from .test_pq_voluntary_exit import CHAIN_ID, word

    data = request()
    decoded = pq.VoluntaryExitRequestInput.decode(data, byteorder="little")
    previous_domain_message = keccak256(
        keccak256(b"leanXMSS voluntary exit v2")
        + word(CHAIN_ID)
        + data[: pq.INPUT_LENGTH]
    ) + bytes(8)
    assert not decoded.public_key.verify(
        spec.XmssMessage(previous_domain_message), decoded.signature
    )


@pytest.mark.parametrize("index", [0, 1, 2])
def test_real_signatures_at_reserved_leaf_boundaries(index):
    state = setup()
    assert (
        run(
            state, request(index), value=1, verify_xmss=spec.XmssPubkey.verify
        ).error
        is None
    )
    assert (
        run(state, caller=SYSTEM_ADDRESS).return_data
        == request(index)[: pq.INPUT_LENGTH]
    )


def test_cryptographically_valid_nonreserved_leaf_is_rejected_before_crypto():
    data = request(3)
    decoded = pq.VoluntaryExitRequestInput.decode(data, byteorder="little")
    from .test_pq_voluntary_exit import CHAIN_ID

    assert decoded.public_key.verify(
        pq.exit_message(CHAIN_ID, decoded.public_key),
        decoded.signature,
    )
    state = setup()
    before = copy_tx_state(state)

    def unexpected(key, message, signature):
        raise AssertionError("reserved-leaf check precedes verification")

    assert isinstance(
        run(state, data, value=1, verify_xmss=unexpected).error, Revert
    )
    assert state == before
