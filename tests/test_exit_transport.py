"""Check XMSS-only exit transport and reject removed BLS admission."""

import json
from pathlib import Path

import pytest
from ethereum.forks.prague.state_tracker import copy_tx_state
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum_types.bytes import Bytes32
from ethereum_types.numeric import U64

from system_contracts.drafts.validators.pq_exit import spec as pq
from system_contracts.primitives import SYSTEM_ADDRESS

from .conftest import CODE, OTHER, USER
from .test_pq_exit import ADDRESS, load, request, run, setup


def unhex(value):
    return bytes.fromhex(value.removeprefix("0x"))


def split_records(data):
    records = []
    while data:
        length = 69
        assert data[0] == pq.XMSS_SCHEME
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
def test_real_xmss_v2_epoch_bound_message_is_forwarded(index):
    state = setup()
    data = request(index)
    assert len(data) == 2453
    assert (
        run(state, data, value=1, verify_xmss=pq.verify_xmss_default).error
        is None
    )
    assert run(state, caller=SYSTEM_ADDRESS).return_data == (
        bytes((pq.XMSS_SCHEME,)) + bytes(USER) + data[1:49]
    )


def test_real_xmss_rejects_changed_epoch_and_legacy_no_epoch_signature():
    state = setup()
    data = bytearray(request())
    data[1] ^= 1
    before = copy_tx_state(state)
    assert isinstance(
        run(
            state, bytes(data), value=1, verify_xmss=pq.verify_xmss_default
        ).error,
        Revert,
    )
    assert state == before
    old = json.loads(
        (Path(__file__).parent / "fixtures/pq_exit_vectors.json").read_text()
    )["exits"][0]
    # Even a correctly sized v2 packet must not accept a v1 signature.
    body = pq.XMSSExitRequest(
        U64(0),
        U64(old["validatorIndex"]),
        Bytes32(unhex(old["xmssPubkey"])),
        pq.XmssSignature(unhex(old["signature"])),
    ).encode(byteorder="little")
    assert isinstance(
        run(
            state,
            bytes((pq.XMSS_SCHEME,)) + body,
            value=1,
            verify_xmss=pq.verify_xmss_default,
        ).error,
        Revert,
    )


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
        b"\1" + bytes(2451),
        b"\1" + bytes(2453),
    ],
)
def test_unknown_scheme_or_wrong_exact_length_reverts_atomically(data):
    state = setup()
    before = copy_tx_state(state)
    assert isinstance(run(state, data, value=1).error, Revert)
    assert state == before


def test_xmss_fifo_preserves_source_through_bounded_drains():
    state = setup()
    expected = []
    for index in range(16):
        data = request(index % 2)
        caller = USER if index % 2 == 0 else OTHER
        assert run(state, data, caller=caller, value=100).error is None
        payload = data[1:49]
        expected.append(data[:1] + bytes(caller) + payload)
    assert isinstance(run(state, request(), value=100).error, Revert)
    assert run(state, request(1), value=100, block=2).error is None
    first = run(state, caller=SYSTEM_ADDRESS, block=2).return_data
    assert split_records(first) == expected
    assert load(state, pq.HEAD_SLOT) == 16 and load(state, pq.TAIL_SLOT) == 17
    assert split_records(
        run(state, caller=SYSTEM_ADDRESS, block=2).return_data
    ) == [bytes((pq.XMSS_SCHEME,)) + bytes(USER) + request(1)[1:49]]
    assert load(state, pq.HEAD_SLOT) == load(state, pq.TAIL_SLOT) == 0


def test_inhibition_applies_to_xmss():
    state = setup()
    assert run(state, request(), value=1).error is None
    assert run(state, request(), value=1).error is None
    inhibited = run(state, b"disable", caller=SYSTEM_ADDRESS)
    assert len(split_records(inhibited.return_data)) == 2
    assert isinstance(run(state, request(), value=100).error, Revert)
    assert isinstance(run(state, request(), value=100).error, Revert)
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert run(state, request(), value=1).error is None


def test_old_bls_queue_record_cannot_be_forwarded():
    from .test_pq_exit import store

    state = setup()
    store(state, pq.TAIL_SLOT, 1)
    store(state, pq.QUEUE_OFFSET, int.from_bytes(USER, "big"))
    store(state, int(pq.QUEUE_OFFSET) + 1, 0)
    before = copy_tx_state(state)
    result = run(state, caller=SYSTEM_ADDRESS)
    assert isinstance(result.error, Revert)
    assert not result.logs
    assert state == before
