"""Exercise dual-scheme transport and preserve a pre-signed legacy BLS exit."""

import json
from hashlib import sha256
from pathlib import Path

import pytest
from ethereum.forks.prague.state_tracker import copy_tx_state
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum_types.bytes import Bytes32, Bytes96
from ethereum_types.numeric import U64
from py_ecc.bls import G2ProofOfPossession as bls

from system_contracts.drafts.validators.pq_exit import spec as pq
from system_contracts.primitives import SYSTEM_ADDRESS

from .conftest import CODE, OTHER, USER
from .test_pq_exit import ADDRESS, load, request, run, setup, word

BLS_VECTOR = json.loads(
    (Path(__file__).parent / "fixtures/bls_exit_presigned.json").read_text()
)


def unhex(value):
    return bytes.fromhex(value.removeprefix("0x"))


def bls_request():
    return bytes((pq.BLS_SCHEME,)) + unhex(
        BLS_VECTOR["signed_voluntary_exit_ssz"]
    )


def bls_signing_root(message, *, genesis_root=None):
    # The consensus SSZ roots each uint64 into a padded 32-byte chunk.
    object_root = sha256(
        message[:8] + bytes(24) + message[8:16] + bytes(24)
    ).digest()
    fork_root = sha256(
        unhex(BLS_VECTOR["capella_fork_version"])
        + bytes(28)
        + (genesis_root or unhex(BLS_VECTOR["genesis_validators_root"]))
    ).digest()
    domain = bytes.fromhex("04000000") + fork_root[:28]
    return sha256(object_root + domain).digest()


def split_records(data):
    records = []
    while data:
        length = 133 if data[0] == pq.BLS_SCHEME else 69
        assert data[0] in (pq.BLS_SCHEME, pq.XMSS_SCHEME)
        assert len(data) >= length
        records.append(data[:length])
        data = data[length:]
    return records


@pytest.fixture(autouse=True)
def draft_code(monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, b"")


def test_presigned_bls_message_survives_unchanged_for_cl_verification():
    state = setup()
    original = unhex(BLS_VECTOR["signed_voluntary_exit_ssz"])
    key = unhex(BLS_VECTOR["public_key"])
    root = bls_signing_root(original)
    assert root == unhex(BLS_VECTOR["signing_root"])
    assert bls.Verify(key, root, original[16:])

    # No XMSS callback can accidentally validate the BLS branch.
    def unused_xmss(key, message, signature):
        raise AssertionError("BLS transport must not call XMSS verification")

    result = run(state, bls_request(), value=1, verify_xmss=unused_xmss)
    assert result.error is None
    expected = bytes((pq.BLS_SCHEME,)) + bytes(USER) + original
    assert result.logs[0].data == expected
    drained = run(state, caller=SYSTEM_ADDRESS).return_data
    assert drained == expected
    forwarded = drained[21:]
    assert forwarded == original
    assert bls.Verify(key, bls_signing_root(forwarded), forwarded[16:])
    assert not bls.Verify(
        key,
        bls_signing_root(forwarded, genesis_root=bytes(32)),
        forwarded[16:],
    )

    # All 112 bytes, including the signature, occupy the payload words.
    stored = b"".join(word(load(state, slot)) for slot in range(7, 11))
    assert stored[:112] == original
    assert stored[112:] == bytes(16)


def test_bls_crypto_and_epoch_eligibility_are_deferred_to_cl():
    state = setup()
    data = bytearray(bls_request())
    data[1:9] = (2**64 - 1).to_bytes(8, "little")
    data[17:] = bytes(96)  # Intentionally invalid BLS signature.
    result = run(state, bytes(data), value=1)
    assert result.error is None
    forwarded = run(state, caller=SYSTEM_ADDRESS).return_data[21:]
    assert forwarded == bytes(data[1:])
    decoded = pq.BLSExitRequest.decode(forwarded, byteorder="little")
    assert decoded.epoch == U64(2**64 - 1)
    assert decoded.signature == Bytes96(bytes(96))
    assert not bls.Verify(
        unhex(BLS_VECTOR["public_key"]),
        bls_signing_root(forwarded),
        forwarded[16:],
    )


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


def test_mixed_fifo_preserves_scheme_and_source_through_bounded_drains():
    state = setup()
    expected = []
    for index in range(16):
        data = bls_request() if index % 2 == 0 else request()
        caller = USER if index % 2 == 0 else OTHER
        assert run(state, data, caller=caller, value=100).error is None
        payload = data[1:] if data[0] == pq.BLS_SCHEME else data[1:49]
        expected.append(data[:1] + bytes(caller) + payload)
    assert isinstance(run(state, bls_request(), value=100).error, Revert)
    assert run(state, request(1), value=100, block=2).error is None
    first = run(state, caller=SYSTEM_ADDRESS, block=2).return_data
    assert split_records(first) == expected
    assert load(state, pq.HEAD_SLOT) == 16 and load(state, pq.TAIL_SLOT) == 17
    assert split_records(
        run(state, caller=SYSTEM_ADDRESS, block=2).return_data
    ) == [bytes((pq.XMSS_SCHEME,)) + bytes(USER) + request(1)[1:49]]
    assert load(state, pq.HEAD_SLOT) == load(state, pq.TAIL_SLOT) == 0


def test_shared_inhibition_applies_to_both_formats():
    state = setup()
    assert run(state, bls_request(), value=1).error is None
    assert run(state, request(), value=1).error is None
    inhibited = run(state, b"disable", caller=SYSTEM_ADDRESS)
    assert len(split_records(inhibited.return_data)) == 2
    assert isinstance(run(state, bls_request(), value=100).error, Revert)
    assert isinstance(run(state, request(), value=100).error, Revert)
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert run(state, bls_request(), value=1).error is None
