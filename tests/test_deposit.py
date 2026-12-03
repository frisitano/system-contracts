"""Compare deployed deposit bytecode with the semantic handler in EELS."""

import hashlib
import json
from importlib.resources import files as runtime_files
from pathlib import Path

import pytest
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    set_account,
    set_code,
)
from ethereum.state import EMPTY_CODE_HASH, Account
from ethereum_types.numeric import U256, Uint

from system_contracts import CONTRACTS, Fork
from system_contracts.bytecode import CONTRACT_PACKAGES
from system_contracts.forks.muir_glacier.validators.deposit import (
    spec as deposit,
)

from .conftest import CODE, USER, new_state
from .evm import run_bytecode
from .helpers import Call, Storage, execute, word

VALUE = 32 * 10**18
PUBKEY = bytes(range(48))
CREDENTIALS = bytes(range(32))
SIGNATURE = bytes(range(96))
FIXTURES = Path(__file__).parent / "fixtures"


def h(data):
    return hashlib.sha256(data).digest()


def data_root(
    value=VALUE, pubkey=PUBKEY, credentials=CREDENTIALS, signature=SIGNATURE
):
    pubkey_root = h(pubkey + bytes(16))
    signature_root = h(h(signature[:64]) + h(signature[64:] + bytes(32)))
    return h(
        h(pubkey_root + credentials)
        + h(
            (value // 10**9).to_bytes(8, "little") + bytes(24) + signature_root
        )
    )


def calldata(
    value=VALUE,
    pubkey=PUBKEY,
    credentials=CREDENTIALS,
    signature=SIGNATURE,
    root=None,
):
    values = (pubkey, credentials, signature)
    head = b""
    tail = b""
    for item in values:
        head += word(128 + len(tail))
        tail += word(len(item)) + item + bytes(-len(item) % 32)
    if root is None:
        root = data_root(value, pubkey, credentials, signature)
    return deposit.DEPOSIT + head + root + tail


@pytest.fixture(autouse=True)
def register_deposit(monkeypatch):
    """Keep registry integration outside this independently owned slice."""
    monkeypatch.setitem(
        CONTRACTS[Fork.PRAGUE], deposit.ADDRESS, deposit.execute
    )
    monkeypatch.setitem(
        CODE,
        deposit.ADDRESS,
        bytes.fromhex(
            runtime_files(CONTRACT_PACKAGES["deposit"])
            .joinpath("runtime.hex")
            .read_text()
        ),
    )


def compare(calls, count=0):
    reference = new_state()
    set_account(
        reference, USER, Account(Uint(1), U256(10**40), EMPTY_CODE_HASH)
    )
    set_account(
        reference, deposit.ADDRESS, Account(Uint(1), U256(0), EMPTY_CODE_HASH)
    )
    set_code(reference, deposit.ADDRESS, CODE[deposit.ADDRESS])
    ctx = Storage(reference, Call(deposit.ADDRESS, USER))
    zero = bytes(32)
    for height in range(32):
        ctx.sstore(33 + height, int.from_bytes(zero))
        zero = h(zero + zero)
    ctx.sstore(32, count)
    bytecode = copy_tx_state(reference)
    results = []
    for call in calls:
        before = copy_tx_state(reference)
        actual = execute(reference, Fork.PRAGUE, call)
        expected = run_bytecode(bytecode, call)
        assert (actual.error is None) == (expected.error is None)
        if actual.error is None:
            assert actual.output == expected.return_data
        else:
            # Result class intentionally classifies failure without payload.
            assert reference == before
        assert actual.logs == expected.logs
        assert reference.storage_writes == bytecode.storage_writes
        assert reference.account_writes == bytecode.account_writes
        results.append(actual)
    return results


def call(data, value=0, static=False):
    return Call(
        deposit.ADDRESS, USER, data, value=U256(value), is_static=static
    )


def test_fixture_integrity():
    code = CODE[deposit.ADDRESS]
    provenance = json.loads((FIXTURES / "deposit-source.json").read_text())
    assert len(code) == provenance["runtime_bytes"]
    assert h(code).hex() == provenance["runtime_sha256"]


def test_empty_tree_and_views():
    results = compare(
        [
            call(deposit.GET_ROOT, static=True),
            call(deposit.GET_COUNT, static=True),
        ]
    )
    assert results[1].output == word(32) + word(8) + bytes(32)
    zero = bytes(32)
    for _ in range(32):
        zero = h(zero + zero)
    assert results[0].output == h(zero + bytes(32))


@pytest.mark.parametrize(
    "interface", ["01ffc9a7", "85640907", "ffffffff", "00000000"]
)
@pytest.mark.parametrize("padding", [bytes(28), b"\xff" * 28])
def test_interface_decoder(interface, padding):
    result = compare(
        [call(deposit.SUPPORTS_INTERFACE + bytes.fromhex(interface) + padding)]
    )[0]
    assert result.output == word(int(interface in ("01ffc9a7", "85640907")))


def test_merkle_and_events_sequence():
    calls = [call(deposit.GET_ROOT)]
    leaves = []
    for i in range(17):
        value = (i + 1) * 10**18
        calls += [
            call(calldata(value), value),
            call(deposit.GET_ROOT),
            call(deposit.GET_COUNT),
        ]
        leaves.append(data_root(value))
    results = compare(calls)
    for i in range(17):
        event = results[1 + 3 * i].logs[0]
        assert len(event.topics) == 1
        assert event.data[-32:-24] == i.to_bytes(8, "little")
        assert results[3 + 3 * i].output[64:72] == (i + 1).to_bytes(
            8, "little"
        )
    # Form a padded small subtree independently, then extend to depth 32.
    nodes = leaves + [bytes(32)] * (32 - len(leaves))
    zero = bytes(32)
    for _ in range(5):
        nodes = [h(nodes[i] + nodes[i + 1]) for i in range(0, len(nodes), 2)]
        zero = h(zero + zero)
    node = nodes[0]
    for _ in range(5, 32):
        node = h(node + zero)
        zero = h(zero + zero)
    assert results[-2].output == h(node + word(17)[::-1][:8] + bytes(24))


@pytest.mark.parametrize("value", [0, 10**18 - 1, 10**18 + 1, (2**64) * 10**9])
def test_bad_values(value):
    assert compare([call(calldata(root=bytes(32)), value)])[0].error


@pytest.mark.parametrize(
    "index,size", [(0, 47), (0, 49), (1, 31), (1, 33), (2, 95), (2, 97)]
)
def test_bad_field_lengths(index, size):
    fields = [PUBKEY, CREDENTIALS, SIGNATURE]
    fields[index] = bytes(size)
    data = calldata(
        pubkey=fields[0],
        credentials=fields[1],
        signature=fields[2],
        root=bytes(32),
    )
    assert compare([call(data, VALUE)])[0].error


def test_bad_root_rolls_back_event_value_and_storage():
    results = compare(
        [
            call(calldata(root=bytes(32)), VALUE),
            call(deposit.GET_COUNT),
            call(calldata(), VALUE),
        ]
    )
    assert results[0].error and not results[0].logs
    assert results[1].output[64:72] == bytes(8)
    assert results[2].error is None


@pytest.mark.parametrize("count", [2**32 - 2, 2**32 - 1])
def test_full_tree_boundary(count):
    results = compare(
        [
            call(calldata(), VALUE),
            call(calldata(), VALUE),
            call(deposit.GET_COUNT),
            call(deposit.GET_ROOT),
        ],
        count=count,
    )
    assert (results[0].error is None) == (count < 2**32 - 1)
    assert results[1].error


def test_static_and_nonpayable():
    results = compare(
        [
            call(calldata(), 0, static=True),
            call(deposit.GET_ROOT, 1),
            call(deposit.GET_COUNT, 1),
            call(deposit.SUPPORTS_INTERFACE + bytes(32), 1),
        ]
    )
    assert all(result.error for result in results)
    # A valid deposit in an inherited static frame fails at LOG1.
    reference = new_state()
    set_account(
        reference, USER, Account(Uint(1), U256(VALUE), EMPTY_CODE_HASH)
    )
    result = execute(
        reference, Fork.PRAGUE, call(calldata(), VALUE, static=True)
    )
    from .helpers import Error

    assert result.error == Error.STATIC_VIOLATION
    assert not result.logs


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\0",
        bytes(4),
        deposit.DEPOSIT,
        deposit.SUPPORTS_INTERFACE + bytes(31),
    ],
)
def test_bad_selector_or_head(data):
    assert compare([call(data, VALUE if data == deposit.DEPOSIT else 0)])[
        0
    ].error


@pytest.mark.parametrize("offset", [0, 1, 127, 128, 129, 2**64, 2**256 - 1])
def test_dynamic_offsets(offset):
    data = calldata()
    data = data[:4] + word(offset) + data[36:]
    compare([call(data, VALUE)])


@pytest.mark.parametrize("trim", [1, 15, 16, 17, 31, 32, 64, 200])
def test_truncated_dynamic_data(trim):
    compare([call(calldata()[:-trim], VALUE)])


def test_permissive_layout_and_trailing_bytes():
    data = calldata()
    # ABI permits a gap and unaligned offsets, and trailing garbage.
    head = b"".join(
        word(int.from_bytes(data[4 + i * 32 : 36 + i * 32]) + 1)
        for i in range(3)
    )
    shifted = data[:4] + head + data[100:132] + b"x" + data[132:]
    assert compare([call(shifted + b"trailing", VALUE)])[0].error is None
    assert compare([call(deposit.GET_COUNT + b"trailing")])[0].error is None


def test_maximum_amount_and_gwei_minimum():
    values = [10**18, (2**64 - 1) * 10**9]
    results = compare([call(calldata(value), value) for value in values])
    assert all(result.error is None for result in results)


@pytest.mark.parametrize("length", [2**64 - 1, 2**64, 2**256 - 1])
def test_dynamic_length_overflow(length):
    data = calldata()
    data = data[:132] + word(length) + data[164:]
    assert compare([call(data, VALUE)])[0].error


def test_dynamic_alias_and_overlapping_ranges():
    # Dynamic inputs may alias ranges when their decoded lengths match.
    # Here all three pointers alias a valid region; semantic lengths reject it.
    data = calldata()
    data = data[:36] + word(128) + word(128) + data[100:]
    assert compare([call(data, VALUE)])[0].error


def test_views_truncate_corrupt_count_to_uint64():
    # Synthetic storage checks Solidity's explicit uint64 casts, not reachable
    # deployment state. The root traversal still reads the full uint256 count.
    compare([call(deposit.GET_ROOT), call(deposit.GET_COUNT)], count=2**64 + 7)


def test_valid_overlapping_dynamic_inputs():
    signature = word(32) + CREDENTIALS + bytes(32)
    data = calldata(signature=signature)
    signature_offset = int.from_bytes(data[68:100])
    # The credentials length word is also the first signature data word.
    data = data[:36] + word(signature_offset + 32) + data[68:]
    assert compare([call(data, VALUE)])[0].error is None


def test_declared_signature_length_cannot_exceed_remaining_calldata():
    # eth-abi strict=False alone would return the available 96 bytes even
    # though this length word declares 97. Solidity rejects the truncation.
    data = calldata()
    offset = 4 + int.from_bytes(data[68:100])
    data = data[:offset] + word(97) + data[offset + 32 :]
    assert compare([call(data, VALUE)])[0].error


def test_nonzero_dynamic_padding_is_ignored():
    data = calldata()
    offset = 4 + int.from_bytes(data[4:36]) + 32 + 48
    data = data[:offset] + b"x" + data[offset + 1 :]
    assert compare([call(data, VALUE)])[0].error is None
