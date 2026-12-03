"""Compare builder registration semantics with pinned sys-asm bytecode."""

from dataclasses import replace
from functools import partial
from importlib.resources import files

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
from system_contracts.drafts.builders.pq_registration import spec as pq
from system_contracts.eels import Contract, installed
from system_contracts.primitives import SYSTEM_ADDRESS

from .conftest import CODE, OTHER, USER, new_state
from .helpers import Call, message_for, word
from .test_pq_registration import VECTORS, decode_hex

ADDRESS = Address(b"\xbd" * 20)  # Test address, not an allocated predeploy.
CHAIN_ID = U256(VECTORS["chainId"])
RUNTIME = bytes.fromhex(
    files("system_contracts.drafts.builders.pq_registration")
    .joinpath("runtime.hex")
    .read_text()
)


@pytest.fixture
def state(monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, RUNTIME)
    return new_state()


def request(index=0):
    vector = VECTORS["proofs"][index]
    return b"".join(
        decode_hex(vector[field])
        for field in ("blsPubkey", "xmssPubkey", "signature")
    )


def invoke(state, call, *, chain_id=CHAIN_ID, verifier=None, oracle=True):
    message = message_for(state, call)
    message.block_env.chain_id = U64(chain_id)
    handler = (
        pq.execute
        if verifier is None
        else partial(pq.execute, verify_xmss=verifier)
    )
    with installed(
        Fork.PRAGUE, {ADDRESS: Contract(handler, RUNTIME)}, verify=oracle
    ):
        return interpreter.process_message_call(message)


def run(state, data=b"", caller=USER, value=0, **kwargs):
    return invoke(
        state, Call(ADDRESS, caller, data, value=U256(value)), **kwargs
    )


def load(state, slot):
    return get_storage(state, ADDRESS, Bytes32(word(slot)))


def store(state, slot, value):
    set_storage(state, ADDRESS, Bytes32(word(slot)), U256(value))


@pytest.mark.parametrize("index", [0, 1, 2])
def test_real_proofs_message_packing_log_and_relay_match_bytecode(
    state, index
):
    data = request(index)
    assert pq.BuilderRegistrationRequestInput.byte_length() == 2484
    assert registration_policy.registration_message(
        CHAIN_ID, Bytes48(data[:48]), Bytes32(data[48:80])
    ) == decode_hex(VECTORS["proofs"][index]["message"])
    assert run(state, data, value=7).error is None
    assert get_account(state, ADDRESS).balance == 7
    assert load(state, queue.COUNT_SLOT) == load(state, queue.TAIL_SLOT) == 1
    assert load(state, 4) == U256.from_be_bytes(USER)
    assert word(load(state, 5)) == data[:32]
    assert word(load(state, 6)) == data[32:64]
    assert word(load(state, 7)) == data[64:80].ljust(32, b"\0")
    assert run(state, data, caller=OTHER, value=1).error is None
    result = run(state, caller=SYSTEM_ADDRESS)
    assert (
        result.return_data
        == bytes(USER) + data[:80] + bytes(OTHER) + data[:80]
    )
    assert len(result.return_data) == 200
    assert load(state, queue.COUNT_SLOT) == 0
    assert load(state, queue.HEAD_SLOT) == load(state, queue.TAIL_SLOT) == 0
    assert load(state, 4) != 0  # Draining leaves stale record words.


@pytest.mark.parametrize("size", [1, 2483, 2485, 2516])
def test_wrong_lengths_revert_atomically(state, size):
    before = copy_tx_state(state)
    assert isinstance(run(state, bytes(size), value=1).error, Revert)
    assert state == before


@pytest.mark.parametrize("offset", [0, 48, 80, 200])
def test_wrong_key_leaf_or_proof_reverts_atomically(state, offset):
    data = bytearray(request())
    data[offset] ^= 1
    before = copy_tx_state(state)
    assert isinstance(run(state, bytes(data), value=1).error, Revert)
    assert state == before


def test_wrong_chain_and_underpayment_revert(state):
    before = copy_tx_state(state)
    assert isinstance(
        run(state, request(), value=1, chain_id=CHAIN_ID + U256(1)).error,
        Revert,
    )
    assert isinstance(run(state, request(), value=0).error, Revert)
    assert state == before


def test_pre_fork_fixed_fee_then_activation_and_inhibition(state):
    store(state, fees.EXCESS_SLOT, registration_policy.PRE_FORK)
    store(state, queue.COUNT_SLOT, 1000)
    assert run(state).return_data == word(registration_policy.PRE_FORK_FEE)
    assert (
        run(state, request(), value=registration_policy.PRE_FORK_FEE).error
        is None
    )
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert load(state, fees.EXCESS_SLOT) == load(state, queue.COUNT_SLOT) == 0
    assert run(state).return_data == word(1)
    assert run(state, b"disable", caller=SYSTEM_ADDRESS).error is None
    assert load(state, fees.EXCESS_SLOT) == fees.INHIBITOR
    assert isinstance(run(state).error, Revert)
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert run(state).return_data == word(1)


def test_target_two_dynamic_fee_without_fixed_admission_cap(state):
    store(state, queue.COUNT_SLOT, 256)
    fee = registration_policy.request_fee(
        U256(0), U256(256), pq.TARGET_REQUESTS_PER_BLOCK
    )
    assert run(state).return_data == word(fee)
    assert run(state, request(), value=fee).error is None
    assert load(state, queue.COUNT_SLOT) == 257
    assert run(state, caller=SYSTEM_ADDRESS).error is None
    assert load(state, fees.EXCESS_SLOT) == 255
    assert load(state, queue.COUNT_SLOT) == 0


def test_fifo_drain_limit_1024_matches_bytecode(state):
    payload = request()[:80]
    for index in range(1025):
        slot = 4 + index * 4
        store(state, slot, U256.from_be_bytes(USER))
        for offset in range(3):
            store(
                state,
                slot + offset + 1,
                int.from_bytes(
                    payload[32 * offset : 32 * (offset + 1)].ljust(32, b"\0"),
                    "big",
                ),
            )
    store(state, queue.TAIL_SLOT, 1025)
    record = bytes(USER) + payload
    assert run(state, caller=SYSTEM_ADDRESS).return_data == record * 1024
    assert load(state, queue.HEAD_SLOT) == 1024
    assert load(state, queue.TAIL_SLOT) == 1025
    assert run(state, caller=SYSTEM_ADDRESS).return_data == record
    assert load(state, queue.HEAD_SLOT) == load(state, queue.TAIL_SLOT) == 0


def test_static_paths_and_host_verifier_failure_are_safe(state):
    query = Call(ADDRESS, USER, is_static=True)
    assert invoke(state, query).return_data == word(1)
    system = replace(query, caller=SYSTEM_ADDRESS)
    assert isinstance(invoke(state, system).error, WriteInStaticContext)
    before = copy_tx_state(state)

    def unavailable(key, message, signature):
        raise RuntimeError("verifier unavailable")

    with pytest.raises(RuntimeError, match="unavailable"):
        run(state, request(), value=1, verifier=unavailable, oracle=False)
    assert state == before
    assert all(ADDRESS not in registry for registry in CONTRACTS.values())
