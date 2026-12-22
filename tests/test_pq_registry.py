"""Exercise the draft registry's value and authority policies through EELS."""

from eth_abi.abi import decode, encode
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    get_storage,
    set_account,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import EMPTY_CODE_HASH, Account, Address
from ethereum_types.numeric import U256, Uint

from system_contracts import Fork
from system_contracts.drafts.validators import pq_registry as pq
from system_contracts.eels import Contract, installed
from system_contracts.utils.helpers import SYSTEM_ADDRESS

from .conftest import CODE, OTHER, USER, new_state
from .helpers import Call, message_for

ADDRESS = Address(b"\x67" * 20)


def test_registry_permissions_upserts_and_clearing(monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, b"")
    state = new_state()
    set_account(state, ADDRESS, Account(Uint(1), U256(0), EMPTY_CODE_HASH))
    pq.initialize_storage(state, ADDRESS)
    key = bytes(range(40))
    other_key = key[:32] + b"\xff" * 8
    commitment = bytes(range(80, 120))

    def run(data, caller=USER):
        message = message_for(state, Call(ADDRESS, caller, data))
        with installed(
            Fork.PRAGUE, {ADDRESS: Contract(pq.execute, b"")}, verify=False
        ):
            return interpreter.process_message(message)

    def get_value(public_key):
        result = run(pq.GET_VALUE + encode(("bytes",), (public_key,)))
        assert result.error is None
        (value,) = decode(("bytes",), result.output)
        return value

    def set_value(public_key, value, caller=USER):
        return run(
            pq.SET_VALUE + encode(("bytes", "bytes"), (public_key, value)),
            caller,
        )

    def grant(address, enabled, caller=SYSTEM_ADDRESS):
        return run(
            pq.SET_AUTHORITY + encode(("address", "bool"), (address, enabled)),
            caller,
        )

    assert get_value(key) == pq.UNUSED
    assert isinstance(set_value(key, commitment).error, Revert)
    assert isinstance(grant(USER, True, USER).error, Revert)
    assert grant(SYSTEM_ADDRESS, False).error is None
    assert isinstance(
        set_value(key, pq.OCCUPIED, SYSTEM_ADDRESS).error, Revert
    )
    assert grant(SYSTEM_ADDRESS, True).error is None
    assert grant(USER, True).error is None
    assert grant(OTHER, True).error is None

    writer_slot = pq.storage_slot(pq.AUTHORITY_DOMAIN, OTHER)
    assert get_storage(state, ADDRESS, writer_slot.to_be_bytes32()) == (
        U256.from_be_bytes(OTHER)
    )
    assert set_value(key, commitment).error is None
    assert get_value(key) == commitment
    assert get_value(other_key) == pq.UNUSED
    assert set_value(key, pq.OCCUPIED, OTHER).error is None
    assert get_value(key) == pq.OCCUPIED
    assert set_value(key, commitment).error is None

    original_slot = pq.storage_slot

    def conflicting_slot(domain, payload):
        if domain == pq.ENTRY_DOMAIN and payload == other_key:
            return original_slot(domain, key)
        return original_slot(domain, payload)

    with monkeypatch.context() as patch:
        patch.setattr(pq, "storage_slot", conflicting_slot)
        before = copy_tx_state(state)
        assert isinstance(set_value(other_key, pq.UNUSED).error, Revert)
        assert state == before

    assert set_value(key, pq.UNUSED).error is None
    assert get_value(key) == pq.UNUSED
    base = pq.storage_slot(pq.ENTRY_DOMAIN, key)
    for offset in range(3):
        slot = base.wrapping_add(U256(offset)).to_be_bytes32()
        assert get_storage(state, ADDRESS, slot) == U256(0)

    assert set_value(key, pq.OCCUPIED, SYSTEM_ADDRESS).error is None
    assert grant(OTHER, False).error is None
    assert isinstance(set_value(key, pq.UNUSED, OTHER).error, Revert)
    assert get_value(key) == pq.OCCUPIED
