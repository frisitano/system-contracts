"""Exercise draft registry calls and rollback through EELS."""

from ethereum.forks.prague.state_tracker import copy_tx_state, set_account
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


def test_registry_permissions_values_and_batch_rollback(monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, b"")
    state = new_state()
    set_account(state, ADDRESS, Account(Uint(1), U256(0), EMPTY_CODE_HASH))
    key = bytes(range(40))
    other_key = key[:32] + b"\xff" * 8
    commitment = bytes(range(80, 120))

    def call(operation, payload, caller=USER):
        message = message_for(
            state, Call(ADDRESS, caller, operation + payload)
        )
        with installed(
            Fork.PRAGUE, {ADDRESS: Contract(pq.execute, b"")}, verify=False
        ):
            return interpreter.process_message(message)

    def grant(address, enabled):
        return call(
            pq.SET_AUTHORITY, address + bytes([enabled]), SYSTEM_ADDRESS
        )

    assert call(pq.GET_VALUE, key).output == pq.UNUSED
    assert isinstance(call(pq.SET_VALUE, key + commitment).error, Revert)
    assert isinstance(call(pq.SET_OCCUPIED, key).error, Revert)
    assert isinstance(grant(OTHER, 2).error, Revert)
    assert grant(USER, 1).error is None
    assert grant(OTHER, 1).error is None
    assert isinstance(call(pq.SET_VALUE, key + pq.OCCUPIED).error, Revert)
    assert call(pq.SET_VALUE, key + commitment).error is None
    assert call(pq.GET_VALUE, key).output == commitment
    assert call(pq.GET_VALUE, other_key).output == pq.UNUSED
    assert isinstance(call(pq.SET_OCCUPIED, key + other_key).error, Revert)

    # Force a conflicting slot to exercise a revert after the first write.
    storage_slot = pq.storage_slot

    def conflicting_slot(domain, payload):
        if domain == pq.ENTRY_DOMAIN and payload == bytes(40):
            return storage_slot(domain, key)
        return storage_slot(domain, payload)

    monkeypatch.setattr(pq, "storage_slot", conflicting_slot)
    before = copy_tx_state(state)
    result = call(pq.SET_OCCUPIED, other_key + bytes(40), SYSTEM_ADDRESS)
    assert isinstance(result.error, Revert)
    assert state == before
    monkeypatch.setattr(pq, "storage_slot", storage_slot)

    assert call(pq.SET_OCCUPIED, key, OTHER).error is None
    assert call(pq.GET_VALUE, key).output == pq.OCCUPIED
    batch = other_key + key
    assert call(pq.SET_OCCUPIED, batch, SYSTEM_ADDRESS).error is None
    assert call(pq.SET_OCCUPIED, batch, SYSTEM_ADDRESS).error is None
    assert call(pq.GET_VALUE, other_key).output == pq.OCCUPIED
    system_key = b"\x01" * 40
    assert (
        call(pq.SET_VALUE, system_key + commitment, SYSTEM_ADDRESS).error
        is None
    )
    assert call(pq.SET_OCCUPIED, system_key, SYSTEM_ADDRESS).error is None
    assert call(pq.GET_VALUE, system_key).output == pq.OCCUPIED
    assert grant(OTHER, 0).error is None
    assert isinstance(call(pq.SET_OCCUPIED, bytes(40), OTHER).error, Revert)
