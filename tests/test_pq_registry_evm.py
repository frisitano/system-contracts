"""Compare the assembled registry with its Python reference on EELS."""

from dataclasses import replace

from eth_abi.abi import encode
from ethereum.forks.prague.state_tracker import (
    copy_tx_state,
    get_account,
    get_code,
    get_storage,
)
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import Revert, WriteInStaticContext
from ethereum_types.bytes import Bytes0
from ethereum_types.numeric import U256

from system_contracts import Fork
from system_contracts.bytecode import load_runtime
from system_contracts.drafts.validators import pq_registry as pq
from system_contracts.eels import Contract, installed
from system_contracts.utils.helpers import SYSTEM_ADDRESS

from .conftest import CODE, OTHER, USER, new_state
from .helpers import Call, Storage, message_for, word
from .test_pq_registry import ADDRESS

RUNTIME = load_runtime("pq_registry")
INITCODE = load_runtime("pq_registry_initcode")
ZERO_VALUE = U256(0)


def test_registry_initcode_and_runtime(monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, RUNTIME)
    state = new_state()
    creation = replace(
        message_for(state, Call(ADDRESS, USER)),
        code=INITCODE,
        code_address=None,
        target=Bytes0(),
    )
    before = copy_tx_state(state)
    result = interpreter.process_create_message(
        replace(creation, value=U256(1))
    )
    assert isinstance(result.error, Revert)
    assert state == before
    assert interpreter.process_create_message(creation).error is None
    assert get_code(state, get_account(state, ADDRESS).code_hash) == RUNTIME
    slot = pq.authority_slot(SYSTEM_ADDRESS)
    assert slot % U256(4) == U256(3)
    assert get_storage(state, ADDRESS, slot.to_be_bytes32()) == (
        U256.from_be_bytes(SYSTEM_ADDRESS)
    )

    def run(data, caller=USER, *, static=False, value=ZERO_VALUE):
        call = Call(ADDRESS, caller, data, is_static=static, value=value)
        return interpreter.process_message(message_for(state, call))

    key = bytes(range(40))
    other = key[:32] + b"\xff" * 8
    commitment = bytes(range(80, 120))
    read = pq.GET_VALUE + encode(("bytes",), (key,))
    reserve = pq.SET_VALUE + encode(("bytes", "bytes"), (key, commitment))
    occupy = pq.SET_VALUE + encode(("bytes", "bytes"), (key, pq.OCCUPIED))
    clear = pq.SET_VALUE + encode(("bytes", "bytes"), (key, pq.UNUSED))
    grant = pq.SET_AUTHORITY + encode(("address", "bool"), (USER, True))
    revoke = pq.SET_AUTHORITY + encode(("address", "bool"), (USER, False))

    with installed(Fork.PRAGUE, {ADDRESS: Contract(pq.execute, RUNTIME)}):
        assert run(read, static=True).output == encode(
            ("bytes",), (pq.UNUSED,)
        )
        assert isinstance(run(reserve).error, Revert)
        assert isinstance(run(grant, OTHER).error, Revert)
        assert run(grant, SYSTEM_ADDRESS).error is None
        assert isinstance(
            run(reserve, static=True).error, WriteInStaticContext
        )
        assert run(reserve).error is None
        assert run(read).output == encode(("bytes",), (commitment,))
        assert run(reserve).error is None

        for malformed in (
            b"",
            read[:-1],
            read + b"\0",
            read[:-1] + b"\x01",
            read[:4] + word(64) + read[36:],
            pq.SET_VALUE + word(64) + word(160) + word(2**256 - 1),
            pq.SET_VALUE
            + encode(("bytes", "bytes"), (other[:-1], commitment)),
            reserve[:140] + b"\x01" + reserve[141:],
            reserve[:-1] + b"\x01",
            grant[:4] + b"\x01" + grant[5:],
            grant[:-1] + b"\x02",
        ):
            assert isinstance(run(malformed, SYSTEM_ADDRESS).error, Revert)
        assert isinstance(run(read, value=U256(1)).error, Revert)

        # Put a different full key at the requested key's slot.
        storage = Storage(state, Call(ADDRESS, USER))
        conflict_slot = pq.entry_slot(pq.RegistryKey(other))
        assert conflict_slot % U256(4) == U256(0)
        record = (key + pq.OCCUPIED).ljust(96, b"\0")
        for index in range(3):
            chunk = record[index * 32 : (index + 1) * 32]
            storage.sstore(
                conflict_slot.wrapping_add(U256(index)),
                int.from_bytes(chunk, "big"),
            )
        before = copy_tx_state(state)
        conflict_read = pq.GET_VALUE + encode(("bytes",), (other,))
        conflict_clear = pq.SET_VALUE + encode(
            ("bytes", "bytes"), (other, pq.UNUSED)
        )
        assert isinstance(run(conflict_read).error, Revert)
        assert isinstance(run(conflict_clear).error, Revert)
        assert state == before

        assert run(occupy).error is None
        assert run(read).output == encode(("bytes",), (pq.OCCUPIED,))
        assert run(reserve).error is None
        assert run(read).output == encode(("bytes",), (commitment,))
        assert run(clear).error is None
        assert run(read).output == encode(("bytes",), (pq.UNUSED,))
        base = pq.entry_slot(pq.RegistryKey(key))
        for index in range(3):
            assert storage.sload(base.wrapping_add(U256(index))) == 0
        assert run(clear).error is None
        assert run(revoke, SYSTEM_ADDRESS).error is None
        assert isinstance(run(occupy).error, Revert)
