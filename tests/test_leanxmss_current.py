"""Compare the current leanXMSS model to upstream vectors and runtime."""

import json
from pathlib import Path

import pytest
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address

from system_contracts import Fork
from system_contracts.bytecode import load_runtime
from system_contracts.drafts.leanxmss import spec
from system_contracts.eels import Contract, installed

from .conftest import CODE, USER, new_state
from .helpers import Call, message_for, word

ADDRESS = Address(b"\xbd" * 20)
RUNTIME = load_runtime("leanxmss_current")
VECTORS = json.loads(
    (
        Path(__file__).parent / "fixtures/leanxmss_current_vectors.json"
    ).read_text()
)["vectors"]


@pytest.mark.parametrize(
    "vector", VECTORS, ids=lambda vector: str(vector["leaf"])
)
def test_verification_and_abi_match_runtime(vector, monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, RUNTIME)
    state = new_state()
    key = bytes.fromhex(vector["public_key"])
    message = bytes.fromhex(vector["message"])
    signature = bytes.fromhex(vector["signature"])
    public_key = spec.XmssPubkey.decode(key, byteorder="big")
    assert public_key.root == key[:20]
    assert public_key.parameter == key[20:]
    assert public_key.encode(byteorder="big") == key
    assert len(signature) == spec.XmssSignature.byte_length()
    parsed = spec.XmssSignature.decode(signature)
    assert parsed.leaf_index == vector["leaf"]
    assert len(parsed.chain_values) == 80
    assert parsed.chain_values[0] == signature[24:44]
    with pytest.raises(ValueError):
        spec.WotsChainValues(parsed.chain_values[:-1])
    assert parsed.encode() == signature
    assert public_key.verify(spec.XmssMessage(message), parsed)
    assert spec.verify(key, message, signature)
    assert not spec.verify(key[:-1], message, signature)
    assert not spec.verify(key, message, signature[:-1])
    assert not spec.verify(key, message[:-1], signature)

    head = (
        spec.VERIFY_SELECTOR
        + key[:20].ljust(32, b"\0")
        + key[20:].ljust(32, b"\0")
        + message.ljust(64, b"\0")
        + word(160)
    )

    def call(data):
        message = message_for(state, Call(ADDRESS, USER, data, is_static=True))
        return interpreter.process_message_call(message)

    with installed(Fork.PRAGUE, {ADDRESS: Contract(spec.execute, RUNTIME)}):
        payload = head + word(len(signature)) + signature
        assert call(payload).return_data == word(1)
        assert call(payload + bytes(8)).return_data == word(1)
        bad_proof = payload[:-1] + bytes([signature[-1] ^ 1])
        assert call(bad_proof).return_data == word(0)
        assert call(head + word(0)).return_data == word(0)
        assert isinstance(call(payload[:-1]).error, Revert)


@pytest.mark.parametrize("index", [0, 3, 4, 23, 24, 1623, 1624, 2263])
def test_tampering_rejects_each_signature_component(index):
    vector = VECTORS[0]
    key = bytes.fromhex(vector["public_key"])
    message = bytes.fromhex(vector["message"])
    proof = bytearray.fromhex(vector["signature"])
    proof[index] ^= 0x80
    assert not spec.verify(key, message, bytes(proof))
