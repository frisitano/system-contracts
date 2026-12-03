"""Replay pinned upstream cases, including the leaf-zero bytecode wrapper."""

import json
from importlib.resources import files
from pathlib import Path

import pytest
from ethereum.forks.prague.vm import interpreter
from ethereum.forks.prague.vm.exceptions import Revert
from ethereum.state import Address

from system_contracts import Fork
from system_contracts.cryptography.leanxmss import spec as xmss
from system_contracts.eels import Contract, installed

from .conftest import CODE, USER, new_state
from .helpers import Call, message_for, word

VECTORS = json.loads(
    (Path(__file__).parent / "fixtures/leanxmss_vectors.json").read_text()
)["vectors"]
ADDRESS = Address(b"\xcc" * 20)  # Test-only, not an allocated address.
RUNTIME = bytes.fromhex(
    files("system_contracts.cryptography.leanxmss")
    .joinpath("runtime.hex")
    .read_text()
)


def decode(value):
    return bytes.fromhex(value.removeprefix("0x"))


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v["name"])
def test_reference_matches_upstream_expected_result(vector):
    # Upstream null denotes malformed input; this boolean API returns false.
    data = vector["input"]
    assert xmss.verify(
        decode(data["public_key"]),
        decode(data["message"]),
        decode(data["signature"]),
    ) is bool(vector["output"])


@pytest.mark.parametrize("vector", VECTORS, ids=lambda v: v["name"])
def test_leaf_zero_entrypoint_matches_actual_runtime(vector, monkeypatch):
    monkeypatch.setitem(CODE, ADDRESS, RUNTIME)
    state = new_state()
    data = vector["input"]
    key, message, signature = (
        decode(data[field]) for field in ("public_key", "message", "signature")
    )
    expected = (
        vector["output"] and int.from_bytes(signature[:4], "little") == 0
    )
    call = Call(ADDRESS, USER, key + message + signature, is_static=True)
    with installed(
        Fork.PRAGUE, {ADDRESS: Contract(xmss.execute, RUNTIME)}, verify=True
    ):
        result = interpreter.process_message_call(message_for(state, call))
    if expected:
        assert result.error is None and result.return_data == word(1)
    else:
        assert isinstance(result.error, Revert) and result.return_data == b""


def test_dependency_resources_are_not_a_mainnet_deployment():
    resource = files("system_contracts.cryptography.leanxmss")
    assert resource.joinpath("spec.py").is_file()
    assert not resource.joinpath("interface.sol").is_file()
    assert len(RUNTIME) == 1038
