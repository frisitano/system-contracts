"""Flat specs retain separate fixtures; deposit keeps its Solidity ABI."""

from importlib import import_module
from pathlib import Path

from system_contracts.bytecode import (
    CONTRACT_MODULES,
    RUNTIME_FILES,
    load_runtime,
)


def test_contract_specs_and_separate_fixtures_are_available():
    for name, path in CONTRACT_MODULES.items():
        module = import_module(path)
        assert module.__file__ is not None
        source = Path(module.__file__)
        assert source.is_file()
        assert not source.with_name("runtime.hex").is_file()
        assert load_runtime(name)
        assert source.with_name("interface.sol").is_file() == (
            name == "deposit"
        )
        assert "https://eips.ethereum.org/EIPS/eip-" in source.read_text()


def test_pq_voluntary_exit_has_no_fabricated_runtime():
    from system_contracts.drafts.validators import pq_voluntary_exit

    assert pq_voluntary_exit.__file__ is not None
    assert Path(pq_voluntary_exit.__file__).name == "pq_voluntary_exit.py"
    assert "pq_voluntary_exit" not in RUNTIME_FILES


def test_preregistration_runtime_matches_upstream_resource():
    from system_contracts.drafts.validators import pq_registration

    assert pq_registration.__file__ is not None
    assert Path(pq_registration.__file__).name == "pq_registration.py"
    assert len(load_runtime("pq_validator_registration")) == 1629
