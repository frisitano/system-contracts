"""Bytecode fixtures stay separate; only deposit needs a Solidity ABI."""

from importlib.resources import files

from system_contracts.bytecode import (
    CONTRACT_PACKAGES,
    RUNTIME_FILES,
    load_runtime,
)


def test_contract_specs_and_separate_fixtures_are_available():
    for name, package in CONTRACT_PACKAGES.items():
        resource = files(package)
        assert not resource.joinpath("runtime.hex").is_file()
        assert load_runtime(name)
        assert resource.joinpath("interface.sol").is_file() == (
            name == "deposit"
        )
        assert (
            "https://eips.ethereum.org/EIPS/eip-"
            in resource.joinpath("spec.py").read_text()
        )


def test_pq_voluntary_exit_has_no_fabricated_runtime():
    resource = files("system_contracts.drafts.validators.pq_voluntary_exit")
    assert resource.joinpath("spec.py").is_file()
    assert not resource.joinpath("runtime.hex").is_file()
    assert "pq_voluntary_exit" not in RUNTIME_FILES


def test_preregistration_runtime_matches_upstream_resource():
    resource = files("system_contracts.drafts.validators.pq_registration")
    assert resource.joinpath("spec.py").is_file()
    assert len(load_runtime("pq_validator_registration")) == 1629
    assert not resource.joinpath("interface.sol").is_file()
