"""Contract specifications and interfaces accompany canonical runtime data."""

from importlib.resources import files

import pytest

from system_contracts.bytecode import CONTRACT_PACKAGES


def test_deployed_contract_packages_are_self_contained():
    for package in CONTRACT_PACKAGES.values():
        resource = files(package)
        assert resource.joinpath("runtime.hex").read_text().strip()
        assert resource.joinpath("interface.sol").read_text().strip()
        source = resource.joinpath("spec.py").read_text()
        assert "https://eips.ethereum.org/EIPS/eip-" in source


@pytest.mark.parametrize(
    "name", ["pq_validator_exit", "pq_validator_registration"]
)
def test_pq_draft_has_no_fabricated_deployed_runtime(name):
    resource = files(f"system_contracts.drafts.validators.{name}")
    assert resource.joinpath("spec.py").is_file()
    assert resource.joinpath("interface.sol").is_file()
    assert not resource.joinpath("runtime.hex").is_file()
