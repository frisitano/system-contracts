"""Contract specifications and interfaces accompany canonical runtime data."""

from importlib.resources import files

from system_contracts.bytecode import CONTRACT_PACKAGES


def test_deployed_contract_packages_are_self_contained():
    for package in CONTRACT_PACKAGES.values():
        resource = files(package)
        assert resource.joinpath("runtime.hex").read_text().strip()
        assert resource.joinpath("interface.sol").read_text().strip()
        source = resource.joinpath("spec.py").read_text()
        assert "https://eips.ethereum.org/EIPS/eip-" in source


def test_pq_draft_has_no_fabricated_deployed_runtime():
    resource = files("system_contracts.drafts.validators.pq_validator_exit")
    assert resource.joinpath("spec.py").is_file()
    assert resource.joinpath("interface.sol").is_file()
    assert not resource.joinpath("runtime.hex").is_file()
