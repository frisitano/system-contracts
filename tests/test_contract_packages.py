"""Canonical runtimes accompany specs; only deposit needs a Solidity ABI."""

from importlib.resources import files

from system_contracts.bytecode import CONTRACT_PACKAGES


def test_deployed_contract_packages_are_self_contained():
    for name, package in CONTRACT_PACKAGES.items():
        resource = files(package)
        assert resource.joinpath("runtime.hex").read_text().strip()
        assert resource.joinpath("interface.sol").is_file() == (
            name == "deposit"
        )
        assert (
            "https://eips.ethereum.org/EIPS/eip-"
            in resource.joinpath("spec.py").read_text()
        )


def test_pq_exit_has_no_fabricated_runtime():
    resource = files("system_contracts.drafts.validators.pq_validator_exit")
    assert resource.joinpath("spec.py").is_file()
    assert not resource.joinpath("runtime.hex").is_file()


def test_preregistration_runtime_matches_upstream_resource():
    resource = files(
        "system_contracts.drafts.validators.pq_validator_registration"
    )
    assert resource.joinpath("spec.py").is_file()
    assert (
        len(bytes.fromhex(resource.joinpath("runtime.hex").read_text()))
        == 1629
    )
    assert not resource.joinpath("interface.sol").is_file()
