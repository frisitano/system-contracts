"""Load pinned bytecode fixtures from source or installed distribution data.

Fixtures include deployed runtimes and pinned experimental references. Loading
them neither deploys accounts nor initializes constructor state. CODE contains
only the deployed reference set; drafts without supplied bytecode stay absent.
"""

from importlib.metadata import distribution
from pathlib import Path

CONTRACT_MODULES = {
    "beacon_roots": "system_contracts.forks.cancun.history.beacon_roots",
    "history": "system_contracts.forks.prague.history.block_hashes",
    "withdrawals": "system_contracts.forks.prague.validators.withdrawals",
    "consolidations": (
        "system_contracts.forks.prague.validators.consolidations"
    ),
    "deposit": "system_contracts.forks.muir_glacier.validators.deposit",
    "builder_deposits": "system_contracts.forks.amsterdam.builders.deposits",
    "builder_exits": "system_contracts.forks.amsterdam.builders.exits",
    "factory": "system_contracts.forks.prague.deployment.factory",
}


RUNTIME_FILES = {
    name: f"{name}.hex"
    for name in (
        *CONTRACT_MODULES,
        "pq_validator_registration",
        "pq_builder_registration",
        "pq_registry",
        "pq_registry_initcode",
        "leanxmss",
        "leanxmss_current",
    )
}


def load_runtime(name: str) -> bytes:
    """Load named fixtures without registering drafts as deployed contracts."""
    filename = RUNTIME_FILES[name]
    repository = Path(__file__).resolve().parents[2]
    source = repository / "tests" / "fixtures" / "bytecode" / filename
    if source.is_file():
        return bytes.fromhex(source.read_text())

    # Wheels install the same fixtures as data files, not as a test package.
    installed = distribution("system-contracts")
    for resource in installed.files or ():
        if tuple(resource.parts[-4:]) == (
            "share",
            "system-contracts",
            "bytecode",
            filename,
        ):
            return bytes.fromhex(installed.locate_file(resource).read_text())
    raise FileNotFoundError(f"missing bytecode fixture: {filename}")


CODE = {name: load_runtime(name) for name in CONTRACT_MODULES}
