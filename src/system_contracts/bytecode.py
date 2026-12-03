"""Read runtime.hex beside each contract spec using package resources.

These are canonical deployed runtimes, not compiled interface files. Loading
them neither deploys accounts nor initializes constructor state. Drafts without
a pinned runtime remain outside this catalogue.
"""

from importlib.resources import files

CONTRACT_PACKAGES = {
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


def load_runtime(name: str) -> bytes:
    """Load the same canonical bytes from a checkout or installed package."""
    package = CONTRACT_PACKAGES[name]
    return bytes.fromhex(files(package).joinpath("runtime.hex").read_text())


CODE = {name: load_runtime(name) for name in CONTRACT_PACKAGES}
