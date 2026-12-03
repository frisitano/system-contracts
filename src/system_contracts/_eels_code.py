"""Load canonical runtimes from source or an installed distribution."""

from importlib.metadata import distribution
from pathlib import Path

NAMES = (
    "beacon_roots",
    "history",
    "withdrawals",
    "consolidations",
    "deposit",
    "builder_deposits",
    "builder_exits",
    "factory",
)


def load_runtime(name: str) -> bytes:
    """Read one canonical main.hex, including from an installed wheel."""
    if name not in NAMES:
        raise KeyError(name)
    relative = f"bytecode/{name}/main.hex"
    source = Path(__file__).resolve().parents[2] / relative
    if source.is_file():
        return bytes.fromhex(source.read_text())
    package = distribution("system-contracts")
    suffix = f"share/system-contracts/{relative}"
    for entry in package.files or ():
        if str(entry).endswith(suffix):
            return bytes.fromhex(package.locate_file(entry).read_text())
    raise FileNotFoundError(f"canonical runtime missing: {relative}")


CODE = {name: load_runtime(name) for name in NAMES}
