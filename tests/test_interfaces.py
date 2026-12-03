"""Keep the documented interface catalogue and canonical fixtures in sync."""

import hashlib
import json
from pathlib import Path

from system_contracts import CONTRACTS, Fork

ROOT = Path(__file__).parents[1]


def test_catalogue_matches_fork_registry():
    catalogue = json.loads((ROOT / "api/contracts.json").read_text())
    for fork in Fork:
        expected = {
            contract["address"]
            for contract in catalogue["contracts"]
            if fork.value in contract["forks"]
        }
        assert expected == {
            "0x" + address.hex() for address in CONTRACTS[fork]
        }
    assert catalogue["transport"] == "raw EVM call"


def test_bytecode_fixtures_match_recorded_hashes():
    directory = ROOT / "tests/fixtures"
    manifest = json.loads((directory / "sources.json").read_text())
    for name, source in manifest["contracts"].items():
        bytecode = bytes.fromhex(
            (ROOT / "bytecode" / name / "main.hex").read_text()
        )
        assert hashlib.sha256(bytecode).hexdigest() == source["sha256"]
