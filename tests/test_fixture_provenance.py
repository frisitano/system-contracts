"""Check canonical bytecode fixtures against retained source hashes."""

import hashlib
import json
from pathlib import Path

from system_contracts.bytecode import load_runtime

ROOT = Path(__file__).parents[1]


def test_bytecode_fixtures_match_recorded_hashes():
    directory = ROOT / "tests/fixtures"
    manifest = json.loads((directory / "sources.json").read_text())
    for name, source in manifest["contracts"].items():
        bytecode = load_runtime(name)
        assert hashlib.sha256(bytecode).hexdigest() == source["sha256"]


def test_pq_registration_runtimes_match_recorded_hashes():
    directory = ROOT / "tests/fixtures"
    for name, manifest in (
        ("pq_validator_registration", "pq_registration_sources.json"),
        ("pq_builder_registration", "pq_builder_registration_sources.json"),
    ):
        source = json.loads((directory / manifest).read_text())
        bytecode = load_runtime(name)
        assert hashlib.sha256(bytecode).hexdigest() == source["runtime_sha256"]


def test_pq_registry_bytecode_matches_recorded_sources():
    manifest = ROOT / "tests/fixtures/pq_registry_sources.json"
    for name, source in json.loads(manifest.read_text())["contracts"].items():
        source_bytes = (ROOT / source["source"]).read_bytes()
        assert (
            hashlib.sha256(source_bytes).hexdigest() == source["source_sha256"]
        )
        assert (
            hashlib.sha256(load_runtime(name)).hexdigest() == source["sha256"]
        )
