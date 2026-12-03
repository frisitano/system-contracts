# Third-party provenance

This private experimental repository does not select a distribution license for
its newly authored material. Upstream material retains its original terms.

- `ethereum-execution` is an external dependency pinned to
  `ethereum/execution-specs@8fd0475c91acc1d2ccc5295a5167f6cbc7e9d7ca` (CC0-1.0).
- `tests/fixtures/*.hex` are runtime bytes extracted from that EELS revision.
  `tests/fixtures/sources.json` records exact paths and SHA-256 hashes.
- Contract rules are based on EIPs 4788, 2935, 7002 and 7251, reviewed at
  `ethereum/EIPs@66cf1f2ba4455873a82a59798baa28684d957528` (CC0).
- Tooling/organization are inspired by execution-specs and interface
  documentation by execution-apis. No upstream client or API source tree is
  vendored here.
