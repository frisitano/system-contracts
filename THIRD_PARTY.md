# Third-party provenance

This private experimental repository does not select a distribution license for
its newly authored material. Upstream material retains its original terms.

- `ethereum-execution` is an external dependency pinned to
  `ethereum/execution-specs@8fd0475c91acc1d2ccc5295a5167f6cbc7e9d7ca` (CC0-1.0).
- The four original colocated `runtime.hex` runtimes are extracted from that EELS revision.
  `tests/fixtures/sources.json` records exact paths and SHA-256 hashes.
- Contract rules are based on EIPs 4788, 2935, 7002 and 7251, reviewed at
  `ethereum/EIPs@66cf1f2ba4455873a82a59798baa28684d957528` (CC0).
- Tooling/organization are inspired by execution-specs and interface
  documentation by execution-apis. No upstream client or API source tree is
  vendored here.

The opt-in PQ exit reference translates the algorithm in the MIT-marked
`PQValidatorExit.sol` and `RequestQueue.sol` from
`ethereum/leanxmss-evm-verifier@593b5927a228ccc59fcdff11a4934e50e52e0afc`.
Published exit vectors and exact provenance are recorded in
`tests/fixtures/pq_exit_sources.json`; the fixture-recognition test callback is
not a cryptographic verifier. The upstream source attribution is retained here.

Additional fixtures carry separate provenance: `deposit-source.json` pins the
CC0 Solidity deposit artifact; `builders-sources.json` pins sys-asm bytecode;
`factory-sources.json` pins CC0 EIP-7997. `bytecode.py` loads the canonical runtime files directly. The wheel installs
the same files as package resources; no Python bytecode literals are maintained.

`eth-abi==6.0.0` is an external MIT-licensed dependency for ABI encoding/decoding.
No eth-abi implementation is vendored; Solidity-specific admission bounds remain
explicit in the deposit specification.

Authored interface.sol files describe existing call surfaces; they do not
produce the pinned runtimes. Raw contracts expose fallback, not invented ABI
selectors. Deposit ABI declarations follow its CC0 canonical source.

The validator PQ preregistration reference translates MIT-marked
`PQValidatorRegistration.sol`, `RegistrationQueue.sol` and `RequestQueue.sol`
from the same PR14 revision. Upstream proof tuples and exact source hashes
are recorded in `tests/fixtures/pq_registration_sources.json`. These tests
recognize fixtures; they do not implement XMSS verification.
