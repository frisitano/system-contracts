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
Its current dual-scheme/epoch-bearing transport is a local extension, not an
upstream PR14 implementation or bytecode-equivalence claim.
Published legacy exit vectors and exact provenance are recorded in
`tests/fixtures/pq_exit_sources.json`; the fixture-recognition test callback is
not a cryptographic verifier. The upstream source attribution is retained here.

Additional fixtures carry separate provenance: `deposit-source.json` pins the
CC0 Solidity deposit artifact; `builders-sources.json` pins sys-asm bytecode;
`factory-sources.json` pins CC0 EIP-7997. `bytecode.py` loads the canonical runtime files directly. The wheel installs
the same files as package resources; no Python bytecode literals are maintained.

`eth-abi==6.0.0` is an external MIT-licensed dependency for ABI encoding/decoding.
No eth-abi implementation is vendored; Solidity-specific admission bounds remain
explicit in the deposit specification.

The deposit interface.sol describes its genuine CC0 callable/event ABI and did
not generate the canonical runtime. Raw contracts use Python/docs directly.

Preregistration now follows MIT-licensed sys-asm PR60 at
`032311a17d2478576c7711006380c3876cba534d`, with runtime equality to EELS PR4084
at `dc9cc667f4e23a0bd2d1506175e8c776f81143b4`. Its older proof-vector witness
remains separately pinned in `pq_registration_sources.json`.

Builder PQ registration follows the same sys-asm/EELS revisions, with exact
source/runtime hashes in `pq_builder_registration_sources.json`. It reuses
the separately attributed BLS/XMSS proof tuples.

The Python leanXMSS translation follows the MIT-marked LeanXmssReference.sol
from ethereum/leanxmss-evm-verifier at
`cf5af0a662371f748bee3e9d3111ff7c406b4219`. Its runtime is that repository's
copy of sys-asm's leaf-zero test wrapper, not newly compiled production code.
`leanxmss_sources.json` records source/runtime hashes, and
`leanxmss_vectors.json` records the 106 upstream YAML cases, their paths and
hashes. Upstream malformed-input null outcomes become false in our boolean API;
source outcomes are preserved in the fixtures. Attribution and MIT permissions
are retained below for these source-derived definitions and runtime artifacts.

Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
