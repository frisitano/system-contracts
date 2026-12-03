# System contracts

Readable Python specifications for Ethereum protocol contracts, built directly
on [execution-specs](https://github.com/ethereum/execution-specs) (EELS).
Handlers accept its `Evm` frame, like precompiles. EELS owns messages, value
transfer, state journals, exceptions and rollback. There is no separate call,
context, account or result model.

Tooling follows execution-specs: uv, just, pytest, Ruff and strict mypy. The
central interface catalogue is inspired by
[execution-apis](https://github.com/ethereum/execution-apis); these are EVM
contract interfaces, not JSON-RPC methods or a new wire ABI.

## Coverage

| Contract | Reference | Routing |
| --- | --- | --- |
| Beacon roots, EIP-4788 | `forks/cancun/history/beacon_roots.py` | Cancun/Prague reference registry |
| Validator deposit | `forks/muir_glacier/validators/deposit/spec.py` | Cancun/Prague reference registry |
| History, EIP-2935 | `forks/prague/history/block_hashes.py` | Prague reference registry |
| Withdrawal requests, EIP-7002 | `forks/prague/validators/withdrawals.py` | Prague reference registry |
| Consolidation requests, EIP-7251 | `forks/prague/validators/consolidations.py` | Prague reference registry |
| Builder deposits and exits, EIP-8282 | `forks/amsterdam/builders/` | Explicit opt-in; no active Prague system hooks |
| Deterministic factory, EIP-7997 | `forks/prague/deployment/factory.py` | Separate deployment infrastructure |

These cover the seven deployed consensus-facing bytecode contracts in our
[fixed-block mainnet inventory](docs/inventory.md), plus the deterministic
factory. This is not a catalogue of every application contract. Deployment
alone does not establish activation: the observed configuration lists five
current protocol contracts; both builder contracts were deployed ahead of
system-hook activation. The references do not implement full block processing.

The [PQ voluntary-exit draft](docs/drafts/pq-validator-exit.md) and
[PQ validator preregistration draft](docs/drafts/pq-validator-registration.md)
and [PQ builder registration draft](docs/drafts/pq-builder-registration.md)
are opt-in,
separate from deployed coverage. XMSS paths use the tested Python
[leanXMSS dependency](docs/drafts/leanxmss.md), with explicit overrides.
Its separate runtime is an upstream test wrapper, not a deployed contract.
The exit draft accepts only XMSS v1 exits with a signed earliest-valid epoch. These wire formats and
queue layouts are local design extensions, not upstream PR14 behavior.

Unchanged contracts have one definition under their deployment-era fork; later
registries reuse it. Validator deposit was deployed during Muir Glacier on
14 October 2020 ([Ethereum timeline](https://ethereum.org/ethereum-forks/#staking-deposit-contract-deployed)).
Its source location does not add a complete Muir Glacier EVM execution profile.

Contract definitions are grouped within each fork by responsibility:
`validators` (deposits, withdrawals/exits, consolidations), `builders`,
`history` (beacon roots and execution hashes), and `deployment` (factory).
Queue helpers stay with their consumers. Proposed PQ contracts stay under `drafts/validators` or `drafts/builders`;
grouping them does not imply deployment or activation.

## Contract packages

Single-file contracts are named modules within their fork/domain. Packages
remain where multiple implementation files or contract assets belong together
(deposit ABI and leanXMSS shared types). Later fork registries reuse
unchanged specs. Docstrings link to originating EIPs or canonical sources.
Only validator deposit includes `interface.sol`: it has a genuine selector-based
ABI and event. Raw-calldata contracts are described directly by Python schemas
and wire-format documentation, without fallback-only Solidity interfaces.

Pinned runtime bytecode lives in `tests/fixtures/bytecode/*.hex`, separate from
contract specifications. `bytecode.py` reads these fixtures in a checkout;
wheels install identical files under `share/system-contracts/bytecode` and use
distribution metadata to find them. Only the eight deployed references enter
CODE. Both registration drafts and the leaf-zero XMSS wrapper retain their
experimental fixtures without deployed registration. No exit bytecode is
invented. Constructors are not synthesized; provenance stays in tests/fixtures.

## Run

```sh
uv sync --locked
uv run --locked pytest
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked mypy
```

`just check` runs the checks. EELS is pinned to
`8fd0475c91acc1d2ccc5295a5167f6cbc7e9d7ca` in the dependency and lockfile.

Strict mypy covers the source package, shared EELS test helpers and the packed-record tests. Test
observations carry explicit output/log/error/gas types; individual test functions
are not all included in strict type checking. Deposit ABI decoding/encoding uses
pinned `eth-abi`, retaining Solidity-specific bounds and permissive padding.

Request decoders validate byte lengths before constructing EELS fixed-size
fields (`Bytes32`, `Bytes48`, `Bytes96`, `U64`). Handlers annotate amounts in
gwei, payments in wei, keys, hashes, outputs and collections explicitly. These
width constraints do not establish cryptographic validity or CL authorization.
EVM storage words and arithmetic use `U256` with explicit wrapping operations.
Host loop counts, byte offsets and gas retain their appropriate `int`/`Uint`
types; ring indexing and zero-clamped fee decay keep their distinct semantics.

Packed request and output dataclasses inherit `PackedRecord`. Its decode/encode
methods derive field widths from EELS `FixedBytes` types, `U64` and `U256`;
byte order is required explicitly. Short or trailing calldata reverts. Incorrect
schema declarations or incorrectly typed constructed values are programming
errors. This codec handles flat fixed-width packed records, not ABI or SSZ.
Validator deposit ABI still uses eth-abi. PQ proof bytes have an explicit
fixed-size EELS subtype; parsing their cryptographic internals remains separate.

## Execution and assurance

Each `execute(evm: Evm) -> None` sets `evm.output`. Named operations expose
readable logic; small helpers encode words and access the actual EELS journal.
The [scoped interpreter adapter](docs/eels.md) runs handlers during real EELS
message processing, including nested calls. Its default verification mode also
executes canonical bytecode, comparing effects and retaining the bytecode gas
and error result. It provides no speedup. Opt-in semantic mode skips that
oracle; most handlers then have **no complete execution gas schedule**.

Tests compare selected stateful traces against canonical bytecode. Passing
vectors is not a universal equivalence proof or a production native replacement.
CL eligibility, full-fork processing, tracing and witness equivalence remain
outside scope. The interpreter adapter is process-global and serial; semantic
execution is not CPU-bounded by the bytecode gas budget. Do not serve untrusted
workloads using this research adapter.

- [Execution boundary](docs/specification.md)
- [Interfaces and layouts](docs/contracts/README.md)
- [Machine-readable catalogue](api/contracts.json)
- [Inventory and exclusions](docs/inventory.md)
- [Third-party provenance](THIRD_PARTY.md)

Request schema names, input/output encodings and Engine API transport boundaries
are listed in [Contract request types](docs/request-types.md).
