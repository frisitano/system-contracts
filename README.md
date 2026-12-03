# System contracts

Python specifications for Ethereum system contracts, built on
[execution-specs](https://github.com/ethereum/execution-specs). Handlers use EELS
execution frames, state and rollback.

## Contracts

- **History:** beacon roots and execution block hashes.
- **Validators:** deposits, withdrawal requests and consolidations.
- **Builders:** deposits and exit requests.
- **Deployment:** deterministic CREATE2 factory.
- **Drafts:** validator and builder PQ registration, XMSS voluntary exits and
  leanXMSS verification.

Builder references and draft contracts are opt-in. Fork namespaces organize
specifications; they do not activate protocol rules.

## Layout

```text
src/system_contracts/forks/   Contract specifications by fork and domain
src/system_contracts/drafts/  Proposed contracts and verifier
src/system_contracts/utils/   Shared queue, fee and state helpers
tests/                       Tests, pinned bytecode and source manifests
```

Contract modules define input/output types first, followed by entry points,
operations and helpers. The validator deposit interface is in `deposit.sol`.

## Development

Requires Python 3.12–3.13 and [uv](https://docs.astral.sh/uv/).

```sh
uv sync --locked
uv run --locked pytest
uv run --locked ruff format --check .
uv run --locked ruff check .
uv run --locked mypy
```

`just check` runs formatting, lint, type checks and tests together.

## Execution

The interpreter adapter compares Python results with canonical EVM bytecode
and uses the bytecode's gas and error results. Semantic-only mode skips that
comparison and does not provide complete gas accounting. Consensus-layer
processing and production client integration are outside this repository.

Pinned bytecode and source hashes are in `tests/fixtures`.

## leanXMSS parameters

The pinned verifier uses 16-byte (128-bit) internal hash outputs: the first
16 bytes of Keccak-256. Its public key is 32 bytes (root16 + public parameter16),
and its signature is 2404 bytes (leaf index4 + two 1200-byte layers). Hash
inputs include a public parameter and a 16-byte domain address separating
layers, positions and hash operations; this is not an Ethereum address.
These are encoding parameters, not a claim of 128-bit post-quantum security.
See the pinned [Solidity reference](https://github.com/ethereum/leanxmss-evm-verifier/blob/cf5af0a662371f748bee3e9d3111ff7c406b4219/contracts/test/helpers/LeanXmssReference.sol)
and [source manifest](tests/fixtures/leanxmss_sources.json).

## License

Original project code is licensed under [MIT](LICENSE-MIT) or
[Apache 2.0](LICENSE-APACHE), at your option. Upstream-derived portions retain
their applicable terms; notices are in [LICENSE](LICENSE).
