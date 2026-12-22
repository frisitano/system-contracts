# System contracts

Python specifications for Ethereum system contracts, built on
[execution-specs](https://github.com/ethereum/execution-specs). Handlers use EELS
execution frames, state and rollback.

## Contracts

- **History:** beacon roots and execution block hashes.
- **Validators:** deposits, withdrawal requests and consolidations.
- **Builders:** deposits and exit requests.
- **Deployment:** deterministic CREATE2 factory.
- **Drafts:** PQ validator deposits and top-ups, validator and builder PQ
  registration, XMSS voluntary exits and leanXMSS verification.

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

The [current verifier spec](src/system_contracts/drafts/leanxmss/spec.py)
matches [ethereum/lean-xmss at 6816394](https://github.com/ethereum/lean-xmss/tree/681639474482cf4128fc6699243ff5d56a82d11b).
It uses one 32-level tree with 20-byte nodes, a 40-byte public key and
message, and a 2,264-byte signature including the little-endian leaf index.
The standalone verifier accepts the upstream Solidity ABI.

## Draft EIP-8483 registrations

The builder and validator drafts follow the 40-byte leanXMSS format in
[EIPs PR #12927](https://github.com/ethereum/EIPs/pull/12927) at `93d91e2`
and the
queue bytecode in [sys-asm PR #62](https://github.com/ethereum/sys-asm/pull/62)
at `bc5fa02`. The shared proof-of-possession message is a 32-byte
chain-and-key digest followed by eight zero bytes. A proof may use any leaf.
Both roles charge a fixed 0.0005 ETH and omit the proof from the output.

| Path | Calldata | Dequeued record |
| --- | ---: | ---: |
| Builder registration | 2,352 bytes | 108 bytes |
| Validator registration | 2,394 bytes | 150 bytes |
| Validator consolidation | 128 bytes | 150 bytes |

Validator records carry 80 bytes of PQ material and a two-byte little-endian
sweep threshold. Consolidations carry a zero marker and a target BLS key in
the same record and have a zero sweep threshold.

## Draft PQ validator deposits

The [deposit draft](src/system_contracts/drafts/validators/pq_deposit.py)
separates initial deposits from signatureless top-ups and uses a configured
registry address. Before enabling deposits, the system caller seeds migrated
keys directly in that registry and grants the deposit contract write access.
The deposit system call takes empty calldata and resets the block counter.

A direct deposit (`0x00`) accepts an unused key and verifies its proof.
Preregistration (`0x02`) verifies that proof for an unused key and stores the
40-byte signed message as its pending value. It accepts no ETH, emits no
request, and uses no funding capacity. Finalization (`0x03`) requires a
pending key and matches the full stored message without taking a second proof.
Preregistration calldata packs the validator settings followed by the proof.
Finalization packs the same settings followed by the little-endian 64-bit
amount in gwei.
The funding caller chooses the amount. Both deposit paths mark the key
occupied through the registry ABI and emit the same tagged deposit request.
Top-ups (`0x01`) require an occupied key. The funding paths retain the exact
declared principal and share a limit of 64 requests per block. EL block
processing must forward the logs in receipt order and reset the counter at
block end.

The current signed message retains the existing domain-separated Keccak-256
digest followed by eight zero bytes. Its 40-byte encoding preserves the full
verifier input. The fixed padding adds no collision resistance.

The integration tests run the semantic deposit handler against both the Python
registry and its assembled runtime in EELS. They cover value transfer and
rollback across both contracts. The deposit handler has no matching runtime,
complete gas model, or Engine/CL integration.

## Draft PQ validator key registry

The [registry draft](src/system_contracts/drafts/validators/pq_registry.py)
owns the state of each 40-byte key. It stores the full key alongside its
40-byte value and checks the original key on lookup. Each record uses
three words from a four-word-aligned base. Authority slots use the fourth
position in each group. Values zero and one
represent unused and occupied keys. Other values are pending commitments.

Deployment initializes the system caller as a writer. Only the system
caller can grant or revoke write access, including its own. All writers
can set, replace, or clear individual values. Registry consumers own
admission and pending commitment verification. The registry uses a
standard Solidity ABI. Its
[geas runtime, constructor, and build instructions](evm/pq_registry/README.md)
are tested against the Python reference through EELS. EIP-8483 registration
continues to queue requests independently.

## Draft voluntary exits

The exit draft retains the reserved-leaf policy and uses the current
leanXMSS verifier. Public calldata contains a 40-byte key and a 2,264-byte
signature. The contract emits and dequeues a 40-byte key-only record.
An unused leaf below 32,768 may authorize an exit. The local chain-bound
exit digest is padded with eight zero bytes for the verifier.

These registration and exit encodings describe local drafts. They require
matching consensus request schemas and fresh queue state for integration.

## License

Original project code is licensed under [MIT](LICENSE-MIT) or
[Apache 2.0](LICENSE-APACHE), at your option. Upstream-derived portions retain
their applicable terms; notices are in [LICENSE](LICENSE).
