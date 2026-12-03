# System Contracts

Executable Python reference specifications for Ethereum system contracts.
The goal is a central, readable definition of contract behavior independent of
whether an implementation uses deployed bytecode, host-supplied bytecode or
native handlers.

The project takes its state model, types, fork-oriented organization and
uv/just/pytest/ruff/mypy tooling from
[execution-specs](https://github.com/ethereum/execution-specs). Its separate,
versioned interface documentation is inspired by
[execution-apis](https://github.com/ethereum/execution-apis). These are EVM call
interfaces, not JSON-RPC methods or a new ABI for existing contracts.

## Implemented scope

| Contract | First supported fork | Specification module |
| --- | --- | --- |
| Beacon roots — EIP-4788 | Cancun | `forks/cancun/beacon_roots.py` |
| Beacon roots — unchanged | Prague | `forks/prague/beacon_roots.py` |
| Block-hash history — EIP-2935 | Prague | `forks/prague/history.py` |
| Withdrawal requests — EIP-7002 | Prague | `forks/prague/withdrawals.py` |
| Consolidation requests — EIP-7251 | Prague | `forks/prague/consolidations.py` |

Each module exposes named Python operations and the contract's existing raw
calldata/caller dispatcher. Shared Prague queue mechanics live in `queue.py`.
The explicit fork registry never activates a contract by wall-clock inference.
An opt-in [PQ voluntary-exit draft](docs/drafts/pq-validator-exit.md) models
Kevaundray's PR #14 using explicit chain-ID and cryptographic-verifier inputs.
It is not registered as a deployed fork or allocated a protocol address.
Other draft builder, PQ and preregistration contracts remain out of scope.

## Get started

Install [uv](https://docs.astral.sh/uv/), then:

```sh
uv sync --locked
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy
uv run --locked python examples/withdrawal.py
uv run --locked python examples/pq_exit.py
```

With [just](https://just.systems/) installed, `just check` runs the same checks.
Dependencies and Python are pinned by `uv.lock` and `.python-version`; EELS is
pinned to `8fd0475c91acc1d2ccc5295a5167f6cbc7e9d7ca` rather than a moving branch.

## What this version establishes

The handlers use real EELS `Address`, `U256`, `TransactionState`, storage and
transaction snapshots. The call wrapper commits state and logs only on success
and models value transfer and static-write rejection. The modules specify the
EL contract behavior, not CL eligibility or withdrawal authority.

Tests run the canonical bytecode through the actual pinned EELS EVM and compare
success/revert, return bytes, logs, account balances and storage after stateful
call traces. Fixtures are committed with exact upstream paths and SHA-256 hashes.

**This is a semantic reference, not a production native replacement.** It does
not model opcode gas charges, out-of-gas behavior, warm/cold accesses, refunds,
witnesses, tracing, nested call frames, delegation, or transaction validity.
Selected differential tests are evidence for the exercised cases, not a proof
of equivalence for every input or fork. The reference can run without a gas
budget, so do not expose it to untrusted, unbounded workloads as a service.

## Specification and interface

- [Architecture and call boundary](docs/specification.md)
- [Contract inputs, outputs and state layouts](docs/contracts/README.md)
- [Machine-readable interface catalogue](api/contracts.json)
- [Pinned sources and bytecode provenance](tests/fixtures/sources.json)
- [Third-party provenance](THIRD_PARTY.md)

Contributions should favor explicit state transitions and readable functions.
Add a fork-specific module when behavior changes, preserve historical rules,
and extend differential vectors before claiming new correspondence.
