# Working in this repository

This is an executable specification, not production client code. Prefer
readability and explicit state transitions over performance or abstractions.

- Use uv and the committed lock; `just check` or the README commands validate.
- Keep source lines at 79 columns; run ruff format/check and strict mypy.
- Keep contract behavior versioned by fork; never silently change an old fork.
- Define each contract once under its deployment-era fork. Later registries
  reuse that definition; add another version only when contract behavior changes.
- Group contracts within each fork by validators, builders, history or
  deployment. Keep drafts distinct. Share types and helpers only when reused;
  keep contract-specific schemas and fork policies local.
- Use a named module for a single-file contract; keep a package only for
  multiple Python implementation files. Keep a Solidity interface adjacent to
  its named Python module. Pinned bytecode belongs in
  tests/fixtures/bytecode, loaded centrally by bytecode.py;
  keep __init__ small. Keep module headers focused on contract behavior;
  preserve source pins in fixture manifests; retain required upstream notices in LICENSE. Define contract
  calldata/output schemas near the top of the contract module; use Input
  for calldata and Request for CL-facing records, sharing identical fields
  where encodings can be selected explicitly. Follow types/constants with main
  entry points, operations and then lower-level helpers. Only the genuine
  selector-based validator deposit ABI needs deposit.sol. Document raw call
  formats in Python, never invent ABI selectors.
- Use the pinned execution-specs types and state implementation, not parallel
  account/storage models. Keep the semantic/gas boundary explicit.
- Use EELS fixed-width request fields and annotate handler locals when useful.
  Omit redundant local annotations when the same line calls that typed constructor.
  Validate lengths before constructors. Use U256 wrapping operations for EVM
  word arithmetic; reserve Uint/int for host indices, byte lengths and gas.
- Declare fixed packed wire layouts as PackedRecord dataclasses with EELS field
  types and explicit byte order; keep ABI/SSZ and admission policy separate.
- Update interface documentation and differential vectors with behavior changes.
- Never equate passing selected vectors with complete bytecode equivalence.
- Do not install automatic Git hooks. Do not post reviews or contact maintainers
  without explicit authorization.
