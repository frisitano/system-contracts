# Working in this repository

This is an executable specification, not production client code. Prefer
readability and explicit state transitions over performance or abstractions.

- Use uv and the committed lock; `just check` or the README commands validate.
- Keep source lines at 79 columns; run ruff format/check and strict mypy.
- Keep contract behavior versioned by fork; never silently change an old fork.
- Share helpers within a fork. Copy unchanged handlers explicitly when starting
  another fork so historical specifications remain independently inspectable.
- Use the pinned execution-specs types and state implementation, not parallel
  account/storage models. Keep the semantic/gas boundary explicit.
- Update interface documentation and differential vectors with behavior changes.
- Never equate passing selected vectors with complete bytecode equivalence.
- Do not install automatic Git hooks. Do not post reviews or contact maintainers
  without explicit authorization.
