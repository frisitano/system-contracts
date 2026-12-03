set positional-arguments := true

# List the available commands.
[default]
list:
    @just --list

# Install the locked development environment.
setup:
    uv sync --locked

# Run unit and EELS bytecode differential tests.
test:
    uv run --locked pytest

# Check formatting and lint without changing files.
lint:
    uv run --locked ruff format --check .
    uv run --locked ruff check .

# Type-check the executable specifications.
typecheck:
    uv run --locked mypy

# Run all local checks.
check: lint typecheck test
