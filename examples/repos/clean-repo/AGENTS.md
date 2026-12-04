# Agent guide

## Setup

Install dependencies with `uv sync` and run the tests with `uv run pytest -q` before you propose a change.

## Conventions

- Python 3.12, formatted with `ruff format`; keep functions small and typed.
- Put new HTTP handlers in `src/app/routes/` and add a test next to the existing ones.
- Never commit secrets. Configuration comes from environment variables documented in `docs/config.md`.

Update AGENTS.md when you add a new top-level module.
