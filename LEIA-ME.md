# Cursor setup: agentdetect

Tested 6 Dec 2026 with ruff 0.17.6, mypy 2.4.1, xenon 0.9.3 and pytest 9.2: a function with
complexity 9 is blocked by ruff (C901) and xenon, and coverage below 85% fails pytest.

## Install (Windows default: venv + pip)

`uv` crashes on some Windows hosts. Prefer:

```
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
python -m pip install -e ".[dev]"
pre-commit install
```

On Linux/macOS (or when `uv` works), `uv sync` remains optional.

## Where scaffold files land

| File here | Path in the repo |
| --- | --- |
| rules/*.mdc | .cursor/rules/ |
| templates/.github/workflows/ci.yml | .github/workflows/ci.yml |
| LICENSE, CITATION.cff, CHANGELOG.md, ETHICS.md | repository root |
| docs/data-card.md, model-card.md | docs/ |
| pyproject.toml | pyproject.toml |
| pre-commit-config.yaml | .pre-commit-config.yaml |
| cursorignore | .cursorignore |
| gitignore-acrescentar.txt | merge into .gitignore |

## Files only Leonardo writes

- `docs/FASE_ATUAL.md`: one line, e.g. `F1 Lab`.
- `docs/protocol/APPROVED.md`: only when approving the protocol. Date, version, commit of `protocolo.md`.
  Until it exists, rules forbid code in `src/` and `lab/`.

## Checks before done

```
python -m ruff format .
python -m ruff check . --fix
python -m mypy src
python -m xenon --max-absolute B --max-modules B --max-average A src
python -m pytest -q --cov
```

## Validation loop

1. Ask Cursor for the task.
2. Copy the "Relatório para validação" and a small diff if needed.
3. Paste into the project for gate / held-out / forbidden-feature / complexity review.
