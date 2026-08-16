# Development entry points for makeitbright.
#
# Not exercised via `make` on the primary dev machine for this project (no
# `make` on Windows without WSL/Git-for-Windows extras) -- verified instead by
# running the underlying commands directly. Kept here for contributors on
# Linux/macOS and as the canonical definition of what "lint"/"test" mean.

PYTHON ?= python
VENV := .venv

.PHONY: venv install lint format test run clean

venv:
	$(PYTHON) -m venv $(VENV)

install:
	$(PYTHON) -m pip install -e ".[dev]"

lint:
	ruff check src tests
	mypy src

format:
	ruff format src tests
	ruff check --fix src tests

test:
	pytest

run:
	makeitbright $(ARGS)

clean:
	rm -rf $(VENV) .pytest_cache .mypy_cache .ruff_cache **/__pycache__ *.egg-info
