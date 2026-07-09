.PHONY: all build format install lint system test

all: lint test build

build:
	uv build

format:
	uv run ruff format ipregistry_django tests
	uv run ruff check --fix ipregistry_django tests

install:
	uv sync

lint:
	uv run ruff check ipregistry_django tests
	uv run ruff format --check ipregistry_django tests

system:
	uv run pytest tests/system -ra -o addopts=

test:
	uv run pytest
