# Contributing

Thanks for your interest in improving the Ipregistry Django integration!

## Development setup

The project uses [uv](https://docs.astral.sh/uv/):

```console
git clone https://github.com/ipregistry/ipregistry-django.git
cd ipregistry-django
uv sync
```

## Running checks

```console
make lint    # ruff check + format check
make test    # unit tests (offline, no API key needed)
make system  # live API tests (requires IPREGISTRY_API_KEY)
make all     # everything the CI gate runs
```

## Guidelines

- Follow the existing code style; `make format` applies it.
- Add or update tests for any behavior change.
- Update `CHANGELOG.md` under the `[Unreleased]` section.
- Keep names sorted alphabetically where order carries no meaning.

## Releasing (maintainers)

1. Move the `[Unreleased]` notes to a new `## [X.Y.Z] - YYYY-MM-DD` section in
   `CHANGELOG.md` and update the reference links.
2. Bump `__version__` in `ipregistry_django/__init__.py` and `version` in
   `pyproject.toml`.
3. Dispatch the **release** workflow on GitHub Actions with the version number.
   It verifies versions match, runs the full gate, publishes to PyPI via trusted
   publishing and creates the `vX.Y.Z` tag and GitHub release.
