# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] - 2026-07-09

### Changed

- Threat blocking (middleware and decorator) now raises `PermissionDenied` instead of
  returning a plain-text response, so the project's `handler403` and custom 403 template
  render blocked requests, consistent with `permission_required`.
- The testing fake's assertion helpers raise explicit `AssertionError`s, so they keep
  working when Python runs with the `-O` flag.

## [1.0.0] - 2026-07-09

### Added

- `IpregistryMiddleware` exposing a lazy, per-request-memoized `request.ipregistry`
  attribute backed by the [`ipregistry`](https://pypi.org/project/ipregistry/) SDK.
- `BlockCountriesMiddleware` (451) and `BlockThreatsMiddleware` (403) for site-wide
  geoblocking and threat blocking, plus `allow_countries`, `block_countries` and
  `block_threats` view decorators (sync and async views).
- `get_ipregistry` / `aget_ipregistry` fail-open request helpers and direct lookup
  functions (`lookup_ip`, `lookup_asn`, batch and origin variants, User-Agent parsing).
- Guards: `is_bot`, `is_eu` (GDPR), `is_public_ip`, `is_threat`.
- Django cache integration for lookups (any backend, hashed keys, configurable alias,
  TTL and prefix) with per-request memoization on top.
- `ipregistry` template context processor.
- `ipregistry_lookup` management command.
- Django system checks for configuration mistakes.
- `fake_ipregistry` / `IpregistryFake` testing utilities with lookup assertions.
- Configuration via a single `IPREGISTRY` setting with `IPREGISTRY_API_KEY` and
  `IPREGISTRY_BASE_URL` environment fallbacks, including the `"eu"` base URL shortcut,
  trusted proxy header, development IP and fail-open/fail-closed behavior.

[Unreleased]: https://github.com/ipregistry/ipregistry-django/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/ipregistry/ipregistry-django/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/ipregistry/ipregistry-django/releases/tag/v1.0.0
