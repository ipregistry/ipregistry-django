"""
Copyright 2026 Ipregistry (https://ipregistry.co).

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

   https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
"""

import os
from typing import Any

from django.conf import settings as django_settings

EU_BASE_URL = "https://eu.api.ipregistry.co"

THREAT_SIGNALS = ("anonymous", "proxy", "relay", "tor", "vpn")

DEFAULTS: dict[str, Any] = {
    # ISO 3166-1 alpha-2 codes allowed by BlockCountriesMiddleware (all others get 451).
    "ALLOW_COUNTRIES": [],
    # Ipregistry API key. Falls back to the IPREGISTRY_API_KEY environment variable.
    "API_KEY": "",
    # None uses the default endpoint, "eu" the EU endpoint, any other value verbatim.
    # Falls back to the IPREGISTRY_BASE_URL environment variable.
    "BASE_URL": None,
    # ISO 3166-1 alpha-2 codes blocked by BlockCountriesMiddleware (451).
    "BLOCK_COUNTRIES": [],
    # Extra opt-in signals for BlockThreatsMiddleware: anonymous, proxy, relay, tor, vpn.
    # Core threat signals (threat, attacker, abuser) always block when the middleware is on.
    "BLOCK_THREATS": [],
    # Cache lookups with Django's cache framework (per-IP, CACHE_TTL seconds).
    "CACHE": True,
    "CACHE_ALIAS": "default",
    "CACHE_KEY_PREFIX": "ipregistry",
    "CACHE_TTL": 600,
    # HTTP header holding the real client IP when behind a trusted proxy,
    # e.g. "X-Forwarded-For" or "CF-Connecting-IP". None uses REMOTE_ADDR.
    "CLIENT_IP_HEADER": None,
    # Fixed public IP used instead of private/reserved client IPs (localhost development).
    "DEVELOPMENT_IP": None,
    # URL path prefixes the blocking middlewares never act on. None automatically
    # exempts STATIC_URL and MEDIA_URL.
    "EXEMPT_PATHS": None,
    # When True (default), lookup failures never block requests. When False, the
    # blocking middlewares and decorators respond with 503 on lookup failure.
    "FAIL_OPEN": True,
    # Comma-separated field selection applied to every lookup (e.g. "ip,location,security").
    "FIELDS": None,
    # Resolve the reverse DNS hostname for looked up IPs (consumes extra credits).
    "HOSTNAME": False,
    # Retry attempts for failed requests. Kept low so failures don't stall page loads.
    "RETRIES": 1,
    "RETRY_INTERVAL": 1.0,
    "RETRY_ON_SERVER_ERROR": True,
    "RETRY_ON_TOO_MANY_REQUESTS": False,
    # Per-request timeout in seconds. Kept low because lookups sit on the request path.
    "TIMEOUT": 5,
}

_ENV_FALLBACKS = {
    "API_KEY": "IPREGISTRY_API_KEY",
    "BASE_URL": "IPREGISTRY_BASE_URL",
}


def exempt_paths() -> list[str]:
    paths = setting("EXEMPT_PATHS")
    if paths is not None:
        return list(paths)
    paths = []
    for name in ("MEDIA_URL", "STATIC_URL"):
        url = getattr(django_settings, name, None)
        if url and isinstance(url, str) and url.startswith("/") and url != "/":
            paths.append(url)
    return paths


def resolve_base_url() -> str | None:
    """Return the base URL to use, or None for the SDK default endpoint."""
    base_url = setting("BASE_URL")
    if base_url is None or base_url == "":
        return None
    if isinstance(base_url, str) and base_url.lower() == "eu":
        return EU_BASE_URL
    return base_url


def setting(name: str) -> Any:
    configured = user_settings()
    if name in configured:
        return configured[name]
    env_var = _ENV_FALLBACKS.get(name)
    if env_var is not None:
        value = os.environ.get(env_var)
        if value:
            return value
    return DEFAULTS[name]


def user_settings() -> dict[str, Any]:
    return getattr(django_settings, "IPREGISTRY", None) or {}
