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

import threading

from django.core.exceptions import ImproperlyConfigured
from django.dispatch import receiver
from django.test.signals import setting_changed
from ipregistry import IpregistryClient, IpregistryConfig, NoCache

from . import __version__, conf
from .cache import DjangoCacheAdapter

_client: IpregistryClient | None = None
_lock = threading.Lock()


def build_client() -> IpregistryClient:
    """Build a new SDK client from the ``IPREGISTRY`` Django setting."""
    api_key = conf.setting("API_KEY")
    if not api_key:
        raise ImproperlyConfigured(
            "No Ipregistry API key configured. Set IPREGISTRY['API_KEY'] in your "
            "Django settings or the IPREGISTRY_API_KEY environment variable. "
            "Get a key at https://dashboard.ipregistry.co."
        )

    config_kwargs = {}
    base_url = conf.resolve_base_url()
    if base_url is not None:
        config_kwargs["base_url"] = base_url
    config = IpregistryConfig(
        api_key,
        retry_interval=float(conf.setting("RETRY_INTERVAL")),
        retry_max_attempts=int(conf.setting("RETRIES")),
        retry_on_server_error=bool(conf.setting("RETRY_ON_SERVER_ERROR")),
        retry_on_too_many_requests=bool(conf.setting("RETRY_ON_TOO_MANY_REQUESTS")),
        timeout=float(conf.setting("TIMEOUT")),
        user_agent=f"IpregistryDjango/{__version__}",
        **config_kwargs,
    )

    if conf.setting("CACHE"):
        cache = DjangoCacheAdapter(
            alias=conf.setting("CACHE_ALIAS"),
            key_prefix=conf.setting("CACHE_KEY_PREFIX"),
            ttl=int(conf.setting("CACHE_TTL")),
        )
    else:
        cache = NoCache()

    return IpregistryClient(config, cache=cache)


def get_client() -> IpregistryClient:
    """Return the shared, lazily built ``IpregistryClient`` singleton.

    The client pools HTTP connections and is thread-safe; reuse it instead of
    instantiating your own.
    """
    global _client
    if _client is None:
        with _lock:
            if _client is None:
                _client = build_client()
    return _client


def override_client(client) -> IpregistryClient | None:
    """Swap the shared client (used by the testing fake). Returns the previous one."""
    global _client
    with _lock:
        previous, _client = _client, client
    return previous


def reset_client() -> None:
    """Discard the shared client so the next use rebuilds it from settings."""
    global _client
    with _lock:
        previous, _client = _client, None
    if previous is not None:
        previous.close()


@receiver(setting_changed)
def _reset_on_setting_changed(*, setting, **kwargs) -> None:
    if setting in ("CACHES", "IPREGISTRY"):
        reset_client()
