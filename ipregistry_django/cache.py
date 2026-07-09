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

import hashlib
from typing import Any

from django.core.cache import caches
from ipregistry import IpregistryCache


class DjangoCacheAdapter(IpregistryCache):
    """Backs the Ipregistry SDK cache with a Django cache (Redis, Memcached, ...).

    Keys are hashed so they stay short and memcached-safe regardless of the
    lookup options they encode. A generation counter stored in the cache lets
    ``invalidate_all`` drop every entry without flushing unrelated data.
    """

    def __init__(self, alias: str = "default", ttl: int = 600, key_prefix: str = "ipregistry"):
        self._alias = alias
        self._key_prefix = key_prefix
        self._ttl = ttl

    @property
    def _cache(self):
        # Resolved per call so @override_settings(CACHES=...) works in tests.
        return caches[self._alias]

    def _generation(self) -> int:
        generation_key = f"{self._key_prefix}:generation"
        generation = self._cache.get(generation_key)
        if generation is None:
            self._cache.add(generation_key, 1, timeout=None)
            generation = self._cache.get(generation_key, 1)
        return generation

    def _key(self, key: str) -> str:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return f"{self._key_prefix}:{self._generation()}:{digest}"

    def get(self, key: str) -> Any:
        return self._cache.get(self._key(key))

    def invalidate(self, key: str) -> None:
        self._cache.delete(self._key(key))

    def invalidate_all(self) -> None:
        generation_key = f"{self._key_prefix}:generation"
        try:
            self._cache.incr(generation_key)
        except ValueError:
            self._cache.set(generation_key, 2, timeout=None)

    def put(self, key: str, data: Any) -> None:
        self._cache.set(self._key(key), data, timeout=self._ttl)
