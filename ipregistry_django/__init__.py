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

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "aget_ipregistry",
    "batch_lookup_asns",
    "batch_lookup_ips",
    "batch_parse_user_agents",
    "client_ip",
    "get_client",
    "get_ipregistry",
    "is_bot",
    "is_eu",
    "is_public_ip",
    "is_threat",
    "lookup_asn",
    "lookup_ip",
    "origin_lookup_asn",
    "origin_lookup_ip",
    "parse_user_agent",
    "reset_client",
]


def __getattr__(name):
    # Lazy re-exports so importing the package never touches Django settings
    # before they are configured (e.g. in manage.py or setup tooling).
    if name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    from . import client as _client
    from . import service as _service

    if name in ("get_client", "reset_client"):
        return getattr(_client, name)
    return getattr(_service, name)


def __dir__():
    return sorted(__all__)
