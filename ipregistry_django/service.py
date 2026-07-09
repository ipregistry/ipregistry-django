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

import ipaddress
import logging

from asgiref.sync import sync_to_async
from django.http import HttpRequest
from ipregistry import ApiResponse, IpInfo, UserAgents

from . import conf
from .client import get_client

logger = logging.getLogger("ipregistry")

# Request attribute holding the memoized lookup result. False means a lookup
# was attempted (or skipped) and no data is available for this request.
INFO_ATTRIBUTE = "_ipregistry_info"
# Request attribute holding the exception of a failed lookup, if any.
ERROR_ATTRIBUTE = "ipregistry_error"

# Flipped by the testing fake so private IPs (e.g. the test client's 127.0.0.1)
# reach the fake client instead of being filtered out.
_allow_private_ips = False


def anonymize_ip(ip: str) -> str:
    """Return the IP with its host part zeroed, safe for logging."""
    try:
        parsed = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if parsed.version == 4:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False).network_address)
    return str(ipaddress.ip_network(f"{ip}/48", strict=False).network_address)


def batch_lookup_asns(asns, **options) -> ApiResponse:
    """Look up multiple ASNs at once. Failed entries appear inline in ``response.data``."""
    return get_client().batch_lookup_asns(list(asns), **_batch_fields(_apply_defaults(options)))


def batch_lookup_ips(ips, **options) -> ApiResponse:
    """Look up multiple IPs at once. Failed entries appear inline in ``response.data``."""
    return get_client().batch_lookup_ips(list(ips), **_batch_fields(_apply_defaults(options)))


def batch_parse_user_agents(user_agents, **options) -> ApiResponse:
    """Parse multiple User-Agent header values."""
    return get_client().batch_parse_user_agents(list(user_agents), **options)


def client_ip(request: HttpRequest) -> str | None:
    """Return the public IP of the client behind ``request``, or None.

    Reads the header named by the ``CLIENT_IP_HEADER`` setting first (taking the
    first public address in a comma-separated list), then ``REMOTE_ADDR``.
    Private and reserved addresses are never returned; when the client IP is
    private, the ``DEVELOPMENT_IP`` setting is returned instead if set.
    """
    candidates = []
    header = conf.setting("CLIENT_IP_HEADER")
    if header:
        meta_key = "HTTP_" + header.upper().replace("-", "_")
        raw = request.META.get(meta_key, "")
        candidates.extend(part.strip() for part in raw.split(",") if part.strip())
    remote_addr = request.META.get("REMOTE_ADDR")
    if remote_addr:
        candidates.append(remote_addr)

    for candidate in candidates:
        if is_public_ip(candidate):
            return candidate
        if _allow_private_ips and _is_ip(candidate):
            return candidate

    development_ip = conf.setting("DEVELOPMENT_IP")
    if development_ip:
        return development_ip
    return None


def get_ipregistry(request: HttpRequest, fields: str | None = None) -> IpInfo | None:
    """Return Ipregistry data for the client behind ``request``, or None.

    The Ipregistry API is queried at most once per request; the result is
    memoized on the request object. This function never raises: on lookup
    failure it logs the error, stores it at ``request.ipregistry_error`` and
    returns None (fail-open). It also returns None when the client IP is
    private and no ``DEVELOPMENT_IP`` is configured.
    """
    memoized = getattr(request, INFO_ATTRIBUTE, None)
    if memoized is not None:
        return memoized or None

    ip = client_ip(request)
    if ip is None:
        setattr(request, INFO_ATTRIBUTE, False)
        return None

    options = _apply_defaults({"fields": fields} if fields else {})
    try:
        info = get_client().lookup_ip(ip, **options).data
    except Exception as error:
        logger.exception("Ipregistry lookup failed for %s", anonymize_ip(ip))
        setattr(request, ERROR_ATTRIBUTE, error)
        setattr(request, INFO_ATTRIBUTE, False)
        return None

    setattr(request, INFO_ATTRIBUTE, info)
    return info


aget_ipregistry = sync_to_async(get_ipregistry, thread_sensitive=False)
"""Async variant of :func:`get_ipregistry`, safe to await from async views."""


def is_bot(request_or_user_agent) -> bool:
    """Heuristically detect bots from the User-Agent header. No API call, no credits."""
    if isinstance(request_or_user_agent, HttpRequest):
        user_agent = request_or_user_agent.headers.get("User-Agent")
    else:
        user_agent = request_or_user_agent
    if not user_agent:
        return False
    return UserAgents.is_bot(user_agent)


def is_eu(request_or_info, assume_eu: bool = False) -> bool:
    """Return whether the visitor is in the European Union (GDPR helper).

    Accepts an ``HttpRequest`` (uses :func:`get_ipregistry`) or an ``IpInfo``.
    When the answer is unknown, returns ``assume_eu`` — pass True to show
    consent banners to visitors you could not geolocate.
    """
    info = _resolve_info(request_or_info)
    in_eu = info.location.in_eu if info is not None and info.location is not None else None
    if in_eu is None:
        return assume_eu
    return in_eu


def is_public_ip(value: str) -> bool:
    """Return whether ``value`` is a publicly routable IP address."""
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def is_threat(
    request_or_info,
    *,
    anonymous: bool = False,
    proxy: bool = False,
    relay: bool = False,
    tor: bool = False,
    vpn: bool = False,
) -> bool:
    """Return whether the visitor is flagged as a threat.

    The core signals (threat, attacker, abuser) always count. Anonymizing
    services are opt-in: pass ``proxy=True``, ``tor=True`` (also covers Tor
    exit nodes), ``vpn=True``, ``relay=True`` or ``anonymous=True`` to treat
    them as threats too. Unknown visitors are not threats (fail-open).
    """
    info = _resolve_info(request_or_info)
    security = info.security if info is not None else None
    if security is None:
        return False

    if security.is_threat or security.is_attacker or security.is_abuser:
        return True
    if anonymous and security.is_anonymous:
        return True
    if proxy and security.is_proxy:
        return True
    if relay and security.is_relay:
        return True
    if tor and (security.is_tor or security.is_tor_exit):
        return True
    if vpn and security.is_vpn:
        return True
    return False


def lookup_asn(asn: int, **options) -> ApiResponse:
    """Look up an Autonomous System by number. Raises on failure."""
    return get_client().lookup_asn(asn, **_apply_defaults(options))


def lookup_ip(ip: str, **options) -> ApiResponse:
    """Look up any IP address. Raises on failure; see :func:`get_ipregistry`
    for the fail-open, request-bound variant."""
    return get_client().lookup_ip(ip, **_apply_defaults(options))


def origin_lookup_asn(**options) -> ApiResponse:
    """Look up the Autonomous System of the machine running this code."""
    return get_client().origin_lookup_asn(**_apply_defaults(options))


def origin_lookup_ip(**options) -> ApiResponse:
    """Look up the public IP of the machine running this code."""
    return get_client().origin_lookup_ip(**_apply_defaults(options))


def parse_user_agent(user_agent: str, **options) -> ApiResponse:
    """Parse a User-Agent header value with the Ipregistry API."""
    return get_client().parse_user_agent(user_agent, **options)


def _apply_defaults(options: dict) -> dict:
    if "fields" not in options:
        fields = conf.setting("FIELDS")
        if fields:
            options["fields"] = fields
    if "hostname" not in options and conf.setting("HOSTNAME"):
        options["hostname"] = True
    return options


def _batch_fields(options: dict) -> dict:
    # Batch endpoints wrap entries in a "results" array and apply the fields
    # filter to the whole response body, so each field needs the prefix.
    fields = options.get("fields")
    if fields:
        options["fields"] = ",".join(
            field if field.startswith("results.") else f"results.{field}"
            for field in (part.strip() for part in str(fields).split(","))
            if field
        )
    return options


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _resolve_info(request_or_info) -> IpInfo | None:
    if request_or_info is None:
        return None
    if isinstance(request_or_info, HttpRequest):
        return get_ipregistry(request_or_info)
    return request_or_info
