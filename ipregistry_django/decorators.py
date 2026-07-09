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

import re
from functools import wraps

from asgiref.sync import iscoroutinefunction
from django.core.exceptions import PermissionDenied

from . import conf
from .middleware import blocked_response, country_code, should_fail_closed
from .service import aget_ipregistry, get_ipregistry, is_threat

_COUNTRY_CODE_RE = re.compile(r"^[A-Za-z]{2}$")


def allow_countries(*codes: str):
    """Only serve a view to visitors from the given countries (others get 451).

    Works on function-based views (sync and async) and, via
    ``method_decorator``, on class-based views::

        @allow_countries("DE", "FR")
        def view(request): ...
    """
    return _country_gate(_validate_countries(codes), allow_mode=True)


def block_countries(*codes: str):
    """Block visitors from the given countries with a 451 response.

    Works on function-based views (sync and async) and, via
    ``method_decorator``, on class-based views::

        @block_countries("KP", "SY")
        def view(request): ...
    """
    return _country_gate(_validate_countries(codes), allow_mode=False)


def block_threats(*signals: str):
    """Block visitors flagged as threats by raising ``PermissionDenied`` (403).

    Threats, attackers and abusers are always blocked. Pass extra signals to
    also block anonymizing services::

        @block_threats("proxy", "tor", "vpn")
        def view(request): ...

    Raising ``PermissionDenied`` means the project's ``handler403`` and custom
    403 template render the response, exactly like ``permission_required``.
    """
    normalized = tuple(str(signal).lower() for signal in signals)
    for signal in normalized:
        if signal not in conf.THREAT_SIGNALS:
            raise ValueError(
                f"Unknown threat signal {signal!r}. "
                f"Valid signals: {', '.join(conf.THREAT_SIGNALS)}."
            )

    def check(request, info):
        if should_fail_closed(request):
            return blocked_response("Service Unavailable", 503)
        if info is not None and is_threat(info, **{signal: True for signal in normalized}):
            raise PermissionDenied("Blocked by Ipregistry threat detection.")
        return None

    return _gate(check)


def _country_gate(codes: tuple[str, ...], allow_mode: bool):
    def check(request, info):
        code = country_code(info)
        if should_fail_closed(request):
            return blocked_response("Service Unavailable", 503)
        if not code:
            return None
        blocked = code not in codes if allow_mode else code in codes
        if blocked:
            return blocked_response("Unavailable For Legal Reasons", 451)
        return None

    return _gate(check)


def _gate(check):
    def decorator(view):
        if iscoroutinefunction(view):

            @wraps(view)
            async def async_wrapper(request, *args, **kwargs):
                rejection = check(request, await aget_ipregistry(request))
                if rejection is not None:
                    return rejection
                return await view(request, *args, **kwargs)

            return async_wrapper

        @wraps(view)
        def wrapper(request, *args, **kwargs):
            rejection = check(request, get_ipregistry(request))
            if rejection is not None:
                return rejection
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


def _validate_countries(codes) -> tuple[str, ...]:
    if not codes:
        raise ValueError("At least one ISO 3166-1 alpha-2 country code is required.")
    for code in codes:
        if not _COUNTRY_CODE_RE.match(str(code)):
            raise ValueError(f"Invalid ISO 3166-1 alpha-2 country code: {code!r}.")
    return tuple(str(code).upper() for code in codes)
