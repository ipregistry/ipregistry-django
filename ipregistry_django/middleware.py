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

from asgiref.sync import iscoroutinefunction, markcoroutinefunction
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.http import HttpRequest, HttpResponse
from django.utils.functional import SimpleLazyObject

from . import conf
from .service import ERROR_ATTRIBUTE, aget_ipregistry, get_ipregistry, is_threat


def blocked_response(reason: str, status: int) -> HttpResponse:
    return HttpResponse(reason, content_type="text/plain", status=status)


def country_code(info) -> str | None:
    if info is None or info.location is None or info.location.country is None:
        return None
    return info.location.country.code


def should_fail_closed(request: HttpRequest) -> bool:
    return not conf.setting("FAIL_OPEN") and getattr(request, ERROR_ATTRIBUTE, None) is not None


class _BaseIpregistryMiddleware:
    """Sync- and async-capable middleware base with a per-request hook."""

    async_capable = True
    sync_capable = True

    def __init__(self, get_response):
        self.get_response = get_response
        self.async_mode = iscoroutinefunction(get_response)
        if self.async_mode:
            markcoroutinefunction(self)

    def __call__(self, request):
        if self.async_mode:
            return self.__acall__(request)
        rejection = self.process(request, get_ipregistry)
        if rejection is not None:
            return rejection
        return self.get_response(request)

    async def __acall__(self, request):
        rejection = await self.aprocess(request)
        if rejection is not None:
            return rejection
        return await self.get_response(request)

    async def aprocess(self, request: HttpRequest) -> HttpResponse | None:
        # Resolve the lookup in a worker thread, then run the (cheap, pure)
        # decision logic with the memoized result.
        await aget_ipregistry(request)
        return self.process(request, get_ipregistry)

    def process(self, request: HttpRequest, resolve) -> HttpResponse | None:
        raise NotImplementedError


class IpregistryMiddleware(_BaseIpregistryMiddleware):
    """Expose Ipregistry data as a lazy ``request.ipregistry`` attribute.

    The API is only queried when the attribute is first accessed, at most once
    per request, and never for private client IPs. On failure the attribute
    evaluates to None and the error is available at ``request.ipregistry_error``.
    """

    def process(self, request, resolve):
        request.ipregistry = SimpleLazyObject(lambda: get_ipregistry(request))
        return None

    async def aprocess(self, request):
        # Purely lazy: no lookup here. Async views should prefer
        # ``await aget_ipregistry(request)`` over the lazy attribute.
        return self.process(request, get_ipregistry)


class BlockCountriesMiddleware(_BaseIpregistryMiddleware):
    """Block (451) requests by visitor country, site-wide.

    Configure with ``IPREGISTRY["BLOCK_COUNTRIES"]`` (deny-list) or
    ``IPREGISTRY["ALLOW_COUNTRIES"]`` (allow-list) — not both. Requests whose
    country cannot be determined pass through (fail-open), unless ``FAIL_OPEN``
    is False and the lookup failed, in which case they get a 503.
    """

    def __init__(self, get_response):
        super().__init__(get_response)
        if conf.setting("BLOCK_COUNTRIES") and conf.setting("ALLOW_COUNTRIES"):
            raise ImproperlyConfigured(
                "Set either IPREGISTRY['BLOCK_COUNTRIES'] or IPREGISTRY['ALLOW_COUNTRIES'], "
                "not both."
            )

    def process(self, request, resolve):
        block = [str(code).upper() for code in conf.setting("BLOCK_COUNTRIES")]
        allow = [str(code).upper() for code in conf.setting("ALLOW_COUNTRIES")]
        if (not block and not allow) or _is_exempt(request):
            return None

        code = country_code(resolve(request))
        if should_fail_closed(request):
            return blocked_response("Service Unavailable", 503)
        if not code:
            return None

        blocked = code in block if block else code not in allow
        if blocked:
            return blocked_response("Unavailable For Legal Reasons", 451)
        return None


class BlockThreatsMiddleware(_BaseIpregistryMiddleware):
    """Block (403) requests from IPs flagged as threats, site-wide.

    Threats, attackers and abusers are always blocked. Add opt-in signals with
    ``IPREGISTRY["BLOCK_THREATS"] = ["proxy", "tor", ...]`` to also block
    anonymizing services. Unknown visitors pass through (fail-open), unless
    ``FAIL_OPEN`` is False and the lookup failed, in which case they get a 503.

    Blocked requests raise ``PermissionDenied``, so the project's ``handler403``
    and custom 403 template render the response.
    """

    def process(self, request, resolve):
        if _is_exempt(request):
            return None

        signals = {str(signal).lower() for signal in conf.setting("BLOCK_THREATS")}
        signals &= set(conf.THREAT_SIGNALS)
        info = resolve(request)
        if should_fail_closed(request):
            return blocked_response("Service Unavailable", 503)
        if info is None:
            return None

        if is_threat(info, **{signal: True for signal in signals}):
            raise PermissionDenied("Blocked by Ipregistry threat detection.")
        return None


def _is_exempt(request: HttpRequest) -> bool:
    path = request.path
    return any(path.startswith(prefix) for prefix in conf.exempt_paths())
