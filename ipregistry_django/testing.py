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

from ipregistry import (
    ApiResponse,
    ApiResponseCredits,
    ApiResponseThrottling,
    AutonomousSystem,
    IpInfo,
    IpregistryLookupError,
    RequesterIpInfo,
    UserAgent,
)

from . import client as client_module
from . import service as service_module

ORIGIN = "origin"
WILDCARD = "*"


class IpregistryFake:
    """A drop-in fake for the Ipregistry client. No HTTP requests are made.

    Stub responses by IP (or ``"*"`` for any IP, ``"origin"`` for origin
    lookups) with plain dicts, ``IpInfo`` instances or exceptions, then assert
    on recorded lookups::

        with fake_ipregistry({"8.8.8.8": {"location": {"country": {"code": "US"}}}}) as fake:
            response = self.client.get("/")
            fake.assert_looked_up("8.8.8.8")

    Unstubbed IPs resolve to an empty ``IpInfo`` carrying just the IP. While
    the fake is active, private client IPs (like the Django test client's
    127.0.0.1) are looked up instead of being filtered out.
    """

    def __init__(self, responses: dict | None = None):
        self.lookups: list[str] = []
        self.origin_lookups = 0
        self.parsed_user_agents: list[str] = []
        self._stubs: dict = {}
        for key, response in (responses or {}).items():
            self.stub(key, response)

    # -- stubbing -------------------------------------------------------

    def stub(self, key: str, response) -> "IpregistryFake":
        """Stub the response for an IP, ``"*"`` (any IP) or ``"origin"``.

        ``response`` may be a dict of IpInfo fields, an ``IpInfo`` instance or
        an exception to raise.
        """
        self._stubs[key] = response
        return self

    # -- IpregistryClient surface --------------------------------------

    def batch_lookup_asns(self, asns, **options) -> ApiResponse:
        return self._response([AutonomousSystem(asn=asn) for asn in asns])

    def batch_lookup_ips(self, ips, **options) -> ApiResponse:
        data = []
        for ip in ips:
            self.lookups.append(ip)
            resolved = self._resolve(ip)
            if isinstance(resolved, Exception):
                data.append(
                    IpregistryLookupError(
                        {"code": "FAKE_ERROR", "message": str(resolved), "resolution": ""}
                    )
                )
            else:
                data.append(resolved)
        return self._response(data)

    def batch_parse_user_agents(self, user_agents, **options) -> ApiResponse:
        self.parsed_user_agents.extend(user_agents)
        return self._response([UserAgent(header=header) for header in user_agents])

    def close(self) -> None:
        pass

    def lookup_asn(self, asn, **options) -> ApiResponse:
        return self._response(AutonomousSystem(asn=asn))

    def lookup_ip(self, ip, **options) -> ApiResponse:
        self.lookups.append(ip)
        resolved = self._resolve(ip)
        if isinstance(resolved, Exception):
            raise resolved
        return self._response(resolved)

    def origin_lookup_asn(self, **options) -> ApiResponse:
        return self._response(AutonomousSystem())

    def origin_lookup_ip(self, **options) -> ApiResponse:
        self.origin_lookups += 1
        stubbed = self._stubs.get(ORIGIN)
        if isinstance(stubbed, Exception):
            raise stubbed
        if isinstance(stubbed, RequesterIpInfo):
            return self._response(stubbed)
        if isinstance(stubbed, IpInfo):
            return self._response(RequesterIpInfo(**stubbed.model_dump()))
        if isinstance(stubbed, dict):
            return self._response(RequesterIpInfo.model_validate(stubbed))
        return self._response(RequesterIpInfo())

    def parse_user_agent(self, user_agent, **options) -> ApiResponse:
        self.parsed_user_agents.append(user_agent)
        return self._response(UserAgent(header=user_agent))

    # -- assertions -----------------------------------------------------

    def assert_looked_up(self, ip: str) -> None:
        if ip not in self.lookups:
            raise AssertionError(f"Expected a lookup for {ip}, got: {self.lookups or 'none'}.")

    def assert_looked_up_times(self, ip: str, times: int) -> None:
        actual = self.lookups.count(ip)
        if actual != times:
            raise AssertionError(f"Expected {times} lookup(s) for {ip}, got {actual}.")

    def assert_not_looked_up(self, ip: str) -> None:
        if ip in self.lookups:
            raise AssertionError(f"Unexpected lookup for {ip}.")

    def assert_nothing_looked_up(self) -> None:
        if self.lookups:
            raise AssertionError(f"Unexpected lookups: {self.lookups}.")
        if self.origin_lookups:
            raise AssertionError(f"Unexpected origin lookups: {self.origin_lookups}.")

    def assert_origin_looked_up(self, times: int | None = None) -> None:
        if times is None:
            if not self.origin_lookups:
                raise AssertionError("Expected at least one origin lookup, got none.")
        elif self.origin_lookups != times:
            raise AssertionError(f"Expected {times} origin lookup(s), got {self.origin_lookups}.")

    def assert_user_agents_parsed(self, *user_agents: str) -> None:
        for user_agent in user_agents:
            if user_agent not in self.parsed_user_agents:
                raise AssertionError(
                    f"Expected {user_agent!r} to be parsed, "
                    f"got: {self.parsed_user_agents or 'none'}."
                )

    # -- internals ------------------------------------------------------

    def _resolve(self, ip: str):
        stubbed = self._stubs.get(ip, self._stubs.get(WILDCARD))
        if stubbed is None:
            return IpInfo(ip=ip)
        if isinstance(stubbed, (Exception, IpInfo)):
            return stubbed
        payload = dict(stubbed)
        payload.setdefault("ip", ip)
        return IpInfo.model_validate(payload)

    @staticmethod
    def _response(data) -> ApiResponse:
        return ApiResponse(ApiResponseCredits(1, None), data, ApiResponseThrottling())


class fake_ipregistry:
    """Activate an :class:`IpregistryFake`, as a context manager or decorator.

    ::

        with fake_ipregistry({"8.8.8.8": {...}}) as fake:
            ...

        @fake_ipregistry({"*": {"security": {"is_threat": True}}})
        def test_blocked(self): ...
    """

    def __init__(self, responses: dict | None = None):
        self.fake = IpregistryFake(responses)
        self._previous_allow_private = None
        self._previous_client = None

    def __enter__(self) -> IpregistryFake:
        self._previous_client = client_module.override_client(self.fake)
        self._previous_allow_private = service_module._allow_private_ips
        service_module._allow_private_ips = True
        return self.fake

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        client_module.override_client(self._previous_client)
        service_module._allow_private_ips = self._previous_allow_private

    def __call__(self, func):
        from functools import wraps

        @wraps(func)
        def wrapper(*args, **kwargs):
            with self.__class__(dict(self.fake._stubs)):
                return func(*args, **kwargs)

        return wrapper
