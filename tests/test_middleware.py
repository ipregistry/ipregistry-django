import pytest
from django.core.exceptions import ImproperlyConfigured
from django.test import Client, override_settings
from ipregistry import ClientError

from ipregistry_django.middleware import BlockCountriesMiddleware
from ipregistry_django.testing import fake_ipregistry

FR_STUB = {"location": {"country": {"code": "FR", "name": "France"}}}
KP_STUB = {"location": {"country": {"code": "KP"}}}
US_STUB = {"location": {"country": {"code": "US"}}}

BLOCKING_MIDDLEWARE = [
    "ipregistry_django.middleware.IpregistryMiddleware",
    "ipregistry_django.middleware.BlockCountriesMiddleware",
    "ipregistry_django.middleware.BlockThreatsMiddleware",
]

block_countries_settings = override_settings(
    IPREGISTRY={"API_KEY": "test-key", "BLOCK_COUNTRIES": ["KP", "SY"]},
    MIDDLEWARE=BLOCKING_MIDDLEWARE,
)

block_threats_settings = override_settings(
    IPREGISTRY={"API_KEY": "test-key", "BLOCK_THREATS": ["vpn"]},
    MIDDLEWARE=BLOCKING_MIDDLEWARE,
)


def get(path="/", ip="88.88.88.88"):
    return Client().get(path, REMOTE_ADDR=ip)


def test_request_ipregistry_attribute():
    with fake_ipregistry({"88.88.88.88": FR_STUB}):
        response = get("/country/")
    assert response.json() == {"country": "FR"}


def test_lookup_is_lazy():
    with fake_ipregistry() as fake:
        get("/")
    fake.assert_nothing_looked_up()


def test_async_view_with_aget_ipregistry():
    with fake_ipregistry({"88.88.88.88": FR_STUB}):
        response = get("/async-country/")
    assert response.json() == {"country": "FR"}


@block_countries_settings
def test_blocked_country_gets_451():
    with fake_ipregistry({"*": KP_STUB}):
        assert get().status_code == 451


@block_countries_settings
def test_other_countries_pass():
    with fake_ipregistry({"*": FR_STUB}):
        assert get().status_code == 200


@block_countries_settings
def test_unknown_country_fails_open():
    with fake_ipregistry({"*": {}}):
        assert get().status_code == 200


@block_countries_settings
def test_exempt_paths_are_skipped():
    with fake_ipregistry({"*": KP_STUB}) as fake:
        assert get("/static/asset.css").status_code == 200
    fake.assert_nothing_looked_up()


@override_settings(
    IPREGISTRY={"API_KEY": "test-key", "ALLOW_COUNTRIES": ["FR"]},
    MIDDLEWARE=BLOCKING_MIDDLEWARE,
)
def test_allow_countries_mode():
    with fake_ipregistry({"*": US_STUB}):
        assert get().status_code == 451
    with fake_ipregistry({"*": FR_STUB}):
        assert get().status_code == 200


def test_block_and_allow_countries_are_mutually_exclusive(settings):
    settings.IPREGISTRY = {
        "ALLOW_COUNTRIES": ["FR"],
        "API_KEY": "test-key",
        "BLOCK_COUNTRIES": ["KP"],
    }
    with pytest.raises(ImproperlyConfigured):
        BlockCountriesMiddleware(lambda request: None)


@block_threats_settings
def test_core_threat_gets_403():
    with fake_ipregistry({"*": {"security": {"is_attacker": True}}}):
        response = get()
    assert response.status_code == 403
    assert b"custom-403" in response.content  # rendered by the project's handler403


@block_threats_settings
def test_opt_in_signal_gets_403():
    with fake_ipregistry({"*": {"security": {"is_vpn": True}}}):
        assert get().status_code == 403


@block_threats_settings
def test_signals_not_opted_in_pass():
    with fake_ipregistry({"*": {"security": {"is_proxy": True}}}):
        assert get().status_code == 200


@block_threats_settings
def test_clean_visitor_passes():
    with fake_ipregistry({"*": FR_STUB}):
        assert get().status_code == 200


@override_settings(
    IPREGISTRY={"API_KEY": "test-key", "FAIL_OPEN": False},
    MIDDLEWARE=BLOCKING_MIDDLEWARE,
)
def test_fail_closed_returns_503_on_lookup_failure():
    with fake_ipregistry({"*": ClientError("connection refused")}):
        assert get().status_code == 503


@override_settings(
    IPREGISTRY={"API_KEY": "test-key"},
    MIDDLEWARE=BLOCKING_MIDDLEWARE,
)
def test_fail_open_passes_on_lookup_failure():
    with fake_ipregistry({"*": ClientError("connection refused")}):
        assert get().status_code == 200
