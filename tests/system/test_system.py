"""Live tests against the real Ipregistry API.

Skipped unless the IPREGISTRY_API_KEY environment variable is set. Run them
with ``make system``.
"""

import os

import pytest
from django.test import Client, RequestFactory

import ipregistry_django
from ipregistry_django import get_ipregistry

pytestmark = pytest.mark.skipif(
    not os.environ.get("IPREGISTRY_API_KEY"),
    reason="IPREGISTRY_API_KEY is not set",
)


@pytest.fixture(autouse=True)
def _live_settings(settings):
    settings.IPREGISTRY = {
        "API_KEY": os.environ.get("IPREGISTRY_API_KEY", ""),
        "TIMEOUT": 30,
    }


def test_lookup_ip():
    response = ipregistry_django.lookup_ip("8.8.8.8")
    assert response.data.ip == "8.8.8.8"
    assert response.data.location.country.code == "US"
    assert response.data.connection.asn == 15169


def test_lookup_is_cached():
    first = ipregistry_django.lookup_ip("8.8.8.8")
    second = ipregistry_django.lookup_ip("8.8.8.8")
    assert second.credits.consumed == 0
    assert first.data == second.data


def test_batch_lookup_with_field_selection():
    response = ipregistry_django.batch_lookup_ips(["8.8.8.8"], fields="ip,location")
    assert response.data[0].location.country.code == "US"
    assert response.data[0].security is None


def test_batch_lookup_with_inline_error():
    from ipregistry import IpregistryLookupError

    response = ipregistry_django.batch_lookup_ips(["8.8.8.8", "invalid"])
    assert response.data[0].ip == "8.8.8.8"
    assert isinstance(response.data[1], IpregistryLookupError)


def test_origin_lookup():
    response = ipregistry_django.origin_lookup_ip()
    assert response.data.ip


def test_request_helper_end_to_end():
    request = RequestFactory().get("/", REMOTE_ADDR="8.8.8.8")
    info = get_ipregistry(request)
    assert info is not None
    assert info.location.country.code == "US"


def test_middleware_end_to_end():
    response = Client().get("/country/", REMOTE_ADDR="8.8.8.8")
    assert response.json() == {"country": "US"}


def test_parse_user_agent():
    response = ipregistry_django.parse_user_agent(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
    )
    assert response.data.name == "Chrome"
