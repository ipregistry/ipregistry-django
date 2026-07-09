import pytest
from django.core.cache import caches

from ipregistry_django import client, service


@pytest.fixture(autouse=True)
def _isolate(settings):
    """Give every test a fresh shared client, an empty cache and default flags."""
    client.override_client(None)
    caches["default"].clear()
    yield
    client.override_client(None)
    service._allow_private_ips = False
