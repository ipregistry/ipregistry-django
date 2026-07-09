import pytest
from django.core.exceptions import ImproperlyConfigured
from ipregistry import IpregistryClient, NoCache

from ipregistry_django import __version__, get_client, reset_client
from ipregistry_django.cache import DjangoCacheAdapter


def test_get_client_is_a_singleton():
    assert get_client() is get_client()


def test_client_configuration(settings):
    settings.IPREGISTRY = {
        "API_KEY": "test-key",
        "BASE_URL": "eu",
        "RETRIES": 2,
        "TIMEOUT": 3,
    }
    client = get_client()
    assert isinstance(client, IpregistryClient)
    config = client._config
    assert config.api_key == "test-key"
    assert config.base_url == "https://eu.api.ipregistry.co"
    assert config.retry_max_attempts == 2
    assert config.timeout == 3.0
    assert config.user_agent == f"IpregistryDjango/{__version__}"


def test_django_cache_used_by_default():
    assert isinstance(get_client()._cache, DjangoCacheAdapter)


def test_cache_can_be_disabled(settings):
    settings.IPREGISTRY = {"API_KEY": "test-key", "CACHE": False}
    assert isinstance(get_client()._cache, NoCache)


def test_missing_api_key_raises_improperly_configured(monkeypatch, settings):
    monkeypatch.delenv("IPREGISTRY_API_KEY", raising=False)
    settings.IPREGISTRY = {}
    with pytest.raises(ImproperlyConfigured, match="IPREGISTRY_API_KEY"):
        get_client()


def test_override_settings_resets_the_singleton(settings):
    first = get_client()
    settings.IPREGISTRY = {"API_KEY": "other-key"}
    second = get_client()
    assert first is not second
    assert second._config.api_key == "other-key"


def test_reset_client():
    first = get_client()
    reset_client()
    assert get_client() is not first
