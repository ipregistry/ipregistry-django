from ipregistry_django import conf


def test_defaults(settings):
    settings.IPREGISTRY = {}
    assert conf.setting("CACHE") is True
    assert conf.setting("CACHE_TTL") == 600
    assert conf.setting("FAIL_OPEN") is True
    assert conf.setting("FIELDS") is None
    assert conf.setting("RETRIES") == 1
    assert conf.setting("TIMEOUT") == 5


def test_env_fallback_for_api_key(monkeypatch, settings):
    settings.IPREGISTRY = {}
    monkeypatch.setenv("IPREGISTRY_API_KEY", "env-key")
    assert conf.setting("API_KEY") == "env-key"


def test_explicit_setting_wins_over_env(monkeypatch, settings):
    settings.IPREGISTRY = {"API_KEY": "settings-key"}
    monkeypatch.setenv("IPREGISTRY_API_KEY", "env-key")
    assert conf.setting("API_KEY") == "settings-key"


def test_exempt_paths_default_to_static_and_media(settings):
    settings.MEDIA_URL = "/media/"
    assert conf.exempt_paths() == ["/media/", "/static/"]


def test_exempt_paths_explicit(settings):
    settings.IPREGISTRY = {"EXEMPT_PATHS": ["/healthz/"]}
    assert conf.exempt_paths() == ["/healthz/"]


def test_missing_ipregistry_setting_is_fine(settings):
    del settings.IPREGISTRY
    assert conf.setting("CACHE_ALIAS") == "default"


def test_resolve_base_url_default(settings):
    settings.IPREGISTRY = {}
    assert conf.resolve_base_url() is None


def test_resolve_base_url_eu_shortcut(settings):
    settings.IPREGISTRY = {"BASE_URL": "EU"}
    assert conf.resolve_base_url() == "https://eu.api.ipregistry.co"


def test_resolve_base_url_verbatim(settings):
    settings.IPREGISTRY = {"BASE_URL": "https://ipregistry.example.com"}
    assert conf.resolve_base_url() == "https://ipregistry.example.com"
