from ipregistry_django import checks


def ids(settings_dict, settings, **extra):
    settings.IPREGISTRY = settings_dict
    for name, value in extra.items():
        setattr(settings, name, value)
    return [message.id for message in checks.check_settings(None)]


def test_valid_settings_produce_no_messages(settings):
    assert ids({"API_KEY": "test-key"}, settings) == []


def test_unknown_key(settings):
    assert checks.E001 in ids({"API_KEY": "k", "API_KEZ": "typo"}, settings)


def test_missing_api_key(monkeypatch, settings):
    monkeypatch.delenv("IPREGISTRY_API_KEY", raising=False)
    assert checks.W001 in ids({}, settings)


def test_block_and_allow_countries_conflict(settings):
    messages = ids({"ALLOW_COUNTRIES": ["FR"], "API_KEY": "k", "BLOCK_COUNTRIES": ["KP"]}, settings)
    assert checks.E002 in messages


def test_invalid_country_code(settings):
    assert checks.E003 in ids({"API_KEY": "k", "BLOCK_COUNTRIES": ["FRA"]}, settings)


def test_invalid_threat_signal(settings):
    assert checks.E004 in ids({"API_KEY": "k", "BLOCK_THREATS": ["botnet"]}, settings)


def test_unknown_cache_alias(settings):
    assert checks.E005 in ids({"API_KEY": "k", "CACHE_ALIAS": "missing"}, settings)


def test_cache_alias_not_checked_when_cache_disabled(settings):
    assert ids({"API_KEY": "k", "CACHE": False, "CACHE_ALIAS": "missing"}, settings) == []
