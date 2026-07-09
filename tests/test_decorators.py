import pytest
from django.test import Client, override_settings
from ipregistry import ClientError

from ipregistry_django.decorators import allow_countries, block_countries, block_threats
from ipregistry_django.testing import fake_ipregistry

FR_STUB = {"location": {"country": {"code": "FR"}}}
KP_STUB = {"location": {"country": {"code": "KP"}}}


def get(path, ip="88.88.88.88"):
    return Client().get(path, REMOTE_ADDR=ip)


def test_block_countries_blocks():
    with fake_ipregistry({"*": KP_STUB}):
        assert get("/geoblocked/").status_code == 451


def test_block_countries_passes_others():
    with fake_ipregistry({"*": FR_STUB}):
        assert get("/geoblocked/").status_code == 200


def test_allow_countries_blocks_others():
    with fake_ipregistry({"*": {"location": {"country": {"code": "US"}}}}):
        assert get("/eu-only/").status_code == 451


def test_allow_countries_passes_listed():
    with fake_ipregistry({"*": FR_STUB}):
        assert get("/eu-only/").status_code == 200


def test_unknown_country_fails_open():
    with fake_ipregistry({"*": {}}):
        assert get("/geoblocked/").status_code == 200
        assert get("/eu-only/").status_code == 200


def test_block_threats_blocks_opted_in_signal():
    with fake_ipregistry({"*": {"security": {"is_proxy": True}}}):
        response = get("/guarded/")
    assert response.status_code == 403
    assert b"custom-403" in response.content  # rendered by the project's handler403


def test_block_threats_always_blocks_core_signals():
    with fake_ipregistry({"*": {"security": {"is_threat": True}}}):
        assert get("/guarded/").status_code == 403


def test_block_threats_passes_clean_visitors():
    with fake_ipregistry({"*": FR_STUB}):
        assert get("/guarded/").status_code == 200


def test_block_threats_ignores_signals_not_opted_in():
    with fake_ipregistry({"*": {"security": {"is_tor": True}}}):
        assert get("/guarded/").status_code == 200


def test_async_view_decorator():
    with fake_ipregistry({"*": {"security": {"is_attacker": True}}}):
        assert get("/async-guarded/").status_code == 403
    with fake_ipregistry({"*": FR_STUB}):
        assert get("/async-guarded/").status_code == 200


@override_settings(IPREGISTRY={"API_KEY": "test-key", "FAIL_OPEN": False})
def test_fail_closed_returns_503():
    with fake_ipregistry({"*": ClientError("boom")}):
        assert get("/guarded/").status_code == 503


def test_country_code_validation():
    with pytest.raises(ValueError, match="alpha-2"):
        block_countries("FRA")
    with pytest.raises(ValueError, match="alpha-2"):
        allow_countries("1x")
    with pytest.raises(ValueError, match="At least one"):
        block_countries()


def test_threat_signal_validation():
    with pytest.raises(ValueError, match="Unknown threat signal"):
        block_threats("botnet")
