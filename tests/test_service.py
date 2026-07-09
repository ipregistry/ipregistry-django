import pytest
from django.test import RequestFactory
from ipregistry import ApiError, IpInfo, Location, Security

from ipregistry_django import (
    client_ip,
    get_ipregistry,
    is_bot,
    is_eu,
    is_public_ip,
    is_threat,
)
from ipregistry_django.service import anonymize_ip
from ipregistry_django.testing import fake_ipregistry

FR_STUB = {"location": {"country": {"code": "FR", "name": "France"}}}


def make_request(ip="88.88.88.88", **extra):
    return RequestFactory().get("/", REMOTE_ADDR=ip, **extra)


def test_get_ipregistry_returns_data():
    with fake_ipregistry({"88.88.88.88": FR_STUB}):
        info = get_ipregistry(make_request())
    assert info.location.country.code == "FR"


def test_get_ipregistry_is_memoized_per_request():
    request = make_request()
    with fake_ipregistry() as fake:
        first = get_ipregistry(request)
        second = get_ipregistry(request)
    assert first is second
    fake.assert_looked_up_times("88.88.88.88", 1)


def test_get_ipregistry_skips_private_ips(monkeypatch):
    with fake_ipregistry() as fake:
        monkeypatch.setattr("ipregistry_django.service._allow_private_ips", False)
        assert get_ipregistry(make_request("192.168.1.10")) is None
    fake.assert_nothing_looked_up()


def test_get_ipregistry_uses_development_ip_for_private_clients(monkeypatch, settings):
    settings.IPREGISTRY = {"API_KEY": "test-key", "DEVELOPMENT_IP": "88.88.88.88"}
    with fake_ipregistry({"88.88.88.88": FR_STUB}) as fake:
        monkeypatch.setattr("ipregistry_django.service._allow_private_ips", False)
        info = get_ipregistry(make_request("127.0.0.1"))
    assert info.location.country.code == "FR"
    fake.assert_looked_up("88.88.88.88")


def test_get_ipregistry_fails_open_and_records_the_error():
    request = make_request()
    error = ApiError("INVALID_API_KEY", "Bad key.", "Fix it.")
    with fake_ipregistry({"88.88.88.88": error}) as fake:
        assert get_ipregistry(request) is None
        assert get_ipregistry(request) is None
    assert request.ipregistry_error is error
    fake.assert_looked_up_times("88.88.88.88", 1)


def test_client_ip_reads_configured_header_first_public_wins(settings):
    settings.IPREGISTRY = {"API_KEY": "test-key", "CLIENT_IP_HEADER": "X-Forwarded-For"}
    request = make_request("10.0.0.1", HTTP_X_FORWARDED_FOR="192.168.0.9, 88.88.88.88, 1.2.3.4")
    assert client_ip(request) == "88.88.88.88"


def test_client_ip_falls_back_to_remote_addr(settings):
    settings.IPREGISTRY = {"API_KEY": "test-key", "CLIENT_IP_HEADER": "X-Forwarded-For"}
    assert client_ip(make_request("88.88.88.88")) == "88.88.88.88"


def test_client_ip_returns_none_for_private_clients():
    assert client_ip(make_request("10.1.2.3")) is None


@pytest.mark.parametrize(
    ("expected", "value"),
    [
        (False, "10.0.0.1"),
        (False, "127.0.0.1"),
        (False, "192.168.1.1"),
        (False, "::1"),
        (False, "fe80::1"),
        (False, "not-an-ip"),
        (True, "2001:4860:4860::8888"),
        (True, "8.8.8.8"),
    ],
)
def test_is_public_ip(expected, value):
    assert is_public_ip(value) is expected


def test_batch_fields_are_prefixed_for_the_batch_endpoint():
    from ipregistry_django.service import _batch_fields

    assert _batch_fields({"fields": "ip, location,security"}) == {
        "fields": "results.ip,results.location,results.security"
    }
    assert _batch_fields({"fields": "results.ip"}) == {"fields": "results.ip"}
    assert _batch_fields({"hostname": True}) == {"hostname": True}


def test_anonymize_ip():
    assert anonymize_ip("8.8.8.8") == "8.8.8.0"
    assert anonymize_ip("2001:4860:4860:1234::8888") == "2001:4860:4860::"
    assert anonymize_ip("junk") == "invalid"


def test_is_eu():
    assert is_eu(IpInfo(location=Location(in_eu=True))) is True
    assert is_eu(IpInfo(location=Location(in_eu=False))) is False
    assert is_eu(IpInfo()) is False
    assert is_eu(IpInfo(), assume_eu=True) is True
    assert is_eu(None, assume_eu=True) is True


def test_is_eu_with_request():
    with fake_ipregistry({"*": {"location": {"in_eu": True}}}):
        assert is_eu(make_request()) is True


def test_is_threat_core_signals_always_count():
    assert is_threat(IpInfo(security=Security(is_abuser=True))) is True
    assert is_threat(IpInfo(security=Security(is_attacker=True))) is True
    assert is_threat(IpInfo(security=Security(is_threat=True))) is True
    assert is_threat(IpInfo(security=Security())) is False
    assert is_threat(None) is False


def test_is_threat_anonymizing_signals_are_opt_in():
    vpn_info = IpInfo(security=Security(is_vpn=True))
    assert is_threat(vpn_info) is False
    assert is_threat(vpn_info, vpn=True) is True

    tor_exit_info = IpInfo(security=Security(is_tor_exit=True))
    assert is_threat(tor_exit_info, tor=True) is True

    proxy_info = IpInfo(security=Security(is_proxy=True))
    assert is_threat(proxy_info, proxy=True) is True
    assert is_threat(proxy_info, vpn=True) is False


def test_is_bot():
    assert is_bot("Googlebot/2.1 (+http://www.google.com/bot.html)") is True
    assert is_bot("Mozilla/5.0 (Windows NT 10.0; Win64; x64)") is False
    assert is_bot(make_request(HTTP_USER_AGENT="curl bot spider")) is True
    assert is_bot(make_request()) is False
    assert is_bot(None) is False
