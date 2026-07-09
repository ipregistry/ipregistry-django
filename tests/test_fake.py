import pytest
from django.test import RequestFactory
from ipregistry import ApiError, IpInfo, IpregistryLookupError

from ipregistry_django import get_ipregistry, lookup_ip, parse_user_agent
from ipregistry_django.testing import IpregistryFake, fake_ipregistry


def make_request(ip="88.88.88.88"):
    return RequestFactory().get("/", REMOTE_ADDR=ip)


def test_specific_stub_wins_over_wildcard():
    stubs = {
        "*": {"location": {"country": {"code": "US"}}},
        "8.8.8.8": {"location": {"country": {"code": "FR"}}},
    }
    with fake_ipregistry(stubs):
        assert lookup_ip("8.8.8.8").data.location.country.code == "FR"
        assert lookup_ip("1.1.1.1").data.location.country.code == "US"


def test_unstubbed_ip_resolves_to_empty_info():
    with fake_ipregistry():
        data = lookup_ip("8.8.8.8").data
    assert data == IpInfo(ip="8.8.8.8")


def test_ip_info_instances_are_returned_verbatim():
    info = IpInfo(ip="8.8.8.8", type="IPv4")
    with fake_ipregistry({"8.8.8.8": info}):
        assert lookup_ip("8.8.8.8").data is info


def test_exception_stubs_raise():
    with fake_ipregistry({"8.8.8.8": ApiError("INVALID_API_KEY", "bad", "fix")}):
        with pytest.raises(ApiError):
            lookup_ip("8.8.8.8")


def test_batch_inlines_failures():
    with fake_ipregistry({"8.8.8.8": ValueError("boom")}):
        from ipregistry_django import batch_lookup_ips

        data = batch_lookup_ips(["1.1.1.1", "8.8.8.8"]).data
    assert data[0].ip == "1.1.1.1"
    assert isinstance(data[1], IpregistryLookupError)


def test_private_ips_reach_the_fake():
    with fake_ipregistry({"127.0.0.1": {"location": {"country": {"code": "FR"}}}}) as fake:
        info = get_ipregistry(make_request("127.0.0.1"))
    assert info.location.country.code == "FR"
    fake.assert_looked_up("127.0.0.1")


def test_user_agent_recording():
    with fake_ipregistry() as fake:
        parse_user_agent("Mozilla/5.0")
        fake.assert_user_agents_parsed("Mozilla/5.0")


def test_decorator_form():
    @fake_ipregistry({"8.8.8.8": {"location": {"country": {"code": "FR"}}}})
    def check():
        return lookup_ip("8.8.8.8").data.location.country.code

    assert check() == "FR"


def test_assertions():
    fake = IpregistryFake()
    fake.assert_nothing_looked_up()
    fake.lookup_ip("8.8.8.8")
    fake.assert_looked_up("8.8.8.8")
    fake.assert_looked_up_times("8.8.8.8", 1)
    fake.assert_not_looked_up("1.1.1.1")
    with pytest.raises(AssertionError):
        fake.assert_nothing_looked_up()
    with pytest.raises(AssertionError):
        fake.assert_looked_up("1.1.1.1")
    with pytest.raises(AssertionError):
        fake.assert_origin_looked_up()
    fake.origin_lookup_ip()
    fake.assert_origin_looked_up(times=1)
