from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from ipregistry import ClientError

from ipregistry_django.testing import fake_ipregistry

FR_STUB = {
    "location": {
        "city": "Paris",
        "country": {"code": "FR", "name": "France"},
        "in_eu": True,
        "latitude": 48.85,
        "longitude": 2.35,
    },
    "security": {"is_vpn": True},
    "type": "IPv4",
}


def run(*args):
    stderr, stdout = StringIO(), StringIO()
    call_command("ipregistry_lookup", *args, stderr=stderr, stdout=stdout)
    return stdout.getvalue(), stderr.getvalue()


def test_lookup_single_ip():
    with fake_ipregistry({"88.88.88.88": FR_STUB}) as fake:
        stdout, _ = run("88.88.88.88")
    assert "88.88.88.88 (IPv4)" in stdout
    assert "Paris" in stdout
    assert "France (FR)" in stdout
    assert "EU member" in stdout
    assert "vpn" in stdout
    fake.assert_looked_up("88.88.88.88")


def test_lookup_multiple_ips():
    with fake_ipregistry() as fake:
        stdout, _ = run("1.1.1.1", "8.8.8.8")
    assert "1.1.1.1" in stdout
    assert "8.8.8.8" in stdout
    fake.assert_looked_up_times("1.1.1.1", 1)
    fake.assert_looked_up_times("8.8.8.8", 1)


def test_origin_lookup():
    with fake_ipregistry({"origin": {"ip": "88.88.88.88", **FR_STUB}}) as fake:
        stdout, _ = run()
    assert "88.88.88.88" in stdout
    fake.assert_origin_looked_up(times=1)


def test_partial_failure_reports_errors_but_succeeds():
    with fake_ipregistry({"8.8.8.8": ValueError("boom")}):
        stdout, stderr = run("1.1.1.1", "8.8.8.8")
    assert "1.1.1.1" in stdout
    assert "error" in stderr.lower()


def test_total_failure_raises_command_error():
    with fake_ipregistry({"*": ValueError("boom")}):
        with pytest.raises(CommandError, match="All lookups failed"):
            run("8.8.8.8")


def test_whole_request_failure_raises_command_error():
    with fake_ipregistry({"origin": ClientError("api is down")}):
        with pytest.raises(CommandError, match="api is down"):
            run()
