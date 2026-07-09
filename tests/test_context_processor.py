from django.test import Client

from ipregistry_django.testing import fake_ipregistry


def test_template_renders_lookup_data():
    with fake_ipregistry({"*": {"location": {"country": {"code": "FR"}}}}):
        response = Client().get("/template/", REMOTE_ADDR="88.88.88.88")
    assert b"country=FR" in response.content


def test_template_fails_open():
    with fake_ipregistry({"*": ValueError("boom")}):
        response = Client().get("/template/", REMOTE_ADDR="88.88.88.88")
    assert b"unknown" in response.content
