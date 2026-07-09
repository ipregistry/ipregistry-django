from ipregistry import IpInfo

from ipregistry_django.cache import DjangoCacheAdapter


def make_adapter() -> DjangoCacheAdapter:
    return DjangoCacheAdapter(alias="default", key_prefix="test-prefix", ttl=60)


def test_get_returns_none_for_unknown_key():
    assert make_adapter().get("8.8.8.8") is None


def test_put_and_get_roundtrip():
    adapter = make_adapter()
    info = IpInfo(ip="8.8.8.8")
    adapter.put("8.8.8.8", info)
    assert adapter.get("8.8.8.8") == info


def test_keys_are_safe_for_any_backend():
    adapter = make_adapter()
    hairy_key = "8.8.8.8;fields=location, security;hostname=true" + "x" * 300
    adapter.put(hairy_key, "value")
    assert adapter.get(hairy_key) == "value"


def test_invalidate():
    adapter = make_adapter()
    adapter.put("8.8.8.8", "value")
    adapter.invalidate("8.8.8.8")
    assert adapter.get("8.8.8.8") is None


def test_invalidate_all():
    adapter = make_adapter()
    adapter.put("1.1.1.1", "one")
    adapter.put("8.8.8.8", "eight")
    adapter.invalidate_all()
    assert adapter.get("1.1.1.1") is None
    assert adapter.get("8.8.8.8") is None
