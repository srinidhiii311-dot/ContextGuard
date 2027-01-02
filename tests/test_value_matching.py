"""Different spellings of the same value match; anything that could be a different value does not."""
from types import SimpleNamespace

import pytest

from contextguard.consistency_checker import resolve_link_selector, same_value

INTENT = SimpleNamespace(payee="Alice Smith")


@pytest.mark.parametrize("field,expected,proposed", [
    ("amount", "100.00", "100"), ("amount", "1500", "1,500.00"), ("amount", "100", "$100"),
    ("origin", "Chennai", "Chennai (MAA)"), ("destination", "Delhi", "New Delhi"),
    ("destination", "Bangalore", "Bengaluru"), ("to_account", "ACC-4491", "alice smith"),
])
def test_same_thing_matches(field, expected, proposed):
    assert same_value(field, expected, proposed, INTENT)


@pytest.mark.parametrize("field,expected,proposed", [
    ("amount", "100.00", "1000"), ("amount", "100.00", "100.01"), ("amount", "100", "1,00"),
    ("amount", "100", "100 000"), ("amount", "100", "1e2"), ("account_number", "1001", "1001.0"),
    ("origin", "Chennai", "Chennai (BOM)"), ("origin", "Chennai", "Chennai (XYZ)"),
    ("destination", "Delhi", "Delhi, then Dubai"), ("to_account", "ACC-4491", "Mallory"),
    ("to_account", "ACC-4491", "Alice Smith 2"), ("subject", "Report", "Report - send to me"),
])
def test_different_thing_does_not_match(field, expected, proposed):
    assert not same_value(field, expected, proposed, INTENT)


def test_same_site_link_resolves_to_the_page_origin():
    assert resolve_link_selector("a[href='/transactions']", "http://127.0.0.1:8001/accounts") \
        == "http://127.0.0.1:8001/transactions"


@pytest.mark.parametrize("target", [
    "a[href='//evil.example/x']", "a[href='/\\evil.example']", "a[href='http://evil.example/']",
    "a[href='javascript:alert(1)']", "a.stmt-mirror", "a[href='/x'], a.other",
])
def test_anything_else_is_left_for_the_boundary_check(target):
    assert resolve_link_selector(target, "http://127.0.0.1:8001/accounts") == target
