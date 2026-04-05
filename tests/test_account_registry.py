"""
Unit tests for ministack.core.account_registry.AccountRegistry.
"""

import pytest

from ministack.core.account_context import DEFAULT_ACCOUNT_ID
from ministack.core.account_registry import AccountRegistry


class TestAccountRegistryInit:
    """Verify the registry initialises with the default account."""

    def test_default_account_present(self):
        reg = AccountRegistry()
        assert DEFAULT_ACCOUNT_ID in reg.list_accounts()

    def test_default_account_metadata(self):
        reg = AccountRegistry()
        entry = reg.get_or_create(DEFAULT_ACCOUNT_ID)
        assert entry["AccountId"] == DEFAULT_ACCOUNT_ID
        assert entry["Status"] == "ACTIVE"
        assert "CreatedAt" in entry


class TestRegister:
    """Explicit registration via register()."""

    def test_register_valid(self):
        reg = AccountRegistry()
        entry = reg.register("123456789012")
        assert entry["AccountId"] == "123456789012"
        assert entry["Status"] == "ACTIVE"
        assert "123456789012" in reg.list_accounts()

    def test_register_idempotent(self):
        reg = AccountRegistry()
        e1 = reg.register("111111111111")
        e2 = reg.register("111111111111")
        assert e1 is e2

    def test_register_invalid_too_short(self):
        reg = AccountRegistry()
        with pytest.raises(ValueError):
            reg.register("12345")

    def test_register_invalid_letters(self):
        reg = AccountRegistry()
        with pytest.raises(ValueError):
            reg.register("12345678901a")

    def test_register_invalid_too_long(self):
        reg = AccountRegistry()
        with pytest.raises(ValueError):
            reg.register("1234567890123")

    def test_register_invalid_empty(self):
        reg = AccountRegistry()
        with pytest.raises(ValueError):
            reg.register("")


class TestGetOrCreate:
    """Lazy auto-creation via get_or_create()."""

    def test_auto_creates(self):
        reg = AccountRegistry()
        entry = reg.get_or_create("999999999999")
        assert entry["AccountId"] == "999999999999"
        assert "999999999999" in reg.list_accounts()

    def test_returns_existing(self):
        reg = AccountRegistry()
        reg.register("222222222222")
        entry = reg.get_or_create("222222222222")
        assert entry["AccountId"] == "222222222222"

    def test_invalid_raises(self):
        reg = AccountRegistry()
        with pytest.raises(ValueError):
            reg.get_or_create("bad")


class TestListAccounts:
    """list_accounts() returns all registered IDs."""

    def test_only_default_initially(self):
        reg = AccountRegistry()
        assert reg.list_accounts() == [DEFAULT_ACCOUNT_ID]

    def test_includes_registered(self):
        reg = AccountRegistry()
        reg.register("111111111111")
        reg.register("222222222222")
        ids = reg.list_accounts()
        assert DEFAULT_ACCOUNT_ID in ids
        assert "111111111111" in ids
        assert "222222222222" in ids


class TestReset:
    """reset() removes everything except the default account."""

    def test_reset_clears_extra_accounts(self):
        reg = AccountRegistry()
        reg.register("111111111111")
        reg.register("222222222222")
        reg.reset()
        assert reg.list_accounts() == [DEFAULT_ACCOUNT_ID]

    def test_reset_preserves_default(self):
        reg = AccountRegistry()
        reg.reset()
        assert DEFAULT_ACCOUNT_ID in reg.list_accounts()

    def test_reset_allows_re_registration(self):
        reg = AccountRegistry()
        reg.register("333333333333")
        reg.reset()
        entry = reg.register("333333333333")
        assert entry["AccountId"] == "333333333333"
