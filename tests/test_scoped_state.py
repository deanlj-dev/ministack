"""
Unit tests for ScopedStateStore.

These are pure in-process tests — no running server required.
"""

from ministack.core.account_context import account_context
from ministack.core.scoped_state import ScopedStateStore


def _with_account(account_id: str):
    """Set the account context and return the reset token."""
    return account_context.set(account_id)


class TestDictLikeOperations:
    """ScopedStateStore behaves like a dict for the current account."""

    def setup_method(self):
        self.store = ScopedStateStore()
        self._token = _with_account("111111111111")

    def teardown_method(self):
        account_context.reset(self._token)

    def test_setitem_getitem(self):
        self.store["key"] = "value"
        assert self.store["key"] == "value"

    def test_delitem(self):
        self.store["key"] = "value"
        del self.store["key"]
        assert "key" not in self.store

    def test_contains(self):
        assert "missing" not in self.store
        self.store["present"] = 1
        assert "present" in self.store

    def test_iter(self):
        self.store["a"] = 1
        self.store["b"] = 2
        assert set(self.store) == {"a", "b"}

    def test_len(self):
        assert len(self.store) == 0
        self.store["x"] = 1
        assert len(self.store) == 1

    def test_get_default(self):
        assert self.store.get("nope") is None
        assert self.store.get("nope", 42) == 42

    def test_pop(self):
        self.store["k"] = "v"
        assert self.store.pop("k") == "v"
        assert self.store.pop("k", "default") == "default"

    def test_items_keys_values(self):
        self.store["a"] = 1
        self.store["b"] = 2
        assert dict(self.store.items()) == {"a": 1, "b": 2}
        assert set(self.store.keys()) == {"a", "b"}
        assert set(self.store.values()) == {1, 2}

    def test_update(self):
        self.store.update({"x": 10, "y": 20})
        assert self.store["x"] == 10
        assert self.store["y"] == 20

    def test_setdefault(self):
        assert self.store.setdefault("k", 99) == 99
        assert self.store.setdefault("k", 0) == 99

    def test_clear(self):
        self.store["a"] = 1
        self.store.clear()
        assert len(self.store) == 0


class TestAccountIsolation:
    """State written under one account is invisible to another."""

    def test_isolation(self):
        store = ScopedStateStore()

        token_a = _with_account("111111111111")
        store["resource"] = {"data": "account_a"}
        account_context.reset(token_a)

        token_b = _with_account("222222222222")
        assert "resource" not in store
        assert len(store) == 0
        account_context.reset(token_b)

    def test_same_key_different_accounts(self):
        store = ScopedStateStore()

        token_a = _with_account("111111111111")
        store["shared-name"] = "value-a"
        account_context.reset(token_a)

        token_b = _with_account("222222222222")
        store["shared-name"] = "value-b"
        account_context.reset(token_b)

        token_a2 = _with_account("111111111111")
        assert store["shared-name"] == "value-a"
        account_context.reset(token_a2)

        token_b2 = _with_account("222222222222")
        assert store["shared-name"] == "value-b"
        account_context.reset(token_b2)


class TestMultiAccountOperations:
    """clear_all, get_all_state, restore_all_state, get_for_account."""

    def test_clear_all(self):
        store = ScopedStateStore()

        token_a = _with_account("111111111111")
        store["a"] = 1
        account_context.reset(token_a)

        token_b = _with_account("222222222222")
        store["b"] = 2
        account_context.reset(token_b)

        store.clear_all()

        token_a2 = _with_account("111111111111")
        assert len(store) == 0
        account_context.reset(token_a2)

        token_b2 = _with_account("222222222222")
        assert len(store) == 0
        account_context.reset(token_b2)

    def test_get_all_state(self):
        store = ScopedStateStore()

        token_a = _with_account("111111111111")
        store["x"] = 10
        account_context.reset(token_a)

        token_b = _with_account("222222222222")
        store["y"] = 20
        account_context.reset(token_b)

        state = store.get_all_state()
        assert state == {
            "111111111111": {"x": 10},
            "222222222222": {"y": 20},
        }
        # Should be a copy — mutating it shouldn't affect the store
        state["111111111111"]["x"] = 999
        token_a2 = _with_account("111111111111")
        assert store["x"] == 10
        account_context.reset(token_a2)

    def test_restore_all_state(self):
        store = ScopedStateStore()
        data = {
            "333333333333": {"bucket": "my-bucket"},
            "444444444444": {"queue": "my-queue"},
        }
        store.restore_all_state(data)

        token = _with_account("333333333333")
        assert store["bucket"] == "my-bucket"
        account_context.reset(token)

        token2 = _with_account("444444444444")
        assert store["queue"] == "my-queue"
        account_context.reset(token2)

    def test_restore_all_state_replaces_existing(self):
        store = ScopedStateStore()

        token = _with_account("111111111111")
        store["old"] = "data"
        account_context.reset(token)

        store.restore_all_state({"222222222222": {"new": "data"}})

        token2 = _with_account("111111111111")
        assert len(store) == 0
        account_context.reset(token2)

    def test_get_for_account(self):
        store = ScopedStateStore()

        token = _with_account("111111111111")
        store["role"] = {"trust": "policy"}
        account_context.reset(token)

        # Access from a different account context
        token2 = _with_account("222222222222")
        other = store.get_for_account("111111111111")
        assert other == {"role": {"trust": "policy"}}
        account_context.reset(token2)

    def test_get_for_account_missing(self):
        store = ScopedStateStore()
        assert store.get_for_account("999999999999") == {}
