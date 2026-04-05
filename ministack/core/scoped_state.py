"""
Scoped State Store — dict-like wrapper that partitions state by account ID.

Each ScopedStateStore instance transparently scopes all dict operations to the
current account (resolved via ``account_context.get()``).  Service modules can
replace their plain module-level dicts with ScopedStateStore instances and
continue using the familiar dict API without any other code changes.

Usage::

    from ministack.core.scoped_state import ScopedStateStore

    _queues = ScopedStateStore()

    _queues["my-queue"] = {...}          # writes to current account's namespace
    q = _queues.get("my-queue")          # reads from current account's namespace
    del _queues["my-queue"]              # deletes from current account's namespace
    for k, v in _queues.items(): ...     # iterates current account's namespace
"""

from ministack.core.account_context import account_context


class ScopedStateStore:
    """A dict that transparently partitions by the current account context."""

    def __init__(self):
        self._store: dict[str, dict] = {}  # account_id -> dict

    # ------------------------------------------------------------------
    # Internal helper
    # ------------------------------------------------------------------

    def _current(self) -> dict:
        """Return the dict for the current account, auto-creating if needed."""
        acct = account_context.get()
        if acct not in self._store:
            self._store[acct] = {}
        return self._store[acct]

    # ------------------------------------------------------------------
    # dict-like dunder methods
    # ------------------------------------------------------------------

    def __getitem__(self, key):
        return self._current()[key]

    def __setitem__(self, key, value):
        self._current()[key] = value

    def __delitem__(self, key):
        del self._current()[key]

    def __contains__(self, key):
        return key in self._current()

    def __iter__(self):
        return iter(self._current())

    def __len__(self):
        return len(self._current())

    # ------------------------------------------------------------------
    # dict public methods
    # ------------------------------------------------------------------

    def get(self, key, default=None):
        return self._current().get(key, default)

    def pop(self, key, *args):
        return self._current().pop(key, *args)

    def items(self):
        return self._current().items()

    def keys(self):
        return self._current().keys()

    def values(self):
        return self._current().values()

    def update(self, *args, **kwargs):
        return self._current().update(*args, **kwargs)

    def setdefault(self, key, default=None):
        return self._current().setdefault(key, default)

    def clear(self):
        """Clear state for the *current* account only."""
        self._current().clear()

    # ------------------------------------------------------------------
    # Multi-account operations
    # ------------------------------------------------------------------

    def clear_all(self):
        """Clear state for ALL accounts (used by reset())."""
        self._store.clear()

    def get_all_state(self) -> dict:
        """Return full state across all accounts (for persistence)."""
        return {acct: dict(state) for acct, state in self._store.items()}

    def restore_all_state(self, data: dict):
        """Restore state for all accounts (from persistence)."""
        self._store.clear()
        self._store.update(data)

    def get_for_account(self, account_id: str) -> dict:
        """Access another account's state directly (for cross-account operations)."""
        return self._store.get(account_id, {})
