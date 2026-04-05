"""
Account Registry — manages the set of known simulated AWS accounts.

Provides registration, auto-creation on first reference, listing, and reset.
Account IDs must be exactly 12-digit strings (``^[0-9]{12}$``).
"""

import re
from datetime import datetime, timezone

from ministack.core.account_context import DEFAULT_ACCOUNT_ID

_ACCOUNT_ID_RE = re.compile(r"^[0-9]{12}$")


class AccountRegistry:
    """Central registry of simulated AWS accounts."""

    def __init__(self):
        self._accounts: dict[str, dict] = {}
        self._ensure_default()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _ensure_default(self):
        """Guarantee the default account exists."""
        if DEFAULT_ACCOUNT_ID not in self._accounts:
            self._accounts[DEFAULT_ACCOUNT_ID] = _make_account_entry(DEFAULT_ACCOUNT_ID)

    @staticmethod
    def _validate_account_id(account_id: str):
        """Raise ``ValueError`` if *account_id* is not a 12-digit string."""
        if not isinstance(account_id, str) or not _ACCOUNT_ID_RE.match(account_id):
            raise ValueError(
                f"Invalid Account ID '{account_id}': must be exactly 12 digits."
            )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def get_or_create(self, account_id: str) -> dict:
        """Return account metadata, auto-creating on first reference.

        Lazy creation: if the account doesn't exist yet it is silently
        created.  The *account_id* must still pass 12-digit validation.
        """
        self._validate_account_id(account_id)
        if account_id not in self._accounts:
            self._accounts[account_id] = _make_account_entry(account_id)
        return self._accounts[account_id]

    def register(self, account_id: str) -> dict:
        """Explicitly register an account.

        Returns the account metadata dict.  Raises ``ValueError`` for
        invalid account IDs.  If the account already exists, returns the
        existing entry.
        """
        self._validate_account_id(account_id)
        if account_id not in self._accounts:
            self._accounts[account_id] = _make_account_entry(account_id)
        return self._accounts[account_id]

    def list_accounts(self) -> list[str]:
        """Return all registered account IDs."""
        return list(self._accounts.keys())

    def reset(self):
        """Remove all accounts except the default."""
        self._accounts.clear()
        self._ensure_default()


# ------------------------------------------------------------------
# Module-level helper
# ------------------------------------------------------------------

def _make_account_entry(account_id: str) -> dict:
    """Build the metadata dict for a new account."""
    return {
        "AccountId": account_id,
        "CreatedAt": datetime.now(timezone.utc).isoformat(),
        "Status": "ACTIVE",
    }
