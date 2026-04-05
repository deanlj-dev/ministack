"""
Property-based tests for ScopedStateStore.

These tests use Hypothesis to verify universal correctness properties
for the ScopedStateStore class: state isolation, reset behavior, and
persistence round-trips.
"""

from hypothesis import assume, given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.core.scoped_state import ScopedStateStore

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)

# Keys and values for state entries
STATE_KEY = st.text(min_size=1, max_size=50)
STATE_VALUE = st.one_of(
    st.text(min_size=0, max_size=50),
    st.integers(),
    st.booleans(),
)


# ---------------------------------------------------------------------------
# Property 2: State Isolation Across Accounts
# Feature: multi-account-simulation, Property 2: State Isolation Across Accounts
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    acct_a=VALID_ACCOUNT_ID,
    acct_b=VALID_ACCOUNT_ID,
    key=STATE_KEY,
    value=STATE_VALUE,
)
# Feature: multi-account-simulation, Property 2: State Isolation Across Accounts
def test_state_written_under_account_a_invisible_to_account_b(acct_a, acct_b, key, value):
    """For any two distinct accounts, state written under one is invisible to the other."""
    # **Validates: Requirements 3.1, 3.2, 3.3, 4.1, 4.2**
    assume(acct_a != acct_b)

    store = ScopedStateStore()

    # Write under account A
    token_a = account_context.set(acct_a)
    try:
        store[key] = value
        assert key in store
        assert store[key] == value
    finally:
        account_context.reset(token_a)

    # Read under account B — key must not be visible
    token_b = account_context.set(acct_b)
    try:
        assert key not in store
        assert len(store) == 0
    finally:
        account_context.reset(token_b)


@settings(max_examples=100)
@given(
    acct_a=VALID_ACCOUNT_ID,
    acct_b=VALID_ACCOUNT_ID,
    key=STATE_KEY,
    val_a=STATE_VALUE,
    val_b=STATE_VALUE,
)
# Feature: multi-account-simulation, Property 2: State Isolation Across Accounts
def test_same_key_different_accounts_independent(acct_a, acct_b, key, val_a, val_b):
    """The same key in two different accounts holds independent values."""
    # **Validates: Requirements 3.1, 3.2, 3.3, 4.1, 4.2**
    assume(acct_a != acct_b)

    store = ScopedStateStore()

    # Write under account A
    token_a = account_context.set(acct_a)
    try:
        store[key] = val_a
    finally:
        account_context.reset(token_a)

    # Write under account B
    token_b = account_context.set(acct_b)
    try:
        store[key] = val_b
    finally:
        account_context.reset(token_b)

    # Verify A still has its own value
    token_a2 = account_context.set(acct_a)
    try:
        assert store[key] == val_a
    finally:
        account_context.reset(token_a2)

    # Verify B still has its own value
    token_b2 = account_context.set(acct_b)
    try:
        assert store[key] == val_b
    finally:
        account_context.reset(token_b2)


# ---------------------------------------------------------------------------
# Property 12: Reset Clears All State Except Default Account
# Feature: multi-account-simulation, Property 12: Reset Clears All State Except Default Account
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    account_ids=st.lists(VALID_ACCOUNT_ID, min_size=1, max_size=5, unique=True),
    key=STATE_KEY,
    value=STATE_VALUE,
)
# Feature: multi-account-simulation, Property 12: Reset Clears All State Except Default Account
def test_clear_all_empties_all_accounts(account_ids, key, value):
    """After clear_all(), all accounts' stores are empty."""
    # **Validates: Requirements 1.6, 3.7**
    store = ScopedStateStore()

    # Write state under each account
    for acct in account_ids:
        token = account_context.set(acct)
        try:
            store[key] = value
        finally:
            account_context.reset(token)

    # Reset
    store.clear_all()

    # Verify every account's namespace is empty
    for acct in account_ids:
        token = account_context.set(acct)
        try:
            assert len(store) == 0
            assert key not in store
        finally:
            account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 13: Persistence Round-Trip
# Feature: multi-account-simulation, Property 13: Persistence Round-Trip
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    data=st.dictionaries(
        keys=VALID_ACCOUNT_ID,
        values=st.dictionaries(
            keys=STATE_KEY,
            values=STATE_VALUE,
            min_size=1,
            max_size=5,
        ),
        min_size=1,
        max_size=5,
    ),
)
# Feature: multi-account-simulation, Property 13: Persistence Round-Trip
def test_get_all_state_restore_all_state_round_trip(data):
    """get_all_state() followed by restore_all_state() on a new store preserves all data."""
    # **Validates: Requirements 8.5, 9.1, 9.2**

    # Populate the original store
    original = ScopedStateStore()
    for acct, entries in data.items():
        token = account_context.set(acct)
        try:
            for k, v in entries.items():
                original[k] = v
        finally:
            account_context.reset(token)

    # Serialize
    snapshot = original.get_all_state()

    # Restore into a fresh store
    restored = ScopedStateStore()
    restored.restore_all_state(snapshot)

    # Verify every account and key matches
    for acct, entries in data.items():
        token = account_context.set(acct)
        try:
            for k, v in entries.items():
                assert k in restored
                assert restored[k] == v
            # Verify no extra keys
            assert len(restored) == len(entries)
        finally:
            account_context.reset(token)
