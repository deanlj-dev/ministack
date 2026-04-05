"""
Property-based tests for account context and account registry.

These tests use Hypothesis to verify universal correctness properties
for the AccountRegistry and resolve_account_id function.
"""

from hypothesis import assume, given, settings, strategies as st

from ministack.core.account_context import (
    DEFAULT_ACCOUNT_ID,
    resolve_account_id,
)
from ministack.core.account_registry import AccountRegistry

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)

INVALID_ACCOUNT_ID = st.one_of(
    # Too short (1-11 digits)
    st.from_regex(r"[0-9]{1,11}", fullmatch=True),
    # Too long (13-20 digits)
    st.from_regex(r"[0-9]{13,20}", fullmatch=True),
    # Contains letters
    st.from_regex(r"[0-9]{0,11}[a-zA-Z][0-9a-zA-Z]{0,10}", fullmatch=True),
    # Empty string
    st.just(""),
)


# ---------------------------------------------------------------------------
# Property 1: Account ID Validation
# Feature: multi-account-simulation, Property 1: Account ID Validation
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(account_id=VALID_ACCOUNT_ID)
# Feature: multi-account-simulation, Property 1: Account ID Validation
def test_registry_accepts_valid_12_digit_ids(account_id):
    """AccountRegistry.register() accepts any 12-digit string."""
    # **Validates: Requirements 1.1**
    reg = AccountRegistry()
    entry = reg.register(account_id)
    assert entry["AccountId"] == account_id
    assert account_id in reg.list_accounts()


@settings(max_examples=100)
@given(account_id=INVALID_ACCOUNT_ID)
# Feature: multi-account-simulation, Property 1: Account ID Validation
def test_registry_rejects_invalid_ids(account_id):
    """AccountRegistry.register() rejects strings that are not exactly 12 digits."""
    # **Validates: Requirements 1.1**
    reg = AccountRegistry()
    try:
        reg.register(account_id)
        # If we get here, the ID must actually be valid (12 digits).
        # This shouldn't happen given our strategy, but guard against it.
        assert False, f"Expected ValueError for '{account_id}'"
    except ValueError:
        pass  # expected


# ---------------------------------------------------------------------------
# Property 4: Credential Resolution Priority
# Feature: multi-account-simulation, Property 4: Credential Resolution Priority
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    acct_header=VALID_ACCOUNT_ID,
    acct_token=VALID_ACCOUNT_ID,
    acct_akia=VALID_ACCOUNT_ID,
)
# Feature: multi-account-simulation, Property 4: Credential Resolution Priority
def test_explicit_header_has_highest_priority(acct_header, acct_token, acct_akia):
    """x-amz-account-id takes priority over security token and Authorization."""
    # **Validates: Requirements 2.1, 2.3, 2.4, 2.5**
    headers = {
        "x-amz-account-id": acct_header,
        "x-amz-security-token": "session-tok",
        "authorization": f"AWS4-HMAC-SHA256 Credential=AKIA{acct_akia}XXXX/20240101/us-east-1/s3/aws4_request",
    }
    session_store = {"session-tok": acct_token}
    result = resolve_account_id(headers, session_store)
    assert result == acct_header


@settings(max_examples=100)
@given(
    acct_token=VALID_ACCOUNT_ID,
    acct_akia=VALID_ACCOUNT_ID,
)
# Feature: multi-account-simulation, Property 4: Credential Resolution Priority
def test_security_token_beats_auth_header(acct_token, acct_akia):
    """x-amz-security-token takes priority over Authorization header."""
    # **Validates: Requirements 2.1, 2.3, 2.4, 2.5**
    assume(acct_token != acct_akia)
    headers = {
        "x-amz-security-token": "tok-123",
        "authorization": f"AWS4-HMAC-SHA256 Credential=AKIA{acct_akia}XXXX/20240101/us-east-1/s3/aws4_request",
    }
    session_store = {"tok-123": acct_token}
    result = resolve_account_id(headers, session_store)
    assert result == acct_token


@settings(max_examples=100)
@given(acct_akia=VALID_ACCOUNT_ID)
# Feature: multi-account-simulation, Property 4: Credential Resolution Priority
def test_auth_header_used_when_no_higher_priority(acct_akia):
    """Authorization header AKIA key is used when no explicit header or token."""
    # **Validates: Requirements 2.1, 2.3, 2.4, 2.5**
    headers = {
        "authorization": f"AWS4-HMAC-SHA256 Credential=AKIA{acct_akia}XXXX/20240101/us-east-1/s3/aws4_request",
    }
    result = resolve_account_id(headers, {})
    assert result == acct_akia


@settings(max_examples=100)
@given(data=st.data())
# Feature: multi-account-simulation, Property 4: Credential Resolution Priority
def test_fallback_to_default_when_no_sources(data):
    """When no valid source is present, resolve falls back to DEFAULT_ACCOUNT_ID."""
    # **Validates: Requirements 2.1, 2.3, 2.4, 2.5**
    # Generate headers that won't match any resolution path
    random_header_val = data.draw(st.text(min_size=0, max_size=10).filter(lambda s: s.strip() == ""))
    headers = {"x-amz-account-id": random_header_val}
    result = resolve_account_id(headers, {})
    assert result == DEFAULT_ACCOUNT_ID


# ---------------------------------------------------------------------------
# Property 14: Account Registry List Completeness
# Feature: multi-account-simulation, Property 14: Account Registry List Completeness
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(account_ids=st.lists(VALID_ACCOUNT_ID, min_size=0, max_size=20, unique=True))
# Feature: multi-account-simulation, Property 14: Account Registry List Completeness
def test_list_accounts_returns_all_registered_plus_default(account_ids):
    """list_accounts() returns all registered IDs plus the default account."""
    # **Validates: Requirements 1.4, 1.5**
    reg = AccountRegistry()
    for aid in account_ids:
        reg.register(aid)

    listed = reg.list_accounts()
    listed_set = set(listed)

    # Default must always be present
    assert DEFAULT_ACCOUNT_ID in listed_set

    # Every registered ID must be present
    for aid in account_ids:
        assert aid in listed_set

    # The listed set should be exactly the registered IDs + default
    expected = set(account_ids) | {DEFAULT_ACCOUNT_ID}
    assert listed_set == expected
