"""
Property-based tests for SecretsManager secret lifecycle invariants.

Verifies secret value round-trip, secret update semantics, and
secret deletion behavior by calling internal SecretsManager module
functions directly (no running server needed).

# Feature: testing-coverage-gaps, Properties 31-33: SecretsManager Secret Lifecycle
"""

import json

from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.services import secretsmanager

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)

# Secret names: alphanumeric + hyphens + underscores + slashes, 1-512 chars
SECRET_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9/_-]{2,30}", fullmatch=True)

# Secret values: printable ASCII strings (non-empty)
SECRET_VALUE = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P", "Z"), max_codepoint=126),
    min_size=1,
    max_size=200,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_json(body_bytes):
    """Parse JSON response body."""
    return json.loads(body_bytes.decode("utf-8"))


# ---------------------------------------------------------------------------
# Property 31: SecretsManager Secret Value Round-Trip
# Feature: testing-coverage-gaps, Property 31: SecretsManager Secret Value Round-Trip
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    secret_name=SECRET_NAME,
    secret_value=SECRET_VALUE,
)
def test_create_secret_then_get_returns_original_value(account_id, secret_name, secret_value):
    """Create a secret then get value returns original value.

    Validates: Requirements 12.1
    """
    token = account_context.set(account_id)
    try:
        secretsmanager.reset()

        # Create secret
        status, _h, body = secretsmanager._create_secret({
            "Name": secret_name,
            "SecretString": secret_value,
        })
        assert status == 200, f"CreateSecret failed: {body}"
        create_resp = _parse_json(body)
        assert create_resp["Name"] == secret_name

        # Get secret value
        status, _h, body = secretsmanager._get_secret_value({
            "SecretId": secret_name,
        })
        assert status == 200, f"GetSecretValue failed: {body}"
        get_resp = _parse_json(body)

        # Round-trip: value matches
        assert get_resp["SecretString"] == secret_value, (
            f"Expected {secret_value!r}, got {get_resp['SecretString']!r}"
        )
        assert get_resp["Name"] == secret_name
        assert "AWSCURRENT" in get_resp["VersionStages"]
    finally:
        secretsmanager.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 32: SecretsManager Secret Update
# Feature: testing-coverage-gaps, Property 32: SecretsManager Secret Update
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    secret_name=SECRET_NAME,
    initial_value=SECRET_VALUE,
    updated_value=SECRET_VALUE,
)
def test_update_secret_then_get_returns_updated_value(account_id, secret_name, initial_value, updated_value):
    """Update value then get returns updated value.

    Validates: Requirements 12.2
    """
    token = account_context.set(account_id)
    try:
        secretsmanager.reset()

        # Create secret with initial value
        status, _h, body = secretsmanager._create_secret({
            "Name": secret_name,
            "SecretString": initial_value,
        })
        assert status == 200, f"CreateSecret failed: {body}"

        # Update secret with new value
        status, _h, body = secretsmanager._update_secret({
            "SecretId": secret_name,
            "SecretString": updated_value,
        })
        assert status == 200, f"UpdateSecret failed: {body}"

        # Get secret value — should return updated value
        status, _h, body = secretsmanager._get_secret_value({
            "SecretId": secret_name,
        })
        assert status == 200, f"GetSecretValue failed: {body}"
        get_resp = _parse_json(body)

        assert get_resp["SecretString"] == updated_value, (
            f"Expected updated value {updated_value!r}, got {get_resp['SecretString']!r}"
        )
        assert "AWSCURRENT" in get_resp["VersionStages"]
    finally:
        secretsmanager.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 33: SecretsManager Secret Deletion
# Feature: testing-coverage-gaps, Property 33: SecretsManager Secret Deletion
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    secret_name=SECRET_NAME,
    secret_value=SECRET_VALUE,
)
def test_delete_secret_then_get_returns_error(account_id, secret_name, secret_value):
    """After deletion, get value returns error.

    Validates: Requirements 12.3
    """
    token = account_context.set(account_id)
    try:
        secretsmanager.reset()

        # Create secret
        status, _h, body = secretsmanager._create_secret({
            "Name": secret_name,
            "SecretString": secret_value,
        })
        assert status == 200, f"CreateSecret failed: {body}"

        # Force-delete the secret
        status, _h, body = secretsmanager._delete_secret({
            "SecretId": secret_name,
            "ForceDeleteWithoutRecovery": True,
        })
        assert status == 200, f"DeleteSecret failed: {body}"

        # Get secret value — should fail
        status, _h, body = secretsmanager._get_secret_value({
            "SecretId": secret_name,
        })
        assert status == 400, f"Expected 400 after deletion, got {status}"
        err_resp = _parse_json(body)
        assert "ResourceNotFoundException" in err_resp.get("__type", ""), (
            f"Expected ResourceNotFoundException, got {err_resp}"
        )
    finally:
        secretsmanager.reset()
        account_context.reset(token)
