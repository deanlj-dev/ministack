"""
Property-based tests for SSM Parameter Store lifecycle invariants.

Verifies parameter value round-trip, parameter overwrite semantics, and
parameter deletion behavior by calling internal SSM module functions
directly (no running server needed).

# Feature: testing-coverage-gaps, Properties 34-36: SSM Parameter Store Lifecycle
"""

import json

from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.services import ssm

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)

# SSM parameter names must start with / or a letter, using / prefix style
PARAM_NAME = st.from_regex(r"/[a-zA-Z][a-zA-Z0-9/_-]{2,30}", fullmatch=True)

# Parameter values: printable ASCII strings (non-empty)
PARAM_VALUE = st.text(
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
# Property 34: SSM Parameter Value Round-Trip
# Feature: testing-coverage-gaps, Property 34: SSM Parameter Value Round-Trip
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    param_name=PARAM_NAME,
    param_value=PARAM_VALUE,
)
def test_put_parameter_then_get_returns_original_value(account_id, param_name, param_value):
    """Put a parameter then get returns original value.

    Validates: Requirements 13.1
    """
    token = account_context.set(account_id)
    try:
        ssm.reset()

        # Put parameter
        status, _h, body = ssm._put_parameter({
            "Name": param_name,
            "Value": param_value,
            "Type": "String",
        })
        assert status == 200, f"PutParameter failed: {body}"
        put_resp = _parse_json(body)
        assert put_resp["Version"] == 1

        # Get parameter
        status, _h, body = ssm._get_parameter({
            "Name": param_name,
        })
        assert status == 200, f"GetParameter failed: {body}"
        get_resp = _parse_json(body)

        # Round-trip: value matches
        param = get_resp["Parameter"]
        assert param["Value"] == param_value, (
            f"Expected {param_value!r}, got {param['Value']!r}"
        )
        assert param["Name"] == param_name
        assert param["Type"] == "String"
        assert param["Version"] == 1
    finally:
        ssm.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 35: SSM Parameter Overwrite
# Feature: testing-coverage-gaps, Property 35: SSM Parameter Overwrite
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    param_name=PARAM_NAME,
    value1=PARAM_VALUE,
    value2=PARAM_VALUE,
)
def test_put_overwrite_then_get_returns_updated_value(account_id, param_name, value1, value2):
    """Put value1, put value2 with Overwrite=True, get returns value2.

    Validates: Requirements 13.2
    """
    token = account_context.set(account_id)
    try:
        ssm.reset()

        # Put initial value
        status, _h, body = ssm._put_parameter({
            "Name": param_name,
            "Value": value1,
            "Type": "String",
        })
        assert status == 200, f"PutParameter (initial) failed: {body}"

        # Overwrite with second value
        status, _h, body = ssm._put_parameter({
            "Name": param_name,
            "Value": value2,
            "Type": "String",
            "Overwrite": True,
        })
        assert status == 200, f"PutParameter (overwrite) failed: {body}"
        put_resp = _parse_json(body)
        assert put_resp["Version"] == 2

        # Get parameter — should return value2
        status, _h, body = ssm._get_parameter({
            "Name": param_name,
        })
        assert status == 200, f"GetParameter failed: {body}"
        get_resp = _parse_json(body)

        param = get_resp["Parameter"]
        assert param["Value"] == value2, (
            f"Expected overwritten value {value2!r}, got {param['Value']!r}"
        )
        assert param["Version"] == 2
    finally:
        ssm.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 36: SSM Parameter Deletion
# Feature: testing-coverage-gaps, Property 36: SSM Parameter Deletion
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    param_name=PARAM_NAME,
    param_value=PARAM_VALUE,
)
def test_delete_parameter_then_get_returns_not_found(account_id, param_name, param_value):
    """After deletion, get returns ParameterNotFound.

    Validates: Requirements 13.3
    """
    token = account_context.set(account_id)
    try:
        ssm.reset()

        # Put parameter
        status, _h, body = ssm._put_parameter({
            "Name": param_name,
            "Value": param_value,
            "Type": "String",
        })
        assert status == 200, f"PutParameter failed: {body}"

        # Delete parameter
        status, _h, body = ssm._delete_parameter({
            "Name": param_name,
        })
        assert status == 200, f"DeleteParameter failed: {body}"

        # Get parameter — should fail with ParameterNotFound
        status, _h, body = ssm._get_parameter({
            "Name": param_name,
        })
        assert status == 400, f"Expected 400 after deletion, got {status}"
        err_resp = _parse_json(body)
        assert "ParameterNotFound" in err_resp.get("__type", ""), (
            f"Expected ParameterNotFound, got {err_resp}"
        )
    finally:
        ssm.reset()
        account_context.reset(token)
