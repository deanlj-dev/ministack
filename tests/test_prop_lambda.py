"""
Property-based tests for Lambda function lifecycle invariants.

Verifies create-get round-trip, deletion semantics, and list containment
by calling internal Lambda module functions directly (no running server needed).

# Feature: testing-coverage-gaps, Properties 25-27: Lambda Function Lifecycle Invariants
"""

import json

from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.services import lambda_svc

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)

# Lambda function names: letter followed by alphanumeric/hyphens/underscores, 1-64 chars
FUNCTION_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9_-]{2,30}", fullmatch=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _minimal_create_data(name: str) -> dict:
    """Build the minimal data dict needed to create a Lambda function."""
    return {
        "FunctionName": name,
        "Runtime": "python3.9",
        "Role": "arn:aws:iam::123456789012:role/test-role",
        "Handler": "index.handler",
        "Code": {},
    }


# ---------------------------------------------------------------------------
# Property 25: Lambda Function Create-Get Round-Trip
# Feature: testing-coverage-gaps, Property 25: Lambda Function Create-Get Round-Trip
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    func_name=FUNCTION_NAME,
)
def test_create_get_round_trip(account_id, func_name):
    """Creating a function then getting it returns same name and ARN with account ID.

    Validates: Requirements 10.1, 10.2
    """
    token = account_context.set(account_id)
    try:
        lambda_svc.reset()

        # Create
        status, _h, body = lambda_svc._create_function(_minimal_create_data(func_name))
        assert status == 201, f"CreateFunction failed: {status} {body}"
        create_config = json.loads(body)

        # Get
        status, _h, body = lambda_svc._get_function(func_name)
        assert status == 200, f"GetFunction failed: {status} {body}"
        get_result = json.loads(body)
        get_config = get_result["Configuration"]

        # Round-trip: name matches
        assert get_config["FunctionName"] == func_name
        assert create_config["FunctionName"] == func_name

        # ARN contains account ID and function name
        arn = get_config["FunctionArn"]
        assert account_id in arn, f"Account ID {account_id} not in ARN {arn}"
        assert func_name in arn, f"Function name {func_name} not in ARN {arn}"
        assert arn.startswith("arn:aws:lambda:"), f"ARN has wrong prefix: {arn}"

        # ARN from create matches ARN from get
        assert create_config["FunctionArn"] == arn
    finally:
        lambda_svc.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 26: Lambda Function Deletion
# Feature: testing-coverage-gaps, Property 26: Lambda Function Deletion
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    func_name=FUNCTION_NAME,
)
def test_delete_function_then_get_returns_not_found(account_id, func_name):
    """After deletion, get returns ResourceNotFoundException.

    Validates: Requirements 10.3
    """
    token = account_context.set(account_id)
    try:
        lambda_svc.reset()

        # Create
        status, _h, _body = lambda_svc._create_function(_minimal_create_data(func_name))
        assert status == 201

        # Delete
        status, _h, _body = lambda_svc._delete_function(func_name, {})
        assert status == 204, f"DeleteFunction failed: {status}"

        # Get should return 404
        status, _h, body = lambda_svc._get_function(func_name)
        assert status == 404, f"Expected 404 after deletion, got {status}"
        error = json.loads(body)
        assert "ResourceNotFoundException" in error.get("__type", ""), \
            f"Expected ResourceNotFoundException, got {error}"
    finally:
        lambda_svc.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 27: Lambda Function List Containment
# Feature: testing-coverage-gaps, Property 27: Lambda Function List Containment
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    func_names=st.lists(
        FUNCTION_NAME,
        min_size=1,
        max_size=5,
        unique=True,
    ),
)
def test_list_functions_includes_all_created(account_id, func_names):
    """For N created functions, listing includes all N.

    Validates: Requirements 10.4
    """
    token = account_context.set(account_id)
    try:
        lambda_svc.reset()

        # Create N functions
        for name in func_names:
            status, _h, _body = lambda_svc._create_function(_minimal_create_data(name))
            assert status == 201, f"CreateFunction({name}) failed: {status}"

        # List all functions
        status, _h, body = lambda_svc._list_functions({})
        assert status == 200
        result = json.loads(body)
        listed_names = [f["FunctionName"] for f in result["Functions"]]

        for name in func_names:
            assert name in listed_names, \
                f"Function {name} not in listing: {listed_names}"

        assert len(listed_names) == len(func_names), \
            f"Expected {len(func_names)} functions, got {len(listed_names)}"
    finally:
        lambda_svc.reset()
        account_context.reset(token)
