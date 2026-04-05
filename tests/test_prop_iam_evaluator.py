"""
Property-based tests for the IAM policy evaluator.

These tests use Hypothesis to verify universal correctness properties
for IAM enforcement, cross-account denial, resource-based policy grants,
and AccessDenied error formatting.
"""

import os

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from ministack.core.iam_evaluator import (
    AccessDeniedError,
    evaluate_request,
)

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)
SERVICE_NAME = st.sampled_from(["s3", "sqs", "dynamodb", "lambda", "sns", "iam", "kms", "logs", "ssm", "kinesis"])
ACTION_NAME = st.sampled_from([
    "CreateQueue", "SendMessage", "PutObject", "GetObject", "PutItem",
    "GetItem", "CreateFunction", "Invoke", "Publish", "CreateTopic",
    "CreateKey", "Encrypt", "PutParameter", "GetParameter",
])
RESOURCE_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9-]{2,30}", fullmatch=True)
REGION = st.sampled_from(["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"])


@st.composite
def aws_action(draw):
    """Generate an AWS action string like 'sqs:CreateQueue'."""
    svc = draw(SERVICE_NAME)
    act = draw(ACTION_NAME)
    return f"{svc}:{act}"


@st.composite
def resource_arn(draw):
    """Generate a plausible AWS resource ARN."""
    svc = draw(SERVICE_NAME)
    region = draw(REGION)
    account = draw(VALID_ACCOUNT_ID)
    name = draw(RESOURCE_NAME)
    return f"arn:aws:{svc}:{region}:{account}:{name}"


def _disable_enforcement():
    os.environ.pop("MINISTACK_ENFORCE_IAM", None)


def _enable_enforcement():
    os.environ["MINISTACK_ENFORCE_IAM"] = "1"


# ---------------------------------------------------------------------------
# Property 8: IAM Enforcement Disabled Allows All
# Feature: multi-account-simulation, Property 8: IAM Enforcement Disabled Allows All
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 8: IAM Enforcement Disabled Allows All
def test_enforcement_disabled_allows_all(caller, resource_owner, action, arn):
    """When MINISTACK_ENFORCE_IAM is not set or '0', all requests are allowed.

    For any combination of caller account, resource account, action, and
    resource ARN, the IAM evaluator SHALL return True (allow).
    """
    # **Validates: Requirements 6.3, 8.4**
    _disable_enforcement()
    try:
        assert evaluate_request(caller, resource_owner, action, arn) is True

        os.environ["MINISTACK_ENFORCE_IAM"] = "0"
        assert evaluate_request(caller, resource_owner, action, arn) is True
    finally:
        _disable_enforcement()


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 8: IAM Enforcement Disabled Allows All
def test_enforcement_disabled_allows_cross_account(caller, resource_owner, action, arn):
    """Even cross-account requests are allowed when enforcement is disabled."""
    # **Validates: Requirements 6.3, 8.4**
    assume(caller != resource_owner)
    _disable_enforcement()
    try:
        assert evaluate_request(caller, resource_owner, action, arn) is True
    finally:
        _disable_enforcement()


# ---------------------------------------------------------------------------
# Property 9: IAM Enforcement Denies Cross-Account Without Policy
# Feature: multi-account-simulation, Property 9: IAM Enforcement Denies Cross-Account Without Policy
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 9: IAM Enforcement Denies Cross-Account Without Policy
def test_cross_account_denied_without_policy(caller, resource_owner, action, arn):
    """Cross-account requests are denied when enforcement is enabled and no policy exists.

    For any two distinct accounts A and B, when IAM enforcement is enabled
    and no cross-account policy exists, a request from A targeting a resource
    in B SHALL be denied.
    """
    # **Validates: Requirements 6.1**
    assume(caller != resource_owner)
    _enable_enforcement()
    try:
        with pytest.raises(AccessDeniedError):
            evaluate_request(caller, resource_owner, action, arn)
    finally:
        _disable_enforcement()


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 9: IAM Enforcement Denies Cross-Account Without Policy
def test_cross_account_denied_with_empty_policy(caller, resource_owner, action, arn):
    """Cross-account denied even with an empty resource policy."""
    # **Validates: Requirements 6.1**
    assume(caller != resource_owner)
    _enable_enforcement()
    try:
        empty_policy = {"Version": "2012-10-17", "Statement": []}
        with pytest.raises(AccessDeniedError):
            evaluate_request(caller, resource_owner, action, arn, resource_policy=empty_policy)
    finally:
        _disable_enforcement()


@settings(max_examples=100)
@given(
    account=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 9: IAM Enforcement Denies Cross-Account Without Policy
def test_same_account_allowed_with_enforcement(account, action, arn):
    """Same-account requests are always allowed even with enforcement enabled."""
    # **Validates: Requirements 6.1 (inverse — same-account is not cross-account)**
    _enable_enforcement()
    try:
        assert evaluate_request(account, account, action, arn) is True
    finally:
        _disable_enforcement()


# ---------------------------------------------------------------------------
# Property 10: Resource-Based Policy Grants Cross-Account Access
# Feature: multi-account-simulation, Property 10: Resource-Based Policy Grants Cross-Account Access
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 10: Resource-Based Policy Grants Cross-Account Access
def test_resource_policy_grants_cross_account(caller, resource_owner, action, arn):
    """A resource-based policy granting access to the caller's account allows the request.

    For any resource in account B with a resource-based policy that grants
    access to account A's principal, the IAM evaluator SHALL allow account A's
    request to that resource.
    """
    # **Validates: Requirements 6.2**
    assume(caller != resource_owner)
    _enable_enforcement()
    try:
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{caller}:root"},
                "Action": action,
                "Resource": arn,
            }],
        }
        assert evaluate_request(caller, resource_owner, action, arn, resource_policy=policy) is True
    finally:
        _disable_enforcement()


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 10: Resource-Based Policy Grants Cross-Account Access
def test_wildcard_principal_grants_cross_account(caller, resource_owner, action, arn):
    """A resource policy with Principal '*' grants access to any account."""
    # **Validates: Requirements 6.2**
    assume(caller != resource_owner)
    _enable_enforcement()
    try:
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "*",
                "Resource": "*",
            }],
        }
        assert evaluate_request(caller, resource_owner, action, arn, resource_policy=policy) is True
    finally:
        _disable_enforcement()


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    other_account=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 10: Resource-Based Policy Grants Cross-Account Access
def test_resource_policy_for_wrong_account_denies(caller, resource_owner, other_account, action, arn):
    """A resource policy granting access to a different account does not help the caller."""
    # **Validates: Requirements 6.2**
    assume(caller != resource_owner)
    assume(caller != other_account)
    _enable_enforcement()
    try:
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{other_account}:root"},
                "Action": action,
                "Resource": arn,
            }],
        }
        with pytest.raises(AccessDeniedError):
            evaluate_request(caller, resource_owner, action, arn, resource_policy=policy)
    finally:
        _disable_enforcement()


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 10: Resource-Based Policy Grants Cross-Account Access
def test_resource_policy_with_raw_account_id(caller, resource_owner, action, arn):
    """A resource policy using raw account ID (not ARN) as Principal also works."""
    # **Validates: Requirements 6.2**
    assume(caller != resource_owner)
    _enable_enforcement()
    try:
        policy = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": caller},
                "Action": action,
                "Resource": arn,
            }],
        }
        assert evaluate_request(caller, resource_owner, action, arn, resource_policy=policy) is True
    finally:
        _disable_enforcement()


# ---------------------------------------------------------------------------
# Property 11: AccessDenied Error Contains Action and Resource
# Feature: multi-account-simulation, Property 11: AccessDenied Error Contains Action and Resource
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 11: AccessDenied Error Contains Action and Resource
def test_access_denied_contains_action_and_resource(caller, resource_owner, action, arn):
    """AccessDenied error message contains the denied action and resource ARN.

    For any request denied by the IAM evaluator, the error response SHALL
    contain the denied action string and the target resource ARN in the
    error message.
    """
    # **Validates: Requirements 6.5**
    assume(caller != resource_owner)
    _enable_enforcement()
    try:
        with pytest.raises(AccessDeniedError) as exc_info:
            evaluate_request(caller, resource_owner, action, arn)

        error_msg = str(exc_info.value)
        assert action in error_msg, f"Action '{action}' not found in error: {error_msg}"
        assert arn in error_msg, f"ARN '{arn}' not found in error: {error_msg}"
    finally:
        _disable_enforcement()


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 11: AccessDenied Error Contains Action and Resource
def test_access_denied_contains_caller_arn(caller, resource_owner, action, arn):
    """AccessDenied error message contains the caller's ARN."""
    # **Validates: Requirements 6.5**
    assume(caller != resource_owner)
    _enable_enforcement()
    try:
        with pytest.raises(AccessDeniedError) as exc_info:
            evaluate_request(caller, resource_owner, action, arn)

        error_msg = str(exc_info.value)
        caller_arn = f"arn:aws:iam::{caller}:root"
        assert caller_arn in error_msg, f"Caller ARN '{caller_arn}' not found in error: {error_msg}"
    finally:
        _disable_enforcement()


@settings(max_examples=100)
@given(
    caller=VALID_ACCOUNT_ID,
    resource_owner=VALID_ACCOUNT_ID,
    action=aws_action(),
    arn=resource_arn(),
)
# Feature: multi-account-simulation, Property 11: AccessDenied Error Contains Action and Resource
def test_access_denied_error_attributes(caller, resource_owner, action, arn):
    """AccessDeniedError exposes action and resource_arn as attributes."""
    # **Validates: Requirements 6.5**
    assume(caller != resource_owner)
    _enable_enforcement()
    try:
        with pytest.raises(AccessDeniedError) as exc_info:
            evaluate_request(caller, resource_owner, action, arn)

        err = exc_info.value
        assert err.action == action
        assert err.resource_arn == arn
        assert err.caller_arn == f"arn:aws:iam::{caller}:root"
    finally:
        _disable_enforcement()
