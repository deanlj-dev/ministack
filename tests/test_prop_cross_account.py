"""
Property-based tests for cross-account AssumeRole.

These tests use Hypothesis to verify universal correctness properties
for cross-account STS AssumeRole, trust policy evaluation, and
credential round-trip resolution.
"""

import asyncio
import json
import re
from urllib.parse import urlencode

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from ministack.core.account_context import account_context, resolve_account_id
from ministack.services.iam_sts import _check_trust_policy, _roles, handle_sts_request, reset, set_session_store


def _run_async(coro):
    """Run an async coroutine synchronously, creating a new event loop if needed."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_closed():
            raise RuntimeError
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    return loop.run_until_complete(coro)

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)
ROLE_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9_+=,.@-]{0,62}", fullmatch=True)
SESSION_NAME = st.from_regex(r"[a-zA-Z0-9_=,.@-]{2,64}", fullmatch=True)


def _make_trust_policy(allowed_accounts: list[str]) -> str:
    """Build a trust policy JSON string that allows the given accounts."""
    principals = [f"arn:aws:iam::{a}:root" for a in allowed_accounts]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": principals if len(principals) > 1 else principals[0]},
            "Action": "sts:AssumeRole",
        }],
    })


def _make_deny_policy(denied_accounts: list[str]) -> str:
    """Build a trust policy that only has Deny statements (no Allow)."""
    principals = [f"arn:aws:iam::{a}:root" for a in denied_accounts]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny",
            "Principal": {"AWS": principals if len(principals) > 1 else principals[0]},
            "Action": "sts:AssumeRole",
        }],
    })


# ---------------------------------------------------------------------------
# Property 5: Cross-Account AssumeRole Credential Round-Trip
# Feature: multi-account-simulation, Property 5: Cross-Account AssumeRole Credential Round-Trip
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    caller_account=VALID_ACCOUNT_ID,
    target_account=VALID_ACCOUNT_ID,
    role_name=ROLE_NAME,
    session_name=SESSION_NAME,
)
# Feature: multi-account-simulation, Property 5: Cross-Account AssumeRole Credential Round-Trip
def test_assume_role_token_resolves_to_target_account(
    caller_account, target_account, role_name, session_name
):
    """Token from cross-account AssumeRole resolves to the target account.

    For any two accounts A and B where B has a role with a trust policy
    permitting A, when A calls AssumeRole for B's role, the returned session
    token SHALL cause subsequent requests to resolve to account B.
    """
    # **Validates: Requirements 2.2, 5.2, 5.3**
    assume(caller_account != target_account)

    # Reset state
    reset()
    session_store: dict[str, str] = {}
    set_session_store(session_store)

    # Create a role in the target account with a trust policy allowing the caller
    trust_policy = _make_trust_policy([caller_account])
    token = account_context.set(target_account)
    try:
        _roles[role_name] = {
            "RoleName": role_name,
            "Arn": f"arn:aws:iam::{target_account}:role/{role_name}",
            "RoleId": "AROATEST12345678901",
            "AssumeRolePolicyDocument": trust_policy,
            "AttachedPolicies": [],
            "InlinePolicies": {},
            "Tags": [],
        }
    finally:
        account_context.reset(token)

    # Call AssumeRole from the caller account
    role_arn = f"arn:aws:iam::{target_account}:role/{role_name}"
    token = account_context.set(caller_account)
    try:
        status, _, body = _run_async(
            handle_sts_request(
                "POST", "/", {}, 
                urlencode({"Action": "AssumeRole", "RoleArn": role_arn, "RoleSessionName": session_name}).encode(),
                {},
            )
        )
    finally:
        account_context.reset(token)

    assert status == 200, f"AssumeRole failed: {body}"

    # Extract the session token from the XML response
    body_str = body.decode() if isinstance(body, bytes) else body
    session_token_match = re.search(r"<SessionToken>(.+?)</SessionToken>", body_str)
    assert session_token_match, f"No SessionToken in response: {body_str}"
    session_token = session_token_match.group(1)

    # The session token should resolve to the target account
    headers = {"x-amz-security-token": session_token}
    resolved = resolve_account_id(headers, session_store)
    assert resolved == target_account, (
        f"Expected token to resolve to {target_account}, got {resolved}"
    )


# ---------------------------------------------------------------------------
# Property 6: Trust Policy Evaluation Determines AssumeRole Outcome
# Feature: multi-account-simulation, Property 6: Trust Policy Evaluation Determines AssumeRole Outcome
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    caller_account=VALID_ACCOUNT_ID,
    target_account=VALID_ACCOUNT_ID,
    allowed_account=VALID_ACCOUNT_ID,
    role_name=ROLE_NAME,
    session_name=SESSION_NAME,
)
# Feature: multi-account-simulation, Property 6: Trust Policy Evaluation Determines AssumeRole Outcome
def test_assume_role_succeeds_iff_trust_policy_permits(
    caller_account, target_account, allowed_account, role_name, session_name
):
    """AssumeRole succeeds iff the trust policy permits the caller account.

    For any two accounts A and B and a role in B, AssumeRole called from A
    SHALL succeed if and only if B's role trust policy contains a Principal
    statement that permits account A.
    """
    # **Validates: Requirements 5.1, 5.4**
    assume(caller_account != target_account)

    # Reset state
    reset()
    session_store: dict[str, str] = {}
    set_session_store(session_store)

    # Create a role in the target account with a trust policy allowing `allowed_account`
    trust_policy = _make_trust_policy([allowed_account])
    token = account_context.set(target_account)
    try:
        _roles[role_name] = {
            "RoleName": role_name,
            "Arn": f"arn:aws:iam::{target_account}:role/{role_name}",
            "RoleId": "AROATEST12345678901",
            "AssumeRolePolicyDocument": trust_policy,
            "AttachedPolicies": [],
            "InlinePolicies": {},
            "Tags": [],
        }
    finally:
        account_context.reset(token)

    # Call AssumeRole from the caller account
    role_arn = f"arn:aws:iam::{target_account}:role/{role_name}"
    token = account_context.set(caller_account)
    try:
        status, _, body = _run_async(
            handle_sts_request(
                "POST", "/", {},
                urlencode({"Action": "AssumeRole", "RoleArn": role_arn, "RoleSessionName": session_name}).encode(),
                {},
            )
        )
    finally:
        account_context.reset(token)

    caller_is_permitted = (caller_account == allowed_account)

    if caller_is_permitted:
        assert status == 200, f"Expected 200 for permitted caller, got {status}: {body}"
    else:
        assert status == 403, f"Expected 403 for unpermitted caller, got {status}: {body}"
        body_str = body.decode() if isinstance(body, bytes) else body
        assert "AccessDenied" in body_str


@settings(max_examples=100)
@given(
    caller_account=VALID_ACCOUNT_ID,
    target_account=VALID_ACCOUNT_ID,
    role_name=ROLE_NAME,
    session_name=SESSION_NAME,
)
# Feature: multi-account-simulation, Property 6: Trust Policy Evaluation Determines AssumeRole Outcome
def test_assume_role_denied_with_deny_only_policy(
    caller_account, target_account, role_name, session_name
):
    """AssumeRole is denied when the trust policy has no Allow statement for the caller."""
    # **Validates: Requirements 5.1, 5.4**
    assume(caller_account != target_account)

    # Reset state
    reset()
    session_store: dict[str, str] = {}
    set_session_store(session_store)

    # Create a role with a Deny-only trust policy (no Allow)
    trust_policy = _make_deny_policy([caller_account])
    token = account_context.set(target_account)
    try:
        _roles[role_name] = {
            "RoleName": role_name,
            "Arn": f"arn:aws:iam::{target_account}:role/{role_name}",
            "RoleId": "AROATEST12345678901",
            "AssumeRolePolicyDocument": trust_policy,
            "AttachedPolicies": [],
            "InlinePolicies": {},
            "Tags": [],
        }
    finally:
        account_context.reset(token)

    role_arn = f"arn:aws:iam::{target_account}:role/{role_name}"
    token = account_context.set(caller_account)
    try:
        status, _, body = _run_async(
            handle_sts_request(
                "POST", "/", {},
                urlencode({"Action": "AssumeRole", "RoleArn": role_arn, "RoleSessionName": session_name}).encode(),
                {},
            )
        )
    finally:
        account_context.reset(token)

    assert status == 403, f"Expected 403 for deny-only policy, got {status}"
    body_str = body.decode() if isinstance(body, bytes) else body
    assert "AccessDenied" in body_str


@settings(max_examples=100)
@given(
    caller_account=VALID_ACCOUNT_ID,
    target_account=VALID_ACCOUNT_ID,
    role_name=ROLE_NAME,
)
# Feature: multi-account-simulation, Property 6: Trust Policy Evaluation Determines AssumeRole Outcome
def test_wildcard_trust_policy_permits_any_caller(
    caller_account, target_account, role_name
):
    """A trust policy with Principal '*' permits any caller account."""
    # **Validates: Requirements 5.1, 5.4**
    assume(caller_account != target_account)

    wildcard_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sts:AssumeRole",
        }],
    })

    assert _check_trust_policy(wildcard_policy, caller_account) is True


@settings(max_examples=100)
@given(
    caller_account=VALID_ACCOUNT_ID,
    target_account=VALID_ACCOUNT_ID,
)
# Feature: multi-account-simulation, Property 6: Trust Policy Evaluation Determines AssumeRole Outcome
def test_check_trust_policy_matches_arn_format(caller_account, target_account):
    """_check_trust_policy accepts both raw account ID and arn:aws:iam::{id}:root format."""
    # **Validates: Requirements 5.1, 5.4**
    assume(caller_account != target_account)

    # Policy using ARN format
    policy_arn = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{caller_account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    assert _check_trust_policy(policy_arn, caller_account) is True
    assert _check_trust_policy(policy_arn, target_account) is False

    # Policy using raw account ID
    policy_raw = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": caller_account},
            "Action": "sts:AssumeRole",
        }],
    })
    assert _check_trust_policy(policy_raw, caller_account) is True
    assert _check_trust_policy(policy_raw, target_account) is False


# ---------------------------------------------------------------------------
# Property 7: AssumeRole Response Contains Target Account
# Feature: multi-account-simulation, Property 7: AssumeRole Response Contains Target Account
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    caller_account=VALID_ACCOUNT_ID,
    target_account=VALID_ACCOUNT_ID,
    role_name=ROLE_NAME,
    session_name=SESSION_NAME,
)
# Feature: multi-account-simulation, Property 7: AssumeRole Response Contains Target Account
def test_assume_role_response_contains_target_account(
    caller_account, target_account, role_name, session_name
):
    """Successful cross-account AssumeRole response ARN contains the target account ID.

    For any successful cross-account AssumeRole from account A to a role in
    account B, the response SHALL include an AssumedRoleUser.Arn containing
    account B's ID, and Credentials with AccessKeyId, SecretAccessKey, and
    SessionToken.
    """
    # **Validates: Requirements 5.5**
    assume(caller_account != target_account)

    # Reset state
    reset()
    session_store: dict[str, str] = {}
    set_session_store(session_store)

    # Create a role in the target account with a trust policy allowing the caller
    trust_policy = _make_trust_policy([caller_account])
    token = account_context.set(target_account)
    try:
        _roles[role_name] = {
            "RoleName": role_name,
            "Arn": f"arn:aws:iam::{target_account}:role/{role_name}",
            "RoleId": "AROATEST12345678901",
            "AssumeRolePolicyDocument": trust_policy,
            "AttachedPolicies": [],
            "InlinePolicies": {},
            "Tags": [],
        }
    finally:
        account_context.reset(token)

    # Call AssumeRole from the caller account
    role_arn = f"arn:aws:iam::{target_account}:role/{role_name}"
    token = account_context.set(caller_account)
    try:
        status, _, body = _run_async(
            handle_sts_request(
                "POST", "/", {},
                urlencode({"Action": "AssumeRole", "RoleArn": role_arn, "RoleSessionName": session_name}).encode(),
                {},
            )
        )
    finally:
        account_context.reset(token)

    assert status == 200, f"AssumeRole failed: {body}"

    body_str = body.decode() if isinstance(body, bytes) else body

    # AssumedRoleUser.Arn must contain the target account ID
    arn_match = re.search(r"<Arn>(arn:aws:sts::\d{12}:assumed-role/[^<]+)</Arn>", body_str)
    assert arn_match, f"No AssumedRoleUser Arn in response: {body_str}"
    assumed_arn = arn_match.group(1)
    assert f"::{target_account}:" in assumed_arn, (
        f"Expected target account {target_account} in ARN, got: {assumed_arn}"
    )

    # Credentials must contain all three fields
    assert re.search(r"<AccessKeyId>.+</AccessKeyId>", body_str), "Missing AccessKeyId"
    assert re.search(r"<SecretAccessKey>.+</SecretAccessKey>", body_str), "Missing SecretAccessKey"
    assert re.search(r"<SessionToken>.+</SessionToken>", body_str), "Missing SessionToken"

    # The ARN should include the role name and session name
    expected_arn = f"arn:aws:sts::{target_account}:assumed-role/{role_name}/{session_name}"
    assert assumed_arn == expected_arn, (
        f"Expected ARN '{expected_arn}', got '{assumed_arn}'"
    )
