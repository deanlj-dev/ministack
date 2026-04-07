"""
Property-based tests for IAM role and policy invariants.

Verifies role create-get round-trip, policy containment after creation,
role deletion semantics, and attached policy listing by calling internal
IAM module functions directly (no running server needed).

# Feature: testing-coverage-gaps, Properties 18-21: IAM Role and Policy Invariants
"""

import json
import xml.etree.ElementTree as ET

from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.services import iam_sts

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)

# IAM role/policy names: alphanumeric + +=,.@_- , 1-64 chars, must start with letter
ROLE_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9+=,.@_-]{2,30}", fullmatch=True)
POLICY_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9+=,.@_-]{2,30}", fullmatch=True)

# Minimal trust policy document (valid JSON)
TRUST_POLICY = st.just(json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
}))

# Minimal policy document
POLICY_DOC = st.just(json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_xml(body_bytes):
    """Parse XML response body, stripping namespaces for easier querying."""
    text = body_bytes.decode("utf-8")
    # Strip namespace prefixes for simpler XPath
    text = text.replace('xmlns="https://iam.amazonaws.com/doc/2010-05-08/"', '')
    return ET.fromstring(text)


# ---------------------------------------------------------------------------
# Property 18: IAM Role Create-Get Round-Trip and ARN Validity
# Feature: testing-coverage-gaps, Property 18: IAM Role Create-Get Round-Trip
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    role_name=ROLE_NAME,
    trust_policy=TRUST_POLICY,
)
def test_create_role_then_get_returns_same_name_and_valid_arn(account_id, role_name, trust_policy):
    """For any valid role name, create then get returns same name and ARN containing account ID.

    Validates: Requirements 8.1
    """
    token = account_context.set(account_id)
    try:
        iam_sts.reset()

        # Create role
        status, _headers, body = iam_sts._create_role({
            "RoleName": role_name,
            "AssumeRolePolicyDocument": trust_policy,
        })
        assert status == 200, f"CreateRole failed with status {status}"

        # Get role
        status, _headers, body = iam_sts._get_role({"RoleName": role_name})
        assert status == 200, f"GetRole failed with status {status}"

        root = _parse_xml(body)
        result_name = root.findtext(".//RoleName")
        result_arn = root.findtext(".//Arn")

        assert result_name == role_name, f"Role name mismatch: {result_name!r} != {role_name!r}"
        assert account_id in result_arn, f"Account ID {account_id} not in ARN {result_arn}"
        assert result_arn.startswith("arn:aws:iam::"), f"ARN has wrong prefix: {result_arn}"
        assert role_name in result_arn, f"Role name not in ARN: {result_arn}"
    finally:
        iam_sts.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 19: IAM Policy Containment After Creation
# Feature: testing-coverage-gaps, Property 19: IAM Policy Containment
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    policy_name=POLICY_NAME,
    policy_doc=POLICY_DOC,
)
def test_create_policy_then_list_includes_it(account_id, policy_name, policy_doc):
    """Create a policy then list policies includes it.

    Validates: Requirements 8.2
    """
    token = account_context.set(account_id)
    try:
        iam_sts.reset()

        # Create policy
        status, _headers, body = iam_sts._create_policy({
            "PolicyName": policy_name,
            "PolicyDocument": policy_doc,
        })
        assert status == 200, f"CreatePolicy failed with status {status}"

        # Extract created policy ARN
        root = _parse_xml(body)
        created_arn = root.findtext(".//Arn")
        assert created_arn is not None, "No ARN in CreatePolicy response"

        # List policies
        status, _headers, body = iam_sts._list_policies({})
        assert status == 200, f"ListPolicies failed with status {status}"

        root = _parse_xml(body)
        listed_arns = [el.text for el in root.findall(".//Arn")]

        assert created_arn in listed_arns, \
            f"Created policy ARN {created_arn} not found in listed policies: {listed_arns}"
    finally:
        iam_sts.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 20: IAM Role Deletion
# Feature: testing-coverage-gaps, Property 20: IAM Role Deletion
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    role_name=ROLE_NAME,
    trust_policy=TRUST_POLICY,
)
def test_delete_role_then_get_returns_no_such_entity(account_id, role_name, trust_policy):
    """After deletion, get returns NoSuchEntity.

    Validates: Requirements 8.3
    """
    token = account_context.set(account_id)
    try:
        iam_sts.reset()

        # Create role
        status, _headers, _body = iam_sts._create_role({
            "RoleName": role_name,
            "AssumeRolePolicyDocument": trust_policy,
        })
        assert status == 200

        # Delete role
        status, _headers, _body = iam_sts._delete_role({"RoleName": role_name})
        assert status == 200, f"DeleteRole failed with status {status}"

        # Get role — should return 404 NoSuchEntity
        status, _headers, body = iam_sts._get_role({"RoleName": role_name})
        assert status == 404, f"Expected 404 after deletion, got {status}"

        root = _parse_xml(body)
        error_code = root.findtext(".//Code")
        assert error_code == "NoSuchEntity", f"Expected NoSuchEntity, got {error_code}"
    finally:
        iam_sts.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 21: IAM Attached Policy Listing
# Feature: testing-coverage-gaps, Property 21: IAM Attached Policy Listing
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    role_name=ROLE_NAME,
    trust_policy=TRUST_POLICY,
    policy_names=st.lists(
        POLICY_NAME,
        min_size=1,
        max_size=5,
        unique=True,
    ),
    policy_doc=POLICY_DOC,
)
def test_attached_policies_lists_all_attached_arns(account_id, role_name, trust_policy, policy_names, policy_doc):
    """For a role with N attached policies, listing returns all N ARNs.

    Validates: Requirements 8.4
    """
    # Ensure role_name doesn't collide with any policy name (unlikely but safe)
    token = account_context.set(account_id)
    try:
        iam_sts.reset()

        # Create role
        status, _headers, _body = iam_sts._create_role({
            "RoleName": role_name,
            "AssumeRolePolicyDocument": trust_policy,
        })
        assert status == 200

        # Create policies and attach them
        created_arns = []
        for pname in policy_names:
            status, _headers, body = iam_sts._create_policy({
                "PolicyName": pname,
                "PolicyDocument": policy_doc,
            })
            assert status == 200, f"CreatePolicy({pname}) failed with status {status}"
            root = _parse_xml(body)
            arn = root.findtext(".//Arn")
            created_arns.append(arn)

            # Attach to role
            status, _headers, _body = iam_sts._attach_role_policy({
                "RoleName": role_name,
                "PolicyArn": arn,
            })
            assert status == 200, f"AttachRolePolicy({arn}) failed with status {status}"

        # List attached policies
        status, _headers, body = iam_sts._list_attached_role_policies({
            "RoleName": role_name,
        })
        assert status == 200, f"ListAttachedRolePolicies failed with status {status}"

        root = _parse_xml(body)
        listed_arns = [el.text for el in root.findall(".//PolicyArn")]

        for arn in created_arns:
            assert arn in listed_arns, \
                f"Attached policy ARN {arn} not found in listing: {listed_arns}"

        assert len(listed_arns) == len(created_arns), \
            f"Expected {len(created_arns)} attached policies, got {len(listed_arns)}"
    finally:
        iam_sts.reset()
        account_context.reset(token)
