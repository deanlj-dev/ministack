"""
IAM Policy Evaluator — account-boundary enforcement.

When MINISTACK_ENFORCE_IAM=1, this module evaluates whether a request
should be allowed based on caller/resource account boundaries and
resource-based policies.

When disabled (default), all requests are allowed for backward compatibility.
"""

import json
import logging
import os

logger = logging.getLogger("ministack")


class AccessDeniedError(Exception):
    """Raised when IAM evaluation denies a request."""

    def __init__(self, action: str, resource_arn: str, caller_arn: str = ""):
        self.action = action
        self.resource_arn = resource_arn
        self.caller_arn = caller_arn
        msg = (
            f"User: {caller_arn} is not authorized to perform: "
            f"{action} on resource: {resource_arn}"
        ) if caller_arn else (
            f"User is not authorized to perform: {action} on resource: {resource_arn}"
        )
        super().__init__(msg)


def is_enforcement_enabled() -> bool:
    """Return True when IAM policy enforcement is active."""
    return os.environ.get("MINISTACK_ENFORCE_IAM", "0") == "1"


def evaluate_request(
    caller_account: str,
    resource_account: str,
    action: str,
    resource_arn: str,
    resource_policy: dict | None = None,
) -> bool:
    """Evaluate whether a request should be allowed.

    Returns True if allowed, raises AccessDeniedError if denied.

    Rules:
      1. If enforcement is disabled → allow.
      2. Same-account request → allow.
      3. Cross-account with matching resource-based policy → allow.
      4. Cross-account without matching policy → deny.

    Args:
        caller_account: 12-digit account ID of the requester.
        resource_account: 12-digit account ID that owns the resource.
        action: AWS action string (e.g. "sqs:CreateQueue").
        resource_arn: ARN of the target resource.
        resource_policy: Optional parsed resource-based policy dict.

    Returns:
        True if the request is allowed.

    Raises:
        AccessDeniedError: If the request is denied.
    """
    if not is_enforcement_enabled():
        return True

    # Same-account requests are always allowed
    if caller_account == resource_account:
        return True

    # Cross-account: check resource-based policy
    if resource_policy and _policy_allows_account(resource_policy, caller_account, action, resource_arn):
        return True

    # Denied
    caller_arn = f"arn:aws:iam::{caller_account}:root"
    raise AccessDeniedError(action=action, resource_arn=resource_arn, caller_arn=caller_arn)


def _policy_allows_account(policy: dict, account_id: str, action: str, resource_arn: str) -> bool:
    """Check if a resource-based policy grants access to the given account.

    Evaluates each Statement in the policy. A statement matches if:
      - Effect is "Allow"
      - Principal includes the account (as ARN, raw ID, or "*")
      - Action matches (or is "*")
      - Resource matches (or is "*")
    """
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        if not _principal_matches(stmt.get("Principal"), account_id):
            continue
        if not _action_matches(stmt.get("Action"), action):
            continue
        if not _resource_matches(stmt.get("Resource"), resource_arn):
            continue
        return True

    return False


def _principal_matches(principal, account_id: str) -> bool:
    """Check if a Principal field matches the given account ID."""
    if principal is None:
        return False
    if principal == "*":
        return True

    candidates = []
    if isinstance(principal, str):
        candidates = [principal]
    elif isinstance(principal, dict):
        aws_val = principal.get("AWS", [])
        if isinstance(aws_val, str):
            candidates = [aws_val]
        elif isinstance(aws_val, list):
            candidates = aws_val
    elif isinstance(principal, list):
        candidates = principal

    account_arn = f"arn:aws:iam::{account_id}:root"
    for c in candidates:
        if c == "*" or c == account_id or c == account_arn:
            return True
    return False


def _action_matches(policy_action, request_action: str) -> bool:
    """Check if the policy Action field matches the request action."""
    if policy_action is None:
        return False
    if isinstance(policy_action, str):
        actions = [policy_action]
    else:
        actions = policy_action

    for a in actions:
        if a == "*":
            return True
        # Case-insensitive match, support trailing wildcard
        if a.endswith("*"):
            if request_action.lower().startswith(a[:-1].lower()):
                return True
        elif a.lower() == request_action.lower():
            return True
    return False


def _resource_matches(policy_resource, resource_arn: str) -> bool:
    """Check if the policy Resource field matches the resource ARN."""
    if policy_resource is None:
        # No Resource constraint means it applies to all
        return True
    if isinstance(policy_resource, str):
        resources = [policy_resource]
    else:
        resources = policy_resource

    for r in resources:
        if r == "*" or r == resource_arn:
            return True
    return False
