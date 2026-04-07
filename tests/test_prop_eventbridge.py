"""
Property-based tests for EventBridge rule lifecycle invariants.

Verifies rule create-describe round-trip, target containment, and deletion
semantics by calling internal EventBridge module functions directly (no running server needed).

# Feature: testing-coverage-gaps, Properties 28-30: EventBridge Rule Lifecycle Invariants
"""

import json

from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.services import eventbridge

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)

# EventBridge rule names: letter followed by alphanumeric, dots, hyphens, underscores
RULE_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9._-]{2,30}", fullmatch=True)

# Target IDs: simple alphanumeric identifiers
TARGET_ID = st.from_regex(r"[a-zA-Z][a-zA-Z0-9-]{2,20}", fullmatch=True)

RULE_STATE = st.sampled_from(["ENABLED", "DISABLED"])


# ---------------------------------------------------------------------------
# Property 28: EventBridge Rule Create-Describe Round-Trip
# Feature: testing-coverage-gaps, Property 28: EventBridge Rule Create-Describe Round-Trip
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    rule_name=RULE_NAME,
    state=RULE_STATE,
)
def test_put_rule_then_describe_returns_same_name_and_state(account_id, rule_name, state):
    """Put a rule then describe returns same name and state.

    Validates: Requirements 11.1
    """
    token = account_context.set(account_id)
    try:
        eventbridge.reset()
        eventbridge._ensure_default_bus()

        # Put rule
        status, _h, body = eventbridge._put_rule({
            "Name": rule_name,
            "State": state,
            "EventBusName": "default",
        })
        assert status == 200, f"PutRule failed: {status} {body}"
        put_result = json.loads(body)
        rule_arn = put_result["RuleArn"]

        # Describe rule
        status, _h, body = eventbridge._describe_rule({
            "Name": rule_name,
            "EventBusName": "default",
        })
        assert status == 200, f"DescribeRule failed: {status} {body}"
        desc = json.loads(body)

        # Round-trip: name and state match
        assert desc["Name"] == rule_name
        assert desc["State"] == state

        # ARN contains account ID and rule name
        assert account_id in rule_arn, f"Account ID {account_id} not in ARN {rule_arn}"
        assert rule_name in rule_arn, f"Rule name {rule_name} not in ARN {rule_arn}"
        assert desc["Arn"] == rule_arn
    finally:
        eventbridge.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 29: EventBridge Target Containment
# Feature: testing-coverage-gaps, Property 29: EventBridge Target Containment
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    rule_name=RULE_NAME,
    target_ids=st.lists(TARGET_ID, min_size=1, max_size=5, unique=True),
)
def test_put_targets_then_list_returns_all(account_id, rule_name, target_ids):
    """For a rule with N targets, listing returns all N.

    Validates: Requirements 11.2
    """
    token = account_context.set(account_id)
    try:
        eventbridge.reset()
        eventbridge._ensure_default_bus()

        # Create rule first
        status, _h, _body = eventbridge._put_rule({
            "Name": rule_name,
            "EventBusName": "default",
        })
        assert status == 200

        # Put targets
        targets = [{"Id": tid, "Arn": f"arn:aws:lambda:us-east-1:{account_id}:function:f-{tid}"} for tid in target_ids]
        status, _h, body = eventbridge._put_targets({
            "Rule": rule_name,
            "EventBusName": "default",
            "Targets": targets,
        })
        assert status == 200, f"PutTargets failed: {status} {body}"
        result = json.loads(body)
        assert result["FailedEntryCount"] == 0

        # List targets
        status, _h, body = eventbridge._list_targets_by_rule({
            "Rule": rule_name,
            "EventBusName": "default",
        })
        assert status == 200
        listed = json.loads(body)
        listed_ids = {t["Id"] for t in listed["Targets"]}

        for tid in target_ids:
            assert tid in listed_ids, f"Target {tid} not in listing: {listed_ids}"

        assert len(listed["Targets"]) == len(target_ids), \
            f"Expected {len(target_ids)} targets, got {len(listed['Targets'])}"
    finally:
        eventbridge.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 30: EventBridge Rule Deletion
# Feature: testing-coverage-gaps, Property 30: EventBridge Rule Deletion
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    rule_name=RULE_NAME,
)
def test_delete_rule_then_describe_returns_not_found(account_id, rule_name):
    """After deletion, describe returns ResourceNotFoundException.

    Validates: Requirements 11.3
    """
    token = account_context.set(account_id)
    try:
        eventbridge.reset()
        eventbridge._ensure_default_bus()

        # Create rule
        status, _h, _body = eventbridge._put_rule({
            "Name": rule_name,
            "EventBusName": "default",
        })
        assert status == 200

        # Delete rule
        status, _h, _body = eventbridge._delete_rule({
            "Name": rule_name,
            "EventBusName": "default",
        })
        assert status == 200

        # Describe should return ResourceNotFoundException
        status, _h, body = eventbridge._describe_rule({
            "Name": rule_name,
            "EventBusName": "default",
        })
        assert status == 400, f"Expected 400 after deletion, got {status}"
        error = json.loads(body)
        assert "ResourceNotFoundException" in error.get("__type", ""), \
            f"Expected ResourceNotFoundException, got {error}"
    finally:
        eventbridge.reset()
        account_context.reset(token)
