"""
Property-based tests for SNS topic and subscription invariants.

Verifies topic creation idempotence, topic deletion semantics, and
subscription containment by calling internal SNS module functions
directly (no running server needed).

# Feature: testing-coverage-gaps, Properties 22-24: SNS Topic and Subscription Invariants
"""

import xml.etree.ElementTree as ET

from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.services import sns

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)

# SNS topic names: alphanumeric + hyphens + underscores, 1-256 chars
TOPIC_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9_-]{2,30}", fullmatch=True)

# Subscription protocols that don't require confirmation (no HTTP callback)
PROTOCOL = st.sampled_from(["sqs", "lambda", "email", "email-json", "application"])

# Fake endpoint for subscriptions
ENDPOINT = st.from_regex(r"arn:aws:[a-z]+:us-east-1:[0-9]{12}:[a-zA-Z][a-zA-Z0-9_-]{2,20}", fullmatch=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _parse_xml(body_bytes):
    """Parse XML response body, stripping namespaces for easier querying."""
    text = body_bytes.decode("utf-8")
    text = text.replace('xmlns="http://sns.amazonaws.com/doc/2010-03-31/"', '')
    return ET.fromstring(text)


# ---------------------------------------------------------------------------
# Property 22: SNS Topic Creation Idempotence
# Feature: testing-coverage-gaps, Property 22: SNS Topic Creation Idempotence
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    topic_name=TOPIC_NAME,
)
def test_create_topic_twice_returns_same_arn(account_id, topic_name):
    """Creating a topic twice returns the same ARN; ARN contains topic name and account ID.

    Validates: Requirements 9.1, 9.2
    """
    token = account_context.set(account_id)
    try:
        sns.reset()

        # First creation
        status1, _h1, body1 = sns._create_topic({"Name": topic_name})
        assert status1 == 200, f"First CreateTopic failed with status {status1}"
        arn1 = _parse_xml(body1).findtext(".//TopicArn")

        # Second creation (same name)
        status2, _h2, body2 = sns._create_topic({"Name": topic_name})
        assert status2 == 200, f"Second CreateTopic failed with status {status2}"
        arn2 = _parse_xml(body2).findtext(".//TopicArn")

        # Idempotence: same ARN both times
        assert arn1 == arn2, f"ARNs differ: {arn1!r} vs {arn2!r}"

        # ARN structure validation
        assert topic_name in arn1, f"Topic name {topic_name!r} not in ARN {arn1}"
        assert account_id in arn1, f"Account ID {account_id} not in ARN {arn1}"
        assert arn1.startswith("arn:aws:sns:"), f"ARN has wrong prefix: {arn1}"
    finally:
        sns.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 23: SNS Topic Deletion
# Feature: testing-coverage-gaps, Property 23: SNS Topic Deletion
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    topic_name=TOPIC_NAME,
)
def test_delete_topic_removes_from_store(account_id, topic_name):
    """After deletion, topic no longer exists in the store.

    Validates: Requirements 9.3
    """
    token = account_context.set(account_id)
    try:
        sns.reset()

        # Create topic
        status, _h, body = sns._create_topic({"Name": topic_name})
        assert status == 200
        arn = _parse_xml(body).findtext(".//TopicArn")

        # Delete topic
        status, _h, _body = sns._delete_topic({"TopicArn": arn})
        assert status == 200, f"DeleteTopic failed with status {status}"

        # Verify topic is gone — ListTopics should not include it
        status, _h, body = sns._list_topics({})
        assert status == 200
        root = _parse_xml(body)
        listed_arns = [el.text for el in root.findall(".//TopicArn")]
        assert arn not in listed_arns, f"Deleted topic ARN {arn} still in list: {listed_arns}"

        # GetTopicAttributes should return 404
        status, _h, body = sns._get_topic_attributes({"TopicArn": arn})
        assert status == 404, f"Expected 404 after deletion, got {status}"
    finally:
        sns.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 24: SNS Subscription Containment
# Feature: testing-coverage-gaps, Property 24: SNS Subscription Containment
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    topic_name=TOPIC_NAME,
    subs=st.lists(
        st.tuples(PROTOCOL, ENDPOINT),
        min_size=1,
        max_size=5,
        unique_by=lambda x: (x[0], x[1]),
    ),
)
def test_subscriptions_listed_by_topic_includes_all(account_id, topic_name, subs):
    """For subscriptions created on a topic, listing by topic includes all subscription ARNs.

    Validates: Requirements 9.4
    """
    token = account_context.set(account_id)
    try:
        sns.reset()

        # Create topic
        status, _h, body = sns._create_topic({"Name": topic_name})
        assert status == 200
        topic_arn = _parse_xml(body).findtext(".//TopicArn")

        # Subscribe each (protocol, endpoint) pair
        created_sub_arns = []
        for protocol, endpoint in subs:
            status, _h, body = sns._subscribe({
                "TopicArn": topic_arn,
                "Protocol": protocol,
                "Endpoint": endpoint,
            })
            assert status == 200, f"Subscribe({protocol}, {endpoint}) failed with status {status}"
            sub_arn = _parse_xml(body).findtext(".//SubscriptionArn")
            assert sub_arn and sub_arn != "PendingConfirmation", \
                f"Unexpected subscription ARN: {sub_arn}"
            created_sub_arns.append(sub_arn)

        # List subscriptions by topic
        status, _h, body = sns._list_subscriptions_by_topic({"TopicArn": topic_arn})
        assert status == 200

        root = _parse_xml(body)
        listed_arns = [el.text for el in root.findall(".//SubscriptionArn")]

        for sub_arn in created_sub_arns:
            assert sub_arn in listed_arns, \
                f"Subscription ARN {sub_arn} not found in listing: {listed_arns}"

        assert len(listed_arns) == len(created_sub_arns), \
            f"Expected {len(created_sub_arns)} subscriptions, got {len(listed_arns)}"
    finally:
        sns.reset()
        account_context.reset(token)
