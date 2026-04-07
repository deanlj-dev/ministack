"""
Property-based tests for SQS message invariants.

Verifies message content preservation, deletion semantics, and count invariants
by calling internal SQS module functions directly (no running server needed).

# Feature: testing-coverage-gaps, Properties 10-12: SQS Message Invariants
"""

import asyncio

from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.services import sqs

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)
QUEUE_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9-]{2,30}", fullmatch=True)

# AWS SQS message bodies: non-empty printable strings (SQS requires non-empty body)
MSG_BODY = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P", "Z"), min_codepoint=32, max_codepoint=126),
    min_size=1,
    max_size=200,
)

# Message attribute names: alphanumeric + dots/hyphens/underscores, 1-256 chars
ATTR_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9._-]{0,30}", fullmatch=True)

# Message attribute values with String data type
MSG_ATTR = st.fixed_dictionaries({
    "DataType": st.just("String"),
    "StringValue": st.text(
        alphabet=st.characters(min_codepoint=32, max_codepoint=126),
        min_size=1,
        max_size=100,
    ),
})

# Dict of 0-3 message attributes
MSG_ATTRS = st.dictionaries(ATTR_NAME, MSG_ATTR, min_size=0, max_size=3)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _run(coro):
    """Run an async function synchronously."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


# ---------------------------------------------------------------------------
# Property 10: SQS Message Content Preservation
# Feature: testing-coverage-gaps, Property 10: SQS Message Content Preservation
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    queue_name=QUEUE_NAME,
    body=MSG_BODY,
    attrs=MSG_ATTRS,
)
def test_send_then_receive_preserves_body_and_attributes(account_id, queue_name, body, attrs):
    """For any message body and attributes, send then receive returns same body and attributes.

    Validates: Requirements 5.1, 5.2
    """
    token = account_context.set(account_id)
    try:
        sqs.reset()
        # Create queue
        result = sqs._act_create_queue({"QueueName": queue_name}, "")
        url = result["QueueUrl"]

        # Send message with body and attributes
        send_data = {"QueueUrl": url, "MessageBody": body}
        if attrs:
            send_data["MessageAttributes"] = attrs
        send_result = sqs._act_send_message(send_data, url)

        # Receive message — request All message attributes
        recv_result = _run(sqs._act_receive_message({
            "QueueUrl": url,
            "MaxNumberOfMessages": 1,
            "VisibilityTimeout": 0,
            "MessageAttributeNames": ["All"],
        }, url))

        assert "Messages" in recv_result, "Expected at least one message"
        msg = recv_result["Messages"][0]

        # Body must match exactly
        assert msg["Body"] == body, f"Body mismatch: {msg['Body']!r} != {body!r}"

        # MD5 of body must match send result
        assert msg["MD5OfBody"] == send_result["MD5OfMessageBody"]

        # Message attributes must match
        if attrs:
            assert "MessageAttributes" in msg, "Expected MessageAttributes in received message"
            for attr_name, attr_val in attrs.items():
                assert attr_name in msg["MessageAttributes"], f"Missing attribute {attr_name}"
                received_attr = msg["MessageAttributes"][attr_name]
                assert received_attr["DataType"] == attr_val["DataType"]
                assert received_attr["StringValue"] == attr_val["StringValue"]
        else:
            # No attributes sent, so none should be returned
            assert "MessageAttributes" not in msg or msg.get("MessageAttributes") == {}
    finally:
        sqs.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 11: SQS Message Deletion Removes Message
# Feature: testing-coverage-gaps, Property 11: SQS Message Deletion Removes Message
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    queue_name=QUEUE_NAME,
    body=MSG_BODY,
)
def test_delete_message_removes_it_from_queue(account_id, queue_name, body):
    """After receiving and deleting a message, subsequent receive returns no messages.

    Validates: Requirements 5.3
    """
    token = account_context.set(account_id)
    try:
        sqs.reset()
        # Create queue
        result = sqs._act_create_queue({"QueueName": queue_name}, "")
        url = result["QueueUrl"]

        # Send one message
        sqs._act_send_message({"QueueUrl": url, "MessageBody": body}, url)

        # Receive it
        recv_result = _run(sqs._act_receive_message({
            "QueueUrl": url,
            "MaxNumberOfMessages": 1,
            "VisibilityTimeout": 0,
        }, url))
        assert "Messages" in recv_result
        receipt_handle = recv_result["Messages"][0]["ReceiptHandle"]

        # Delete it
        sqs._act_delete_message({"QueueUrl": url, "ReceiptHandle": receipt_handle}, url)

        # Subsequent receive should return no messages
        recv_again = _run(sqs._act_receive_message({
            "QueueUrl": url,
            "MaxNumberOfMessages": 1,
            "VisibilityTimeout": 0,
        }, url))
        assert recv_again == {} or recv_again.get("Messages", []) == [], \
            f"Expected no messages after deletion, got {recv_again}"
    finally:
        sqs.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 12: SQS Message Count Invariant
# Feature: testing-coverage-gaps, Property 12: SQS Message Count Invariant
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    queue_name=QUEUE_NAME,
    bodies=st.lists(MSG_BODY, min_size=1, max_size=10),
)
def test_unique_messages_received_le_messages_sent(account_id, queue_name, bodies):
    """For N messages sent, unique messages received <= N.

    Validates: Requirements 5.4
    """
    token = account_context.set(account_id)
    try:
        sqs.reset()
        # Create queue
        result = sqs._act_create_queue({"QueueName": queue_name}, "")
        url = result["QueueUrl"]

        # Send N messages
        sent_ids = set()
        for body in bodies:
            r = sqs._act_send_message({"QueueUrl": url, "MessageBody": body}, url)
            sent_ids.add(r["MessageId"])

        n_sent = len(sent_ids)

        # Receive all available messages (may need multiple calls)
        received_ids = set()
        for _ in range(n_sent + 1):
            recv = _run(sqs._act_receive_message({
                "QueueUrl": url,
                "MaxNumberOfMessages": 10,
                "VisibilityTimeout": 0,
            }, url))
            msgs = recv.get("Messages", [])
            if not msgs:
                break
            for m in msgs:
                received_ids.add(m["MessageId"])

        assert len(received_ids) <= n_sent, \
            f"Received {len(received_ids)} unique messages but only sent {n_sent}"
    finally:
        sqs.reset()
        account_context.reset(token)
