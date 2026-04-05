"""
Property-based tests for STS GetCallerIdentity.

Verifies that GetCallerIdentity always returns the account ID
from the current account context.
"""

import asyncio
import re

from hypothesis import given, settings
from hypothesis import strategies as st

from ministack.core.account_context import account_context
from ministack.services.iam_sts import handle_sts_request, reset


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


VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)


# ---------------------------------------------------------------------------
# Property 15: GetCallerIdentity Returns Resolved Account
# Feature: multi-account-simulation, Property 15: GetCallerIdentity Returns Resolved Account
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(acct=VALID_ACCOUNT_ID)
# Feature: multi-account-simulation, Property 15: GetCallerIdentity Returns Resolved Account
def test_get_caller_identity_returns_resolved_account(acct):
    """For any account ID set in the account context, GetCallerIdentity returns that ID."""
    reset()
    token = account_context.set(acct)
    try:
        status, _, body = _run_async(
            handle_sts_request("POST", "/", {}, b"Action=GetCallerIdentity", {})
        )
        body_str = body.decode("utf-8") if isinstance(body, bytes) else body

        assert status == 200, f"Expected 200, got {status}"

        # Verify <Account> element contains the account ID
        account_match = re.search(r"<Account>(\d{12})</Account>", body_str)
        assert account_match is not None, f"No <Account> element found in response: {body_str}"
        assert account_match.group(1) == acct, (
            f"Expected Account={acct}, got {account_match.group(1)}"
        )

        # Verify <UserId> element contains the account ID
        userid_match = re.search(r"<UserId>(\d{12})</UserId>", body_str)
        assert userid_match is not None, f"No <UserId> element found in response: {body_str}"
        assert userid_match.group(1) == acct

        # Verify <Arn> element contains the account ID
        arn_match = re.search(r"<Arn>arn:aws:iam::(\d{12}):root</Arn>", body_str)
        assert arn_match is not None, f"No <Arn> element found in response: {body_str}"
        assert arn_match.group(1) == acct
    finally:
        account_context.reset(token)
