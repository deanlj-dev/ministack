"""
Integration tests for multi-account simulation end-to-end flows.

These tests require a running MiniStack instance (default: http://localhost:4566).
They verify account management endpoints, resource isolation across accounts,
cross-account AssumeRole, reset behavior, and backward compatibility.

Requirements: 1.4, 1.5, 1.6, 3.3, 4.4, 5.2, 5.3, 8.1, 8.2
"""

import json
import os
import urllib.request

import boto3
import pytest
from botocore.config import Config

ENDPOINT = os.environ.get("MINISTACK_ENDPOINT", "http://localhost:4566")
REGION = "us-east-1"
DEFAULT_ACCOUNT = "000000000000"
ACCOUNT_A = "111111111111"
ACCOUNT_B = "222222222222"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _post_json(path, body=None):
    """POST JSON to a /_ministack endpoint and return parsed response."""
    url = f"{ENDPOINT}{path}"
    data = json.dumps(body).encode() if body else b""
    req = urllib.request.Request(url, data=data, method="POST",
                                headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read())


def _get_json(path):
    """GET a /_ministack endpoint and return parsed response."""
    url = f"{ENDPOINT}{path}"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.status, json.loads(resp.read())


def _make_client(service, access_key="test", secret_key="test", session_token=None):
    """Create a boto3 client with the given credentials."""
    kwargs = dict(
        endpoint_url=ENDPOINT,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=REGION,
        config=Config(region_name=REGION, retries={"max_attempts": 0}),
    )
    if session_token:
        kwargs["aws_session_token"] = session_token
    return boto3.client(service, **kwargs)


def _reset():
    """Reset all server state."""
    req = urllib.request.Request(f"{ENDPOINT}/_ministack/reset", data=b"", method="POST")
    urllib.request.urlopen(req, timeout=10)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def clean_state():
    """Reset server state before each test to ensure isolation."""
    _reset()
    yield
    _reset()


# ---------------------------------------------------------------------------
# 1. Account management endpoints (Req 1.4, 1.5)
# ---------------------------------------------------------------------------

class TestAccountManagement:
    """Tests for POST/GET /_ministack/accounts endpoints."""

    def test_register_account(self):
        """POST /_ministack/accounts registers a new account and returns details."""
        status, body = _post_json("/_ministack/accounts", {"AccountId": ACCOUNT_A})
        assert status == 200
        assert body["AccountId"] == ACCOUNT_A
        assert body["Status"] == "ACTIVE"
        assert "CreatedAt" in body

    def test_register_account_idempotent(self):
        """Registering the same account twice returns the existing entry."""
        _post_json("/_ministack/accounts", {"AccountId": ACCOUNT_A})
        status, body = _post_json("/_ministack/accounts", {"AccountId": ACCOUNT_A})
        assert status == 200
        assert body["AccountId"] == ACCOUNT_A

    def test_register_invalid_account_id(self):
        """Registering an invalid account ID returns HTTP 400."""
        url = f"{ENDPOINT}/_ministack/accounts"
        data = json.dumps({"AccountId": "not-valid"}).encode()
        req = urllib.request.Request(url, data=data, method="POST",
                                    headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=10)
            pytest.fail("Expected HTTP 400")
        except urllib.error.HTTPError as e:
            assert e.code == 400

    def test_list_accounts_default_only(self):
        """GET /_ministack/accounts returns only the default account initially."""
        status, body = _get_json("/_ministack/accounts")
        assert status == 200
        assert DEFAULT_ACCOUNT in body["Accounts"]

    def test_list_accounts_after_registration(self):
        """GET /_ministack/accounts includes all registered accounts."""
        _post_json("/_ministack/accounts", {"AccountId": ACCOUNT_A})
        _post_json("/_ministack/accounts", {"AccountId": ACCOUNT_B})
        status, body = _get_json("/_ministack/accounts")
        assert status == 200
        accounts = body["Accounts"]
        assert DEFAULT_ACCOUNT in accounts
        assert ACCOUNT_A in accounts
        assert ACCOUNT_B in accounts


# ---------------------------------------------------------------------------
# 2. Reset clears all accounts except default (Req 1.6)
# ---------------------------------------------------------------------------

class TestReset:
    """Tests for /_ministack/reset clearing accounts."""

    def test_reset_clears_registered_accounts(self):
        """After reset, only the default account remains."""
        _post_json("/_ministack/accounts", {"AccountId": ACCOUNT_A})
        _post_json("/_ministack/accounts", {"AccountId": ACCOUNT_B})

        # Verify they exist
        _, body = _get_json("/_ministack/accounts")
        assert ACCOUNT_A in body["Accounts"]
        assert ACCOUNT_B in body["Accounts"]

        # Reset
        _reset()

        # Only default should remain
        _, body = _get_json("/_ministack/accounts")
        assert body["Accounts"] == [DEFAULT_ACCOUNT]

    def test_reset_clears_resources(self):
        """After reset, resources created in any account are gone."""
        # Create a queue in the default account
        sqs = _make_client("sqs")
        sqs.create_queue(QueueName="reset-test-queue")
        queues = sqs.list_queues().get("QueueUrls", [])
        assert any("reset-test-queue" in q for q in queues)

        # Reset
        _reset()

        # Queue should be gone
        queues = sqs.list_queues().get("QueueUrls", [])
        assert not any("reset-test-queue" in q for q in queues)


# ---------------------------------------------------------------------------
# 3. Resource isolation across accounts (Req 3.3)
# ---------------------------------------------------------------------------

class TestResourceIsolation:
    """Tests that resources in one account are invisible to another."""

    def test_sqs_queue_isolation(self):
        """SQS queue created in account A is not visible in account B."""
        # Create queue using credentials that map to account A
        sqs_a = _make_client("sqs", access_key=f"AKIA{ACCOUNT_A}XXXX")
        sqs_a.create_queue(QueueName="isolated-queue")

        # List queues from account B — should not see it
        sqs_b = _make_client("sqs", access_key=f"AKIA{ACCOUNT_B}XXXX")
        queues_b = sqs_b.list_queues().get("QueueUrls", [])
        assert not any("isolated-queue" in q for q in queues_b)

        # List queues from account A — should see it
        queues_a = sqs_a.list_queues().get("QueueUrls", [])
        assert any("isolated-queue" in q for q in queues_a)

    def test_sqs_queue_url_contains_account_id(self):
        """SQS queue URL contains the correct account ID."""
        sqs_a = _make_client("sqs", access_key=f"AKIA{ACCOUNT_A}XXXX")
        resp = sqs_a.create_queue(QueueName="acct-url-queue")
        queue_url = resp["QueueUrl"]
        assert ACCOUNT_A in queue_url

    def test_default_account_isolation_from_named_account(self):
        """Resources in the default account are not visible to a named account."""
        # Create queue in default account
        sqs_default = _make_client("sqs")
        sqs_default.create_queue(QueueName="default-only-queue")

        # Named account should not see it
        sqs_a = _make_client("sqs", access_key=f"AKIA{ACCOUNT_A}XXXX")
        queues_a = sqs_a.list_queues().get("QueueUrls", [])
        assert not any("default-only-queue" in q for q in queues_a)


# ---------------------------------------------------------------------------
# 4. Backward compatibility (Req 8.1, 8.2)
# ---------------------------------------------------------------------------

class TestBackwardCompatibility:
    """Tests that existing single-account workflows continue to work."""

    def test_default_credentials_resolve_to_default_account(self):
        """aws_access_key_id=test resolves to the default account."""
        sts = _make_client("sts")
        resp = sts.get_caller_identity()
        assert resp["Account"] == DEFAULT_ACCOUNT

    def test_single_account_sqs_works(self):
        """Standard SQS operations work without any multi-account config."""
        sqs = _make_client("sqs")
        resp = sqs.create_queue(QueueName="compat-queue")
        queue_url = resp["QueueUrl"]
        assert queue_url

        # Send and receive a message
        sqs.send_message(QueueUrl=queue_url, MessageBody="hello")
        msgs = sqs.receive_message(QueueUrl=queue_url).get("Messages", [])
        assert len(msgs) == 1
        assert msgs[0]["Body"] == "hello"

    def test_single_account_iam_works(self):
        """Standard IAM operations work without any multi-account config."""
        iam = _make_client("iam")
        iam.create_role(
            RoleName="compat-role",
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                               "Action": "sts:AssumeRole"}]
            }),
        )
        role = iam.get_role(RoleName="compat-role")
        assert role["Role"]["RoleName"] == "compat-role"
        assert DEFAULT_ACCOUNT in role["Role"]["Arn"]


# ---------------------------------------------------------------------------
# 5. STS GetCallerIdentity per account (Req 4.4)
# ---------------------------------------------------------------------------

class TestGetCallerIdentity:
    """Tests that GetCallerIdentity returns the correct account ID."""

    def test_default_account(self):
        """GetCallerIdentity with default creds returns default account."""
        sts = _make_client("sts")
        resp = sts.get_caller_identity()
        assert resp["Account"] == DEFAULT_ACCOUNT

    def test_named_account_via_access_key(self):
        """GetCallerIdentity with AKIA-encoded creds returns the encoded account."""
        sts_a = _make_client("sts", access_key=f"AKIA{ACCOUNT_A}XXXX")
        resp = sts_a.get_caller_identity()
        assert resp["Account"] == ACCOUNT_A

    def test_different_accounts_return_different_ids(self):
        """Two different AKIA keys return their respective account IDs."""
        sts_a = _make_client("sts", access_key=f"AKIA{ACCOUNT_A}XXXX")
        sts_b = _make_client("sts", access_key=f"AKIA{ACCOUNT_B}XXXX")
        assert sts_a.get_caller_identity()["Account"] == ACCOUNT_A
        assert sts_b.get_caller_identity()["Account"] == ACCOUNT_B


# ---------------------------------------------------------------------------
# 6. Cross-account AssumeRole end-to-end (Req 5.2, 5.3)
# ---------------------------------------------------------------------------

class TestCrossAccountAssumeRole:
    """Tests for cross-account STS AssumeRole flows."""

    def _create_role_in_account_b(self):
        """Create a role in account B with a trust policy permitting account A."""
        iam_b = _make_client("iam", access_key=f"AKIA{ACCOUNT_B}XXXX")
        trust_policy = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_A}:root"},
                "Action": "sts:AssumeRole",
            }],
        })
        iam_b.create_role(
            RoleName="CrossAccountRole",
            AssumeRolePolicyDocument=trust_policy,
        )
        return f"arn:aws:iam::{ACCOUNT_B}:role/CrossAccountRole"

    def test_assume_role_returns_target_account_credentials(self):
        """AssumeRole from A to B returns credentials scoped to B."""
        role_arn = self._create_role_in_account_b()

        sts_a = _make_client("sts", access_key=f"AKIA{ACCOUNT_A}XXXX")
        resp = sts_a.assume_role(
            RoleArn=role_arn,
            RoleSessionName="test-session",
        )

        creds = resp["Credentials"]
        assert creds["AccessKeyId"]
        assert creds["SecretAccessKey"]
        assert creds["SessionToken"]

        # The assumed role ARN should contain account B
        assumed_arn = resp["AssumedRoleUser"]["Arn"]
        assert ACCOUNT_B in assumed_arn

    def test_assumed_credentials_resolve_to_target_account(self):
        """Using credentials from AssumeRole resolves to the target account."""
        role_arn = self._create_role_in_account_b()

        sts_a = _make_client("sts", access_key=f"AKIA{ACCOUNT_A}XXXX")
        resp = sts_a.assume_role(
            RoleArn=role_arn,
            RoleSessionName="test-session",
        )

        creds = resp["Credentials"]

        # Create a new STS client with the assumed credentials
        sts_assumed = _make_client(
            "sts",
            access_key=creds["AccessKeyId"],
            secret_key=creds["SecretAccessKey"],
            session_token=creds["SessionToken"],
        )

        # GetCallerIdentity should return account B
        identity = sts_assumed.get_caller_identity()
        assert identity["Account"] == ACCOUNT_B

    def test_assumed_credentials_access_target_account_resources(self):
        """Resources created with assumed credentials belong to the target account."""
        role_arn = self._create_role_in_account_b()

        sts_a = _make_client("sts", access_key=f"AKIA{ACCOUNT_A}XXXX")
        resp = sts_a.assume_role(
            RoleArn=role_arn,
            RoleSessionName="test-session",
        )
        creds = resp["Credentials"]

        # Create SQS queue using assumed credentials (should land in account B)
        sqs_assumed = _make_client(
            "sqs",
            access_key=creds["AccessKeyId"],
            secret_key=creds["SecretAccessKey"],
            session_token=creds["SessionToken"],
        )
        sqs_assumed.create_queue(QueueName="cross-account-queue")

        # Verify the queue is visible from account B's direct credentials
        sqs_b = _make_client("sqs", access_key=f"AKIA{ACCOUNT_B}XXXX")
        queues_b = sqs_b.list_queues().get("QueueUrls", [])
        assert any("cross-account-queue" in q for q in queues_b)

        # Verify the queue is NOT visible from account A
        sqs_a = _make_client("sqs", access_key=f"AKIA{ACCOUNT_A}XXXX")
        queues_a = sqs_a.list_queues().get("QueueUrls", [])
        assert not any("cross-account-queue" in q for q in queues_a)

    def test_assume_role_denied_without_trust_policy(self):
        """AssumeRole fails when the trust policy doesn't permit the caller."""
        # Create role in B with trust policy that only permits account B itself
        iam_b = _make_client("iam", access_key=f"AKIA{ACCOUNT_B}XXXX")
        trust_policy = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_B}:root"},
                "Action": "sts:AssumeRole",
            }],
        })
        iam_b.create_role(
            RoleName="RestrictedRole",
            AssumeRolePolicyDocument=trust_policy,
        )

        role_arn = f"arn:aws:iam::{ACCOUNT_B}:role/RestrictedRole"
        sts_a = _make_client("sts", access_key=f"AKIA{ACCOUNT_A}XXXX")

        with pytest.raises(Exception) as exc_info:
            sts_a.assume_role(RoleArn=role_arn, RoleSessionName="denied-session")

        # Should get an AccessDenied error
        error = exc_info.value
        assert "AccessDenied" in str(type(error).__name__) or "AccessDenied" in str(error)

    def test_assume_role_nonexistent_role(self):
        """AssumeRole fails when the role doesn't exist in the target account."""
        role_arn = f"arn:aws:iam::{ACCOUNT_B}:role/NonExistentRole"
        sts_a = _make_client("sts", access_key=f"AKIA{ACCOUNT_A}XXXX")

        with pytest.raises(Exception) as exc_info:
            sts_a.assume_role(RoleArn=role_arn, RoleSessionName="no-role-session")

        error = exc_info.value
        assert "NoSuchEntity" in str(type(error).__name__) or "not found" in str(error).lower() or "NoSuchEntity" in str(error)
