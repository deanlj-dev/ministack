"""
Property-based tests for S3 object storage invariants.

Verifies content round-trip integrity, ETag computation, user metadata
preservation, and object deletion semantics by calling internal S3 module
functions directly (no running server needed).

# Feature: testing-coverage-gaps, Properties 15-17: S3 ETag and Content Integrity
"""

import hashlib

from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.services import s3

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)

# Bucket names: lowercase alphanumeric, 3-63 chars, no leading/trailing hyphens
BUCKET_NAME = st.from_regex(r"[a-z][a-z0-9]{2,20}", fullmatch=True)

# Object keys: printable ASCII, 1-100 chars, no leading slash
OBJECT_KEY = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N"), min_codepoint=48, max_codepoint=122),
    min_size=1,
    max_size=50,
).filter(lambda s: s[0] != "/")

# Binary payloads for object bodies
PAYLOAD = st.binary(min_size=0, max_size=1024)

# Metadata key suffixes (will be prefixed with x-amz-meta-)
META_KEY = st.from_regex(r"[a-z][a-z0-9-]{0,15}", fullmatch=True)

# Metadata values: printable ASCII
META_VALUE = st.text(
    alphabet=st.characters(min_codepoint=32, max_codepoint=126),
    min_size=1,
    max_size=50,
)

# Dict of 1-3 user metadata entries
USER_METADATA = st.dictionaries(
    META_KEY.map(lambda k: f"x-amz-meta-{k}"),
    META_VALUE,
    min_size=1,
    max_size=3,
)


# ---------------------------------------------------------------------------
# Property 15: S3 Object Content Round-Trip and ETag Integrity
# Feature: testing-coverage-gaps, Property 15: S3 Object Content Round-Trip and ETag Integrity
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    bucket_name=BUCKET_NAME,
    key=OBJECT_KEY,
    payload=PAYLOAD,
)
def test_put_then_get_returns_identical_bytes_and_correct_etag(account_id, bucket_name, key, payload):
    """For any binary payload, put then get returns identical bytes;
    ETag equals quoted MD5 hex digest.

    Validates: Requirements 7.1, 7.2
    """
    token = account_context.set(account_id)
    try:
        s3.reset()
        # Create bucket
        s3._create_bucket(bucket_name, b"", {})

        # Put object
        headers = {"content-type": "application/octet-stream"}
        status, resp_headers, _ = s3._put_object(bucket_name, key, payload, headers)
        assert status == 200, f"PutObject failed with status {status}"

        # Verify ETag from put response
        expected_etag = f'"{hashlib.md5(payload).hexdigest()}"'
        assert resp_headers["ETag"] == expected_etag, \
            f"Put ETag mismatch: {resp_headers['ETag']} != {expected_etag}"

        # Get object
        status, get_headers, body = s3._get_object(bucket_name, key, {})
        assert status == 200, f"GetObject failed with status {status}"

        # Body must match exactly
        assert body == payload, f"Body mismatch: got {len(body)} bytes, expected {len(payload)} bytes"

        # ETag from get must match
        assert get_headers["ETag"] == expected_etag, \
            f"Get ETag mismatch: {get_headers['ETag']} != {expected_etag}"

        # Head object ETag must also match
        status, head_headers, _ = s3._head_object(bucket_name, key)
        assert status == 200
        assert head_headers["ETag"] == expected_etag, \
            f"Head ETag mismatch: {head_headers['ETag']} != {expected_etag}"
    finally:
        s3.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 16: S3 User Metadata Preservation
# Feature: testing-coverage-gaps, Property 16: S3 User Metadata Preservation
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    bucket_name=BUCKET_NAME,
    key=OBJECT_KEY,
    metadata=USER_METADATA,
)
def test_user_metadata_preserved_on_head(account_id, bucket_name, key, metadata):
    """For any x-amz-meta-* headers, put then head returns matching metadata.

    Validates: Requirements 7.3
    """
    token = account_context.set(account_id)
    try:
        s3.reset()
        s3._create_bucket(bucket_name, b"", {})

        # Put object with user metadata headers
        headers = {"content-type": "application/octet-stream"}
        headers.update(metadata)
        status, _, _ = s3._put_object(bucket_name, key, b"test-body", headers)
        assert status == 200

        # Head object and verify metadata
        status, head_headers, _ = s3._head_object(bucket_name, key)
        assert status == 200

        for meta_key, meta_value in metadata.items():
            assert meta_key in head_headers, \
                f"Missing metadata key {meta_key} in head response"
            assert head_headers[meta_key] == meta_value, \
                f"Metadata mismatch for {meta_key}: {head_headers[meta_key]!r} != {meta_value!r}"
    finally:
        s3.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 17: S3 Object Deletion
# Feature: testing-coverage-gaps, Property 17: S3 Object Deletion
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    bucket_name=BUCKET_NAME,
    key=OBJECT_KEY,
    payload=PAYLOAD,
)
def test_delete_then_get_returns_no_such_key(account_id, bucket_name, key, payload):
    """After deletion, get returns 404 NoSuchKey.

    Validates: Requirements 7.4
    """
    token = account_context.set(account_id)
    try:
        s3.reset()
        s3._create_bucket(bucket_name, b"", {})

        # Put object
        status, _, _ = s3._put_object(bucket_name, key, payload, {"content-type": "application/octet-stream"})
        assert status == 200

        # Verify it exists
        status, _, _ = s3._get_object(bucket_name, key, {})
        assert status == 200

        # Delete object
        status, _, _ = s3._delete_object(bucket_name, key)
        assert status == 204

        # Get should now return 404 NoSuchKey
        status, _, body = s3._get_object(bucket_name, key, {})
        assert status == 404, f"Expected 404 after deletion, got {status}"
        assert b"NoSuchKey" in body, f"Expected NoSuchKey error in body"
    finally:
        s3.reset()
        account_context.reset(token)
