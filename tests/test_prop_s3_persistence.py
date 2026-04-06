"""
Property-based tests for S3 per-account disk persistence.

Verifies that S3 object data is persisted under a path that includes
the account ID, ensuring different accounts' S3 data does not collide.
"""

import json
import os
import shutil
import tempfile
from unittest.mock import patch

from hypothesis import assume, given, settings, strategies as st

from ministack.core.account_context import account_context, get_account_id

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)
BUCKET_NAME = st.from_regex(r"[a-z][a-z0-9\-]{2,20}", fullmatch=True)
OBJECT_KEY = st.from_regex(r"[a-zA-Z0-9][a-zA-Z0-9\-_/]{0,30}", fullmatch=True)
OBJECT_BODY = st.binary(min_size=1, max_size=256)


# ---------------------------------------------------------------------------
# Property 16: S3 Persistence Organized by Account
# Feature: multi-account-simulation, Property 16: S3 Persistence Organized by Account
# ---------------------------------------------------------------------------


@settings(max_examples=100)
@given(
    acct_a=VALID_ACCOUNT_ID,
    acct_b=VALID_ACCOUNT_ID,
    bucket=BUCKET_NAME,
    key=OBJECT_KEY,
    body_a=OBJECT_BODY,
    body_b=OBJECT_BODY,
)
# Feature: multi-account-simulation, Property 16: S3 Persistence Organized by Account
def test_s3_persist_path_includes_account_id(acct_a, acct_b, bucket, key, body_a, body_b):
    """Persisted S3 object data is stored under a path that includes the account ID."""
    # **Validates: Requirements 9.4**
    assume(acct_a != acct_b)

    tmpdir = tempfile.mkdtemp()
    try:
        with patch("ministack.services.s3.DATA_DIR", tmpdir), \
             patch("ministack.services.s3.PERSIST", True):
            from ministack.services.s3 import _persist_object

            # Persist object under account A
            token_a = account_context.set(acct_a)
            try:
                obj_a = {
                    "body": body_a,
                    "content_type": "application/octet-stream",
                    "etag": '"abc"',
                    "last_modified": "2024-01-01T00:00:00Z",
                    "size": len(body_a),
                    "metadata": {},
                    "preserved_headers": {},
                }
                _persist_object(bucket, key, obj_a)
            finally:
                account_context.reset(token_a)

            # Persist object under account B (same bucket/key)
            token_b = account_context.set(acct_b)
            try:
                obj_b = {
                    "body": body_b,
                    "content_type": "application/octet-stream",
                    "etag": '"def"',
                    "last_modified": "2024-01-01T00:00:00Z",
                    "size": len(body_b),
                    "metadata": {},
                    "preserved_headers": {},
                }
                _persist_object(bucket, key, obj_b)
            finally:
                account_context.reset(token_b)

            # Verify account A's file is under {tmpdir}/{acct_a}/{bucket}/{key}
            safe_key = key + "__s3dir__" if key.endswith("/") else key
            path_a = os.path.join(tmpdir, acct_a, bucket, safe_key)
            assert os.path.exists(path_a), f"Expected file at {path_a}"
            with open(path_a, "rb") as f:
                assert f.read() == body_a

            # Verify account B's file is under {tmpdir}/{acct_b}/{bucket}/{key}
            path_b = os.path.join(tmpdir, acct_b, bucket, safe_key)
            assert os.path.exists(path_b), f"Expected file at {path_b}"
            with open(path_b, "rb") as f:
                assert f.read() == body_b

            # Verify the two paths are distinct (no collision)
            assert path_a != path_b
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


@settings(max_examples=100)
@given(
    acct=VALID_ACCOUNT_ID,
    bucket=BUCKET_NAME,
    key=OBJECT_KEY,
    body=OBJECT_BODY,
)
# Feature: multi-account-simulation, Property 16: S3 Persistence Organized by Account
def test_s3_persist_path_structure(acct, bucket, key, body):
    """The persisted path follows the structure {DATA_DIR}/{account_id}/{bucket}/{key}."""
    # **Validates: Requirements 9.4**
    tmpdir = tempfile.mkdtemp()
    try:
        with patch("ministack.services.s3.DATA_DIR", tmpdir), \
             patch("ministack.services.s3.PERSIST", True):
            from ministack.services.s3 import _persist_object

            token = account_context.set(acct)
            try:
                obj = {
                    "body": body,
                    "content_type": "application/octet-stream",
                    "etag": '"abc"',
                    "last_modified": "2024-01-01T00:00:00Z",
                    "size": len(body),
                    "metadata": {},
                    "preserved_headers": {},
                }
                _persist_object(bucket, key, obj)
            finally:
                account_context.reset(token)

            # The file must exist at {tmpdir}/{acct}/{bucket}/{key}
            safe_key = key + "__s3dir__" if key.endswith("/") else key
            expected = os.path.join(tmpdir, acct, bucket, safe_key)
            assert os.path.exists(expected), f"Expected file at {expected}"

            # A metadata sidecar must also exist
            assert os.path.exists(expected + ".meta.json")
            with open(expected + ".meta.json") as mf:
                meta = json.load(mf)
            assert meta["content_type"] == "application/octet-stream"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
