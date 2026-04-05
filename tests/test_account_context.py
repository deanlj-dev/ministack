"""Unit tests for ministack.core.account_context."""

from ministack.core.account_context import (
    DEFAULT_ACCOUNT_ID,
    account_context,
    get_account_id,
    resolve_account_id,
)


class TestDefaults:
    def test_default_account_id_value(self):
        assert DEFAULT_ACCOUNT_ID == "000000000000"

    def test_context_var_default(self):
        assert account_context.get() == "000000000000"

    def test_get_account_id_returns_context(self):
        token = account_context.set("111111111111")
        try:
            assert get_account_id() == "111111111111"
        finally:
            account_context.reset(token)

    def test_get_account_id_default(self):
        assert get_account_id() == DEFAULT_ACCOUNT_ID


class TestResolveAccountId:
    """Tests for resolve_account_id resolution priority."""

    def test_priority_1_explicit_header(self):
        headers = {
            "x-amz-account-id": "111111111111",
            "x-amz-security-token": "tok",
            "authorization": "AWS4-HMAC-SHA256 Credential=AKIA222222222222XXXX/20240101/us-east-1/s3/aws4_request",
        }
        session_store = {"tok": "333333333333"}
        assert resolve_account_id(headers, session_store) == "111111111111"

    def test_priority_2_security_token(self):
        headers = {
            "x-amz-security-token": "my-token",
            "authorization": "AWS4-HMAC-SHA256 Credential=AKIA222222222222XXXX/20240101/us-east-1/s3/aws4_request",
        }
        session_store = {"my-token": "444444444444"}
        assert resolve_account_id(headers, session_store) == "444444444444"

    def test_priority_3_auth_header_akia(self):
        headers = {
            "authorization": "AWS4-HMAC-SHA256 Credential=AKIA123456789012XXXX/20240101/us-east-1/s3/aws4_request",
        }
        assert resolve_account_id(headers, {}) == "123456789012"

    def test_priority_4_fallback_default(self):
        assert resolve_account_id({}, {}) == DEFAULT_ACCOUNT_ID

    def test_fallback_when_test_access_key(self):
        headers = {
            "authorization": "AWS4-HMAC-SHA256 Credential=test/20240101/us-east-1/s3/aws4_request",
        }
        assert resolve_account_id(headers, {}) == DEFAULT_ACCOUNT_ID

    def test_security_token_not_in_store_falls_through(self):
        headers = {
            "x-amz-security-token": "unknown-token",
            "authorization": "AWS4-HMAC-SHA256 Credential=AKIA999999999999ABCD/20240101/us-east-1/s3/aws4_request",
        }
        assert resolve_account_id(headers, {}) == "999999999999"

    def test_empty_explicit_header_ignored(self):
        headers = {
            "x-amz-account-id": "",
            "authorization": "AWS4-HMAC-SHA256 Credential=AKIA555555555555XXXX/20240101/us-east-1/s3/aws4_request",
        }
        assert resolve_account_id(headers, {}) == "555555555555"

    def test_whitespace_explicit_header_ignored(self):
        headers = {"x-amz-account-id": "   "}
        assert resolve_account_id(headers, {}) == DEFAULT_ACCOUNT_ID

    def test_non_akia_access_key_falls_to_default(self):
        headers = {
            "authorization": "AWS4-HMAC-SHA256 Credential=ASIATEMP12345678/20240101/us-east-1/s3/aws4_request",
        }
        assert resolve_account_id(headers, {}) == DEFAULT_ACCOUNT_ID

    def test_malformed_auth_header_falls_to_default(self):
        headers = {"authorization": "Bearer some-jwt-token"}
        assert resolve_account_id(headers, {}) == DEFAULT_ACCOUNT_ID

    def test_no_headers_at_all(self):
        assert resolve_account_id({}, {}) == DEFAULT_ACCOUNT_ID
