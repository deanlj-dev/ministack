"""
Account Context — ContextVar and Credential Resolver.

Owns the per-request account ID context variable and the logic to resolve
the account ID from incoming request headers.

Resolution priority:
  1. x-amz-account-id header (S3 Control)
  2. x-amz-security-token → lookup in session_store
  3. Authorization header → extract access key → map to account
  4. Fallback to DEFAULT_ACCOUNT_ID
"""

import contextvars
import re

DEFAULT_ACCOUNT_ID = "000000000000"

# The current account ID for the in-flight request.
account_context: contextvars.ContextVar[str] = contextvars.ContextVar(
    "account_context", default=DEFAULT_ACCOUNT_ID
)

# Regex to extract the access key from an AWS4-HMAC-SHA256 Authorization header.
# Format: AWS4-HMAC-SHA256 Credential={access_key}/{date}/{region}/{service}/aws4_request, ...
_AUTH_CREDENTIAL_RE = re.compile(r"Credential=([^/]+)/")

# Access keys starting with AKIA followed by 12 digits encode an account ID.
# e.g. AKIA123456789012XXXX → account_id = "123456789012"
_AKIA_ACCOUNT_RE = re.compile(r"^AKIA(\d{12})")


def get_account_id() -> str:
    """Return the account ID for the current request."""
    return account_context.get()


def resolve_account_id(headers: dict, session_store: dict) -> str:
    """Determine account ID from request headers.

    Resolution order:
      1. x-amz-account-id header (S3 Control)
      2. x-amz-security-token → lookup in session_store
      3. Authorization header → extract access key → map to account
      4. Fallback to DEFAULT_ACCOUNT_ID

    Args:
        headers: Lowercased request headers dict.
        session_store: Maps session tokens to account IDs.

    Returns:
        A 12-digit account ID string.
    """
    # 1. Explicit account ID header (S3 Control API)
    explicit = headers.get("x-amz-account-id", "").strip()
    if explicit:
        return explicit

    # 2. Security token → session store lookup
    token = headers.get("x-amz-security-token", "").strip()
    if token and token in session_store:
        return session_store[token]

    # 3. Authorization header → access key mapping
    auth = headers.get("authorization", "")
    if auth:
        m = _AUTH_CREDENTIAL_RE.search(auth)
        if m:
            access_key = m.group(1)
            account_id = _access_key_to_account(access_key)
            if account_id:
                return account_id

    # 4. Fallback
    return DEFAULT_ACCOUNT_ID


def _access_key_to_account(access_key: str) -> str | None:
    """Map an access key ID to an account ID.

    - Common test key "test" → None (fall through to default)
    - Keys matching AKIA{12-digit-id}... → extract the 12-digit account ID
    - Everything else → None (fall through to default)
    """
    if not access_key or access_key == "test":
        return None

    m = _AKIA_ACCOUNT_RE.match(access_key)
    if m:
        return m.group(1)

    return None
