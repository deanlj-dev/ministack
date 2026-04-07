"""
Property-based tests for DynamoDB item operations.

Verifies item round-trip integrity (put-get) and lifecycle (put-delete-get)
by calling internal DynamoDB module functions directly (no running server needed).

# Feature: testing-coverage-gaps, Properties 13-14: DynamoDB Item Invariants
"""

from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.services import dynamodb

# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)
TABLE_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9_.-]{2,30}", fullmatch=True)

# DynamoDB string attribute values (non-empty for key attributes)
DDB_STRING_VAL = st.text(
    alphabet=st.characters(whitelist_categories=("L", "N", "P", "Z"), min_codepoint=32, max_codepoint=126),
    min_size=1,
    max_size=100,
)

# DynamoDB number attribute values (valid numeric strings)
DDB_NUMBER_VAL = st.integers(min_value=-999999, max_value=999999).map(str)

# Extra non-key attributes: simple S/N typed values
EXTRA_ATTR_NAME = st.from_regex(r"[a-zA-Z][a-zA-Z0-9]{0,15}", fullmatch=True)
EXTRA_ATTR_VAL = st.one_of(
    DDB_STRING_VAL.map(lambda v: {"S": v}),
    DDB_NUMBER_VAL.map(lambda v: {"N": v}),
)
EXTRA_ATTRS = st.dictionaries(EXTRA_ATTR_NAME, EXTRA_ATTR_VAL, min_size=0, max_size=5)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _create_hash_table(table_name):
    """Create a table with HASH key only (pk: S)."""
    dynamodb._create_table({
        "TableName": table_name,
        "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
    })


def _create_hash_range_table(table_name):
    """Create a table with HASH + RANGE keys (pk: S, sk: S)."""
    dynamodb._create_table({
        "TableName": table_name,
        "KeySchema": [
            {"AttributeName": "pk", "KeyType": "HASH"},
            {"AttributeName": "sk", "KeyType": "RANGE"},
        ],
        "AttributeDefinitions": [
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
    })


def _parse_json_body(response):
    """Extract parsed JSON body from a json_response tuple."""
    _status, _headers, body = response
    import json
    return json.loads(body)


# ---------------------------------------------------------------------------
# Property 13: DynamoDB Item Round-Trip (HASH only)
# Feature: testing-coverage-gaps, Property 13: DynamoDB Item Round-Trip
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    table_name=TABLE_NAME,
    pk_val=DDB_STRING_VAL,
    extra=EXTRA_ATTRS,
)
def test_put_get_round_trip_hash_only(account_id, table_name, pk_val, extra):
    """For any item with a HASH key, put then get returns the original item.

    Validates: Requirements 6.1
    """
    token = account_context.set(account_id)
    try:
        dynamodb.reset()
        _create_hash_table(table_name)

        # Build item with pk + extra attributes (filter out 'pk' and 'sk' from extras)
        item = {"pk": {"S": pk_val}}
        for k, v in extra.items():
            if k not in ("pk", "sk"):
                item[k] = v

        # Put item
        dynamodb._put_item({"TableName": table_name, "Item": item})

        # Get item
        result = _parse_json_body(dynamodb._get_item({
            "TableName": table_name,
            "Key": {"pk": {"S": pk_val}},
        }))

        assert "Item" in result, "Expected Item in GetItem response"
        assert result["Item"] == item, f"Round-trip mismatch: {result['Item']} != {item}"
    finally:
        dynamodb.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 13: DynamoDB Item Round-Trip (HASH + RANGE)
# Feature: testing-coverage-gaps, Property 13: DynamoDB Item Round-Trip
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    table_name=TABLE_NAME,
    pk_val=DDB_STRING_VAL,
    sk_val=DDB_STRING_VAL,
    extra=EXTRA_ATTRS,
)
def test_put_get_round_trip_hash_range(account_id, table_name, pk_val, sk_val, extra):
    """For any item with HASH+RANGE keys, put then get returns the original item.

    Validates: Requirements 6.2
    """
    token = account_context.set(account_id)
    try:
        dynamodb.reset()
        _create_hash_range_table(table_name)

        # Build item with pk + sk + extra attributes
        item = {"pk": {"S": pk_val}, "sk": {"S": sk_val}}
        for k, v in extra.items():
            if k not in ("pk", "sk"):
                item[k] = v

        # Put item
        dynamodb._put_item({"TableName": table_name, "Item": item})

        # Get item
        result = _parse_json_body(dynamodb._get_item({
            "TableName": table_name,
            "Key": {"pk": {"S": pk_val}, "sk": {"S": sk_val}},
        }))

        assert "Item" in result, "Expected Item in GetItem response"
        assert result["Item"] == item, f"Round-trip mismatch: {result['Item']} != {item}"
    finally:
        dynamodb.reset()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Property 14: DynamoDB Item Lifecycle (Put-Delete-Get)
# Feature: testing-coverage-gaps, Property 14: DynamoDB Item Lifecycle
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    table_name=TABLE_NAME,
    pk_val=DDB_STRING_VAL,
)
def test_put_delete_get_returns_no_item_hash_only(account_id, table_name, pk_val):
    """For any item, put then delete then get returns no item (HASH key table).

    Validates: Requirements 6.4
    """
    token = account_context.set(account_id)
    try:
        dynamodb.reset()
        _create_hash_table(table_name)

        # Put item
        dynamodb._put_item({
            "TableName": table_name,
            "Item": {"pk": {"S": pk_val}},
        })

        # Delete item
        dynamodb._delete_item({
            "TableName": table_name,
            "Key": {"pk": {"S": pk_val}},
        })

        # Get item — should be empty
        result = _parse_json_body(dynamodb._get_item({
            "TableName": table_name,
            "Key": {"pk": {"S": pk_val}},
        }))

        assert "Item" not in result, f"Expected no Item after deletion, got {result}"
    finally:
        dynamodb.reset()
        account_context.reset(token)


@settings(max_examples=100, deadline=None)
@given(
    account_id=VALID_ACCOUNT_ID,
    table_name=TABLE_NAME,
    pk_val=DDB_STRING_VAL,
    sk_val=DDB_STRING_VAL,
)
def test_put_delete_get_returns_no_item_hash_range(account_id, table_name, pk_val, sk_val):
    """For any item, put then delete then get returns no item (HASH+RANGE key table).

    Validates: Requirements 6.4
    """
    token = account_context.set(account_id)
    try:
        dynamodb.reset()
        _create_hash_range_table(table_name)

        # Put item
        dynamodb._put_item({
            "TableName": table_name,
            "Item": {"pk": {"S": pk_val}, "sk": {"S": sk_val}},
        })

        # Delete item
        dynamodb._delete_item({
            "TableName": table_name,
            "Key": {"pk": {"S": pk_val}, "sk": {"S": sk_val}},
        })

        # Get item — should be empty
        result = _parse_json_body(dynamodb._get_item({
            "TableName": table_name,
            "Key": {"pk": {"S": pk_val}, "sk": {"S": sk_val}},
        }))

        assert "Item" not in result, f"Expected no Item after deletion, got {result}"
    finally:
        dynamodb.reset()
        account_context.reset(token)
