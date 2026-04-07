"""
Property-based tests for service reset completeness.

Verifies that every service module's reset() function fully clears all
ScopedStateStore instances and is idempotent (calling twice does not raise).

# Feature: testing-coverage-gaps, Property 9: Service Reset Clears All State
"""

import importlib
import inspect
import types

import pytest
from hypothesis import given, settings, strategies as st

from ministack.core.account_context import account_context
from ministack.core.scoped_state import ScopedStateStore

# ---------------------------------------------------------------------------
# Discovery: collect (module, reset_fn, [ScopedStateStore instances]) tuples
# ---------------------------------------------------------------------------

# All service modules registered in app.py _reset_all_state()
_SERVICE_MODULE_PATHS = [
    "ministack.services.s3",
    "ministack.services.sqs",
    "ministack.services.sns",
    "ministack.services.dynamodb",
    "ministack.services.lambda_svc",
    "ministack.services.secretsmanager",
    "ministack.services.cloudwatch_logs",
    "ministack.services.ssm",
    "ministack.services.eventbridge",
    "ministack.services.kinesis",
    "ministack.services.cloudwatch",
    "ministack.services.ses",
    "ministack.services.stepfunctions",
    "ministack.services.ecs",
    "ministack.services.rds",
    "ministack.services.elasticache",
    "ministack.services.glue",
    "ministack.services.athena",
    "ministack.services.apigateway",
    "ministack.services.apigateway_v1",
    "ministack.services.firehose",
    "ministack.services.route53",
    "ministack.services.cognito",
    "ministack.services.ec2",
    "ministack.services.emr",
    "ministack.services.alb",
    "ministack.services.acm",
    "ministack.services.ses_v2",
    "ministack.services.waf",
    "ministack.services.efs",
    "ministack.services.cloudformation",
    "ministack.services.kms",
    "ministack.services.iam_sts",
    "ministack.services.ecr",
]


def _discover_scoped_stores(mod: types.ModuleType) -> list[tuple[str, ScopedStateStore]]:
    """Return all (attr_name, ScopedStateStore) pairs in a module."""
    stores = []
    for name in dir(mod):
        obj = getattr(mod, name, None)
        if isinstance(obj, ScopedStateStore):
            stores.append((name, obj))
    return stores


def _load_service_info():
    """Load all service modules and return (module_path, module, reset_fn, stores) tuples."""
    infos = []
    for path in _SERVICE_MODULE_PATHS:
        mod = importlib.import_module(path)
        reset_fn = getattr(mod, "reset", None)
        if reset_fn is None or not callable(reset_fn):
            continue
        stores = _discover_scoped_stores(mod)
        infos.append((path, mod, reset_fn, stores))
    return infos


_SERVICE_INFOS = _load_service_info()

# Build pytest parametrize IDs from module short names
_SERVICE_IDS = [info[0].rsplit(".", 1)[-1] for info in _SERVICE_INFOS]


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

VALID_ACCOUNT_ID = st.from_regex(r"[0-9]{12}", fullmatch=True)
RESOURCE_KEY = st.from_regex(r"[a-zA-Z][a-zA-Z0-9]{2,20}", fullmatch=True)


# ---------------------------------------------------------------------------
# Property 9: Service Reset Clears All State
# Feature: testing-coverage-gaps, Property 9: Service Reset Clears All State
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "module_path, mod, reset_fn, stores",
    _SERVICE_INFOS,
    ids=_SERVICE_IDS,
)
@settings(max_examples=100, deadline=None)
@given(account_id=VALID_ACCOUNT_ID, key=RESOURCE_KEY)
def test_reset_clears_all_scoped_stores(module_path, mod, reset_fn, stores, account_id, key):
    """After inserting data into every ScopedStateStore and calling reset(),
    all stores must be empty for the test account.

    Validates: Requirements 4.1, 4.2
    """
    if not stores:
        # Module has reset() but no ScopedStateStore instances — nothing to check
        return

    token = account_context.set(account_id)
    try:
        # Seed every ScopedStateStore with a dummy entry
        for attr_name, store in stores:
            store[key] = {"_test": True}

        # Verify data was actually written
        for attr_name, store in stores:
            assert key in store, f"{module_path}.{attr_name} was not seeded"

        # Call reset
        reset_fn()

        # Verify all stores are empty (clear_all wipes the entire _store dict)
        for attr_name, store in stores:
            assert len(store) == 0, (
                f"{module_path}.{attr_name} still has {len(store)} entries after reset()"
            )
    finally:
        # Defensive cleanup in case reset() didn't fully clear
        reset_fn()
        account_context.reset(token)


@pytest.mark.parametrize(
    "module_path, mod, reset_fn, stores",
    _SERVICE_INFOS,
    ids=_SERVICE_IDS,
)
def test_reset_is_idempotent(module_path, mod, reset_fn, stores):
    """Calling reset() twice must not raise an exception.

    Validates: Requirements 4.3
    """
    token = account_context.set("999999999999")
    try:
        reset_fn()
        reset_fn()  # second call must not raise
    finally:
        account_context.reset(token)
