"""
CloudFormation Service Emulator -- AWS-compatible.
Supports: CreateStack, UpdateStack, DeleteStack, DescribeStacks, ListStacks,
          DescribeStackEvents, DescribeStackResource, DescribeStackResources,
          GetTemplate, ValidateTemplate, ListExports,
          CreateChangeSet, DescribeChangeSet, ExecuteChangeSet,
          DeleteChangeSet, ListChangeSets,
          GetTemplateSummary.
Uses Query API (Action=...) with form-encoded body.
"""

import logging
import os
from urllib.parse import parse_qs

from ministack.core.account_context import get_account_id
from ministack.core.scoped_state import ScopedStateStore

logger = logging.getLogger("cloudformation")

REGION = os.environ.get("MINISTACK_REGION", "us-east-1")

# In-memory state (shared across all submodules)
_stacks = ScopedStateStore()          # stack_name -> stack dict
_stack_events = ScopedStateStore()    # stack_id -> [event list]
_exports = ScopedStateStore()         # export_name -> {StackId, Name, Value}
_change_sets = ScopedStateStore()     # cs_id -> change set dict

# Re-exports for compatibility
from .engine import (  # noqa: E402
    _NO_VALUE,
    _evaluate_conditions,
    _extract_deps,
    _parse_template,
    _resolve_parameters,
    _resolve_refs,
    _topological_sort,
)
from .helpers import _p  # noqa: E402


async def handle_request(method: str, path: str, headers: dict,
                         body: bytes, query_params: dict) -> tuple:
    params = dict(query_params)
    if method == "POST" and body:
        form_params = parse_qs(body.decode("utf-8", errors="replace"))
        for k, v in form_params.items():
            params[k] = v

    action = _p(params, "Action")
    handler = _ACTION_HANDLERS.get(action)
    if not handler:
        from .helpers import _error
        return _error("InvalidAction", f"Unknown action: {action}", 400)
    return handler(params)


def reset():
    _stacks.clear_all()
    _stack_events.clear_all()
    _exports.clear_all()
    _change_sets.clear_all()


# Must be last — handlers imports from this module
from .handlers import _ACTION_HANDLERS, _validate_template  # noqa: E402
