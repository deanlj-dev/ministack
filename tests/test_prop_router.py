"""
Property-based tests for ministack.core.router.detect_service.

Properties:
  1. X-Amz-Target Detection Consistency
  2. Detection Idempotence
  3. Action-Based Fallback
"""

from hypothesis import given, settings, strategies as st

from ministack.core.router import detect_service, SERVICE_PATTERNS


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# Build (prefix, expected_service) pairs from SERVICE_PATTERNS
_TARGET_PAIRS = []
for svc, patterns in SERVICE_PATTERNS.items():
    for prefix in patterns.get("target_prefixes", []):
        _TARGET_PAIRS.append((prefix, svc))

# Build (action, expected_service) pairs from the action_service_map inside detect_service.
# We replicate the map here to avoid reaching into a local variable.
_ACTION_SERVICE_MAP = {
    "SendMessage": "sqs", "ReceiveMessage": "sqs", "DeleteMessage": "sqs",
    "CreateQueue": "sqs", "DeleteQueue": "sqs", "ListQueues": "sqs",
    "GetQueueUrl": "sqs", "GetQueueAttributes": "sqs", "SetQueueAttributes": "sqs",
    "PurgeQueue": "sqs", "ChangeMessageVisibility": "sqs",
    "ChangeMessageVisibilityBatch": "sqs",
    "SendMessageBatch": "sqs", "DeleteMessageBatch": "sqs",
    "ListQueueTags": "sqs", "TagQueue": "sqs", "UntagQueue": "sqs",
    "Publish": "sns", "Subscribe": "sns", "Unsubscribe": "sns",
    "CreateTopic": "sns", "DeleteTopic": "sns", "ListTopics": "sns",
    "ListSubscriptions": "sns", "ConfirmSubscription": "sns",
    "SetTopicAttributes": "sns", "GetTopicAttributes": "sns",
    "ListSubscriptionsByTopic": "sns",
    "GetSubscriptionAttributes": "sns", "SetSubscriptionAttributes": "sns",
    "PublishBatch": "sns",
    "CreatePlatformApplication": "sns", "CreatePlatformEndpoint": "sns",
    "CreateRole": "iam", "GetRole": "iam", "ListRoles": "iam",
    "DeleteRole": "iam", "CreateUser": "iam", "GetUser": "iam",
    "ListUsers": "iam", "DeleteUser": "iam",
    "CreatePolicy": "iam", "GetPolicy": "iam", "DeletePolicy": "iam",
    "ListPolicies": "iam",
    "AttachRolePolicy": "iam", "DetachRolePolicy": "iam",
    "ListAttachedRolePolicies": "iam",
    "PutRolePolicy": "iam", "GetRolePolicy": "iam",
    "DeleteRolePolicy": "iam", "ListRolePolicies": "iam",
    "GetCallerIdentity": "sts", "AssumeRole": "sts",
    "GetSessionToken": "sts", "AssumeRoleWithWebIdentity": "sts",
    "PutMetricData": "monitoring", "GetMetricData": "monitoring",
    "ListMetrics": "monitoring", "PutMetricAlarm": "monitoring",
    "DescribeAlarms": "monitoring", "DeleteAlarms": "monitoring",
    "SendEmail": "ses", "SendRawEmail": "ses",
    "VerifyEmailIdentity": "ses", "ListIdentities": "ses",
    "CreateDBInstance": "rds", "DeleteDBInstance": "rds", "DescribeDBInstances": "rds",
    "CreateCacheCluster": "elasticache", "DeleteCacheCluster": "elasticache",
    "DescribeCacheClusters": "elasticache",
    "RunInstances": "ec2", "DescribeInstances": "ec2", "TerminateInstances": "ec2",
    "CreateSecurityGroup": "ec2", "DescribeSecurityGroups": "ec2",
    "CreateLoadBalancer": "elasticloadbalancing",
    "DescribeLoadBalancers": "elasticloadbalancing",
    "CreateStack": "cloudformation", "DescribeStacks": "cloudformation",
    "CreateVolume": "ec2", "DeleteVolume": "ec2", "DescribeVolumes": "ec2",
}

RANDOM_SUFFIX = st.from_regex(r"\.[A-Za-z]{1,30}", fullmatch=True)
HTTP_METHOD = st.sampled_from(["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"])
SAFE_PATH = st.from_regex(r"/[a-z0-9/\-]{0,50}", fullmatch=True)
SAFE_HEADER_VALUE = st.from_regex(r"[a-zA-Z0-9.\-]{0,50}", fullmatch=True)


# ---------------------------------------------------------------------------
# Property 1: Router X-Amz-Target Detection Consistency
# Feature: testing-coverage-gaps, Property 1: Router X-Amz-Target Detection Consistency
# ---------------------------------------------------------------------------

@settings(max_examples=100, deadline=None)
@given(
    pair=st.sampled_from(_TARGET_PAIRS),
    suffix=RANDOM_SUFFIX,
)
# Feature: testing-coverage-gaps, Property 1: Router X-Amz-Target Detection Consistency
def test_target_detection_consistency(pair, suffix):
    """For any valid target prefix + random suffix, detect_service returns the correct service."""
    # **Validates: Requirements 1.2**
    prefix, expected_service = pair
    target = prefix + suffix
    result = detect_service("POST", "/", {"x-amz-target": target}, {})
    assert result == expected_service, f"Target '{target}' → '{result}', expected '{expected_service}'"


# ---------------------------------------------------------------------------
# Property 2: Router Detection Idempotence
# Feature: testing-coverage-gaps, Property 2: Router Detection Idempotence
# ---------------------------------------------------------------------------

@settings(max_examples=100, deadline=None)
@given(
    method=HTTP_METHOD,
    path=SAFE_PATH,
    host=SAFE_HEADER_VALUE,
    target=SAFE_HEADER_VALUE,
)
# Feature: testing-coverage-gaps, Property 2: Router Detection Idempotence
def test_detection_idempotence(method, path, host, target):
    """Calling detect_service twice with the same inputs returns the same result."""
    # **Validates: Requirements 1.4**
    headers = {"host": host, "x-amz-target": target}
    query_params = {}
    result1 = detect_service(method, path, headers, query_params)
    result2 = detect_service(method, path, headers, query_params)
    assert result1 == result2, f"Idempotence violated: '{result1}' != '{result2}'"


# ---------------------------------------------------------------------------
# Property 3: Router Action-Based Fallback
# Feature: testing-coverage-gaps, Property 3: Router Action-Based Fallback
# ---------------------------------------------------------------------------

@settings(max_examples=100, deadline=None)
@given(
    action=st.sampled_from(list(_ACTION_SERVICE_MAP.keys())),
)
# Feature: testing-coverage-gaps, Property 3: Router Action-Based Fallback
def test_action_based_fallback(action):
    """For any Action from the action_service_map, detect_service returns the correct service."""
    # **Validates: Requirements 1.3**
    expected = _ACTION_SERVICE_MAP[action]
    # No X-Amz-Target header, no credential scope — only Action param
    result = detect_service("POST", "/", {}, {"Action": action})
    assert result == expected, f"Action '{action}' → '{result}', expected '{expected}'"
