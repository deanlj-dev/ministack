"""
CloudFormation provisioners — resource create/delete handlers for each AWS resource type.
"""

import io
import json
import logging
import os
import random
import string
import time
import zipfile
from collections import defaultdict

import ministack.services.acm as _acm
import ministack.services.alb as _alb
import ministack.services.apigateway as _apigateway
import ministack.services.apigateway_v1 as _apigw1
import ministack.services.athena as _athena
import ministack.services.cloudwatch as _cloudwatch
import ministack.services.cloudwatch_logs as _cw_logs
import ministack.services.cognito as _cognito
import ministack.services.dynamodb as _dynamodb
import ministack.services.ec2 as _ec2
import ministack.services.ecr as _ecr
import ministack.services.ecs as _ecs
import ministack.services.efs as _efs
import ministack.services.elasticache as _elasticache
import ministack.services.emr as _emr
import ministack.services.eventbridge as _eb
import ministack.services.firehose as _firehose
import ministack.services.glue as _glue
import ministack.services.iam_sts as _iam_sts
import ministack.services.kinesis as _kinesis
import ministack.services.kms as _kms
import ministack.services.lambda_svc as _lambda_svc
import ministack.services.rds as _rds
import ministack.services.route53 as _route53
import ministack.services.s3 as _s3
import ministack.services.secretsmanager as _secretsmanager
import ministack.services.sns as _sns
import ministack.services.sqs as _sqs
import ministack.services.ssm as _ssm
import ministack.services.stepfunctions as _stepfunctions
import ministack.services.waf as _waf
from ministack.core.account_context import get_account_id
from ministack.core.responses import new_uuid, now_iso

logger = logging.getLogger("cloudformation")

REGION = os.environ.get("MINISTACK_REGION", "us-east-1")


def _physical_name(stack_name: str, logical_id: str, *,
                   lowercase: bool = False, max_len: int = 128) -> str:
    """Generate an AWS-style physical resource name: {stack}-{logicalId}-{SUFFIX}.

    Matches the pattern AWS CloudFormation uses for auto-named resources so that
    local testing with CDK (which omits explicit names) produces names that are
    immediately traceable back to the stack and logical resource.
    """
    suffix = "".join(random.choices(string.ascii_uppercase + string.digits, k=13))
    base = f"{stack_name}-{logical_id}-{suffix}"
    if lowercase:
        base = base.lower()
    return base[:max_len]


# ===========================================================================
# Resource Provisioner Framework
# ===========================================================================

def _provision_resource(resource_type: str, logical_id: str, props: dict,
                        stack_name: str) -> tuple:
    """Provision a resource. Returns (physical_id, attributes)."""
    handler = _RESOURCE_HANDLERS.get(resource_type)
    if handler and "create" in handler:
        return handler["create"](logical_id, props, stack_name)
    # CloudFormation internal types are no-ops
    if resource_type.startswith("AWS::CloudFormation::"):
        logger.info("CloudFormation internal type %s for %s -- noop", resource_type, logical_id)
        noop_id = f"{stack_name}-{logical_id}-noop-{new_uuid()[:8]}"
        return noop_id, {}
    raise ValueError(f"Unsupported resource type: {resource_type}")


def _delete_resource(resource_type: str, physical_id: str, props: dict):
    """Delete a provisioned resource."""
    handler = _RESOURCE_HANDLERS.get(resource_type)
    if handler and "delete" in handler:
        handler["delete"](physical_id, props)
        return
    logger.warning("No delete handler for resource type %s (id=%s)",
                   resource_type, physical_id)


# ===========================================================================
# Resource Provisioners
# ===========================================================================

# --- S3 Bucket ---

def _s3_create(logical_id, props, stack_name):
    name = props.get("BucketName") or _physical_name(stack_name, logical_id, lowercase=True, max_len=63)
    _s3._buckets[name] = {
        "created": now_iso(),
        "objects": {},
        "region": REGION,
    }
    versioning = props.get("VersioningConfiguration", {})
    if versioning.get("Status") == "Enabled":
        _s3._bucket_versioning[name] = "Enabled"
    attrs = {
        "Arn": f"arn:aws:s3:::{name}",
        "DomainName": f"{name}.s3.amazonaws.com",
        "RegionalDomainName": f"{name}.s3.{REGION}.amazonaws.com",
        "WebsiteURL": f"http://{name}.s3-website-{REGION}.amazonaws.com",
    }
    return name, attrs


def _s3_delete(physical_id, props):
    _s3._buckets.pop(physical_id, None)
    _s3._bucket_versioning.pop(physical_id, None)
    _s3._bucket_policies.pop(physical_id, None)
    _s3._bucket_tags.pop(physical_id, None)
    _s3._bucket_encryption.pop(physical_id, None)
    _s3._bucket_lifecycle.pop(physical_id, None)
    _s3._bucket_cors.pop(physical_id, None)
    _s3._bucket_acl.pop(physical_id, None)
    _s3._bucket_notifications.pop(physical_id, None)


# --- SQS Queue ---

def _sqs_create(logical_id, props, stack_name):
    name = props.get("QueueName") or _physical_name(stack_name, logical_id, max_len=80)
    is_fifo = name.endswith(".fifo")
    url = f"http://{_sqs.DEFAULT_HOST}:{_sqs.DEFAULT_PORT}/{get_account_id()}/{name}"
    arn = f"arn:aws:sqs:{REGION}:{get_account_id()}:{name}"
    now_ts = str(int(time.time()))

    attributes = {
        "QueueArn": arn,
        "CreatedTimestamp": now_ts,
        "LastModifiedTimestamp": now_ts,
        "VisibilityTimeout": str(props.get("VisibilityTimeout", "30")),
        "MaximumMessageSize": str(props.get("MaximumMessageSize", "262144")),
        "MessageRetentionPeriod": str(props.get("MessageRetentionPeriod", "345600")),
        "DelaySeconds": str(props.get("DelaySeconds", "0")),
        "ReceiveMessageWaitTimeSeconds": str(props.get("ReceiveMessageWaitTimeSeconds", "0")),
    }
    if is_fifo:
        attributes["FifoQueue"] = "true"
        if props.get("ContentBasedDeduplication"):
            attributes["ContentBasedDeduplication"] = str(props["ContentBasedDeduplication"]).lower()

    queue = {
        "name": name,
        "url": url,
        "is_fifo": is_fifo,
        "attributes": attributes,
        "messages": [],
        "tags": {},
        "dedup_cache": {},
        "fifo_seq": 0,
    }
    _sqs._queues[url] = queue
    _sqs._queue_name_to_url[name] = url
    return url, {"Arn": arn, "QueueName": name, "QueueUrl": url}


def _sqs_delete(physical_id, props):
    queue = _sqs._queues.pop(physical_id, None)
    if queue:
        _sqs._queue_name_to_url.pop(queue.get("name", ""), None)


# --- SNS Topic ---

def _sns_create(logical_id, props, stack_name):
    name = props.get("TopicName") or _physical_name(stack_name, logical_id, max_len=256)
    arn = f"arn:aws:sns:{REGION}:{get_account_id()}:{name}"
    default_policy = json.dumps({
        "Version": "2008-10-17",
        "Id": "__default_policy_ID",
        "Statement": [{
            "Sid": "__default_statement_ID",
            "Effect": "Allow",
            "Principal": {"AWS": "*"},
            "Action": ["SNS:Publish", "SNS:Subscribe", "SNS:Receive"],
            "Resource": arn,
        }],
    })
    _sns._topics[arn] = {
        "name": name,
        "arn": arn,
        "attributes": {
            "TopicArn": arn,
            "DisplayName": props.get("DisplayName", name),
            "Owner": get_account_id(),
            "Policy": default_policy,
            "SubscriptionsConfirmed": "0",
            "SubscriptionsPending": "0",
            "SubscriptionsDeleted": "0",
            "EffectiveDeliveryPolicy": json.dumps({
                "http": {
                    "defaultHealthyRetryPolicy": {
                        "minDelayTarget": 20,
                        "maxDelayTarget": 20,
                        "numRetries": 3,
                    }
                }
            }),
        },
        "subscriptions": [],
        "messages": [],
        "tags": {},
    }

    # Handle Subscription property
    subscriptions = props.get("Subscription", [])
    for sub_def in subscriptions:
        protocol = sub_def.get("Protocol", "")
        endpoint = sub_def.get("Endpoint", "")
        sub_arn = f"{arn}:{new_uuid()}"
        sub = {
            "arn": sub_arn,
            "topic_arn": arn,
            "protocol": protocol,
            "endpoint": endpoint,
            "confirmed": protocol not in ("http", "https"),
            "owner": get_account_id(),
            "attributes": {},
        }
        _sns._topics[arn]["subscriptions"].append(sub)
        _sns._sub_arn_to_topic[sub_arn] = arn

    return arn, {"TopicArn": arn, "TopicName": name}


def _sns_delete(physical_id, props):
    topic = _sns._topics.pop(physical_id, None)
    if topic:
        for sub in topic.get("subscriptions", []):
            _sns._sub_arn_to_topic.pop(sub.get("arn", ""), None)


# --- SNS Subscription (standalone) ---

def _sns_sub_create(logical_id, props, stack_name):
    topic_arn = props.get("TopicArn", "")
    protocol = props.get("Protocol", "")
    endpoint = props.get("Endpoint", "")
    topic = _sns._topics.get(topic_arn)
    if not topic:
        sub_arn = f"{topic_arn}:{new_uuid()}"
        return sub_arn, {"SubscriptionArn": sub_arn}

    sub_arn = f"{topic_arn}:{new_uuid()}"
    sub = {
        "arn": sub_arn,
        "topic_arn": topic_arn,
        "protocol": protocol,
        "endpoint": endpoint,
        "confirmed": protocol not in ("http", "https"),
        "owner": get_account_id(),
        "attributes": {},
    }
    topic["subscriptions"].append(sub)
    _sns._sub_arn_to_topic[sub_arn] = topic_arn
    return sub_arn, {"SubscriptionArn": sub_arn}


def _sns_sub_delete(physical_id, props):
    topic_arn = _sns._sub_arn_to_topic.pop(physical_id, None)
    if topic_arn:
        topic = _sns._topics.get(topic_arn)
        if topic:
            topic["subscriptions"] = [
                s for s in topic["subscriptions"] if s["arn"] != physical_id
            ]


# --- DynamoDB Table ---

def _ddb_create(logical_id, props, stack_name):
    name = props.get("TableName") or _physical_name(stack_name, logical_id, max_len=255)
    arn = f"arn:aws:dynamodb:{REGION}:{get_account_id()}:table/{name}"

    key_schema = props.get("KeySchema", [])
    pk_name = None
    sk_name = None
    for ks in key_schema:
        if ks.get("KeyType") == "HASH":
            pk_name = ks.get("AttributeName")
        elif ks.get("KeyType") == "RANGE":
            sk_name = ks.get("AttributeName")

    attr_defs = props.get("AttributeDefinitions", [])
    gsis = props.get("GlobalSecondaryIndexes", [])
    lsis = props.get("LocalSecondaryIndexes", [])

    stream_spec = props.get("StreamSpecification", {})
    stream_enabled = stream_spec.get("StreamEnabled", False)
    stream_arn = f"{arn}/stream/{now_iso()}" if stream_enabled else None

    billing = props.get("BillingMode", "PROVISIONED")

    table = {
        "TableName": name,
        "TableArn": arn,
        "TableId": new_uuid(),
        "TableStatus": "ACTIVE",
        "CreationDateTime": time.time(),
        "KeySchema": key_schema,
        "AttributeDefinitions": attr_defs,
        "ProvisionedThroughput": props.get("ProvisionedThroughput", {
            "ReadCapacityUnits": 5,
            "WriteCapacityUnits": 5,
        }),
        "BillingModeSummary": {"BillingMode": billing},
        "pk_name": pk_name,
        "sk_name": sk_name,
        "items": defaultdict(dict),
        "ItemCount": 0,
        "TableSizeBytes": 0,
        "GlobalSecondaryIndexes": gsis,
        "LocalSecondaryIndexes": lsis,
        "StreamSpecification": stream_spec if stream_enabled else None,
        "LatestStreamArn": stream_arn,
        "LatestStreamLabel": now_iso() if stream_enabled else None,
        "DeletionProtectionEnabled": props.get("DeletionProtectionEnabled", False),
        "SSEDescription": None,
        "Tags": [],
    }
    _dynamodb._tables[name] = table

    attrs = {"Arn": arn}
    if stream_arn:
        attrs["StreamArn"] = stream_arn
    return name, attrs


def _ddb_delete(physical_id, props):
    _dynamodb._tables.pop(physical_id, None)


# --- Lambda Function ---

def _zip_inline(source: str | None, handler: str) -> bytes | None:
    """Wrap inline ZipFile source code into a real zip archive."""
    if not source:
        return None
    module = handler.split(".")[0] if handler and "." in handler else "index"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{module}.py", source)
    return buf.getvalue()


def _lambda_create(logical_id, props, stack_name):
    name = props.get("FunctionName") or _physical_name(stack_name, logical_id, max_len=64)
    arn = f"arn:aws:lambda:{REGION}:{get_account_id()}:function:{name}"
    runtime = props.get("Runtime", "python3.9")
    handler = props.get("Handler", "index.handler")
    role = props.get("Role", f"arn:aws:iam::{get_account_id()}:role/dummy-role")
    timeout = int(props.get("Timeout", 3))
    memory = int(props.get("MemorySize", 128))
    env_vars = props.get("Environment", {}).get("Variables", {})
    description = props.get("Description", "")
    layers = props.get("Layers", [])
    code = props.get("Code", {})

    func = {
        "config": {
            "FunctionName": name,
            "FunctionArn": arn,
            "Runtime": runtime,
            "Role": role,
            "Handler": handler,
            "Description": description,
            "Timeout": timeout,
            "MemorySize": memory,
            "LastModified": now_iso(),
            "CodeSha256": "cfn-deployed",
            "Version": "$LATEST",
            "Environment": {"Variables": env_vars},
            "Layers": [{"Arn": l} if isinstance(l, str) else l for l in layers],
            "State": "Active",
            "LastUpdateStatus": "Successful",
            "PackageType": "Zip",
            "Architectures": props.get("Architectures", ["x86_64"]),
            "EphemeralStorage": {"Size": props.get("EphemeralStorage", {}).get("Size", 512)},
            "TracingConfig": props.get("TracingConfig", {"Mode": "PassThrough"}),
            "RevisionId": new_uuid(),
        },
        "code_zip": _zip_inline(code.get("ZipFile"), handler),
        "code_s3_bucket": code.get("S3Bucket"),
        "code_s3_key": code.get("S3Key"),
        "versions": {},
        "next_version": 1,
        "tags": {},
        "policy": {"Version": "2012-10-17", "Id": "default", "Statement": []},
        "aliases": {},
        "concurrency": None,
        "provisioned_concurrency": {},
    }
    _lambda_svc._functions[name] = func
    return name, {"Arn": arn}


def _lambda_delete(physical_id, props):
    _lambda_svc._functions.pop(physical_id, None)


# --- IAM Role ---

def _iam_role_create(logical_id, props, stack_name):
    name = props.get("RoleName") or _physical_name(stack_name, logical_id, max_len=64)
    arn = f"arn:aws:iam::{get_account_id()}:role/{name}"
    role_id = "AROA" + new_uuid().replace("-", "")[:17].upper()
    assume_doc = props.get("AssumeRolePolicyDocument", {})
    if isinstance(assume_doc, dict):
        assume_doc = json.dumps(assume_doc)

    role = {
        "RoleName": name,
        "Arn": arn,
        "RoleId": role_id,
        "CreateDate": now_iso(),
        "Path": props.get("Path", "/"),
        "AssumeRolePolicyDocument": assume_doc,
        "Description": props.get("Description", ""),
        "MaxSessionDuration": int(props.get("MaxSessionDuration", 3600)),
        "AttachedPolicies": [],
        "InlinePolicies": {},
        "Tags": [],
    }

    # ManagedPolicyArns
    managed = props.get("ManagedPolicyArns", [])
    for policy_arn in managed:
        role["AttachedPolicies"].append({
            "PolicyName": policy_arn.split("/")[-1],
            "PolicyArn": policy_arn,
        })

    # Inline Policies
    policies = props.get("Policies", [])
    for pol in policies:
        pol_name = pol.get("PolicyName", "")
        pol_doc = pol.get("PolicyDocument", {})
        if isinstance(pol_doc, dict):
            pol_doc = json.dumps(pol_doc)
        role["InlinePolicies"][pol_name] = pol_doc

    # Tags
    tags = props.get("Tags", [])
    for t in tags:
        role["Tags"].append({"Key": t.get("Key", ""), "Value": t.get("Value", "")})

    _iam_sts._roles[name] = role
    return name, {"Arn": arn, "RoleId": role_id}


def _iam_role_delete(physical_id, props):
    _iam_sts._roles.pop(physical_id, None)


# --- IAM Policy ---

def _iam_policy_create(logical_id, props, stack_name):
    name = props.get("PolicyName") or _physical_name(stack_name, logical_id, max_len=128)
    path = props.get("Path", "/")
    arn = f"arn:aws:iam::{get_account_id()}:policy{path}{name}"
    pol_doc = props.get("PolicyDocument", {})
    if isinstance(pol_doc, dict):
        pol_doc = json.dumps(pol_doc)

    policy = {
        "PolicyName": name,
        "PolicyId": new_uuid().replace("-", "")[:21].upper(),
        "Arn": arn,
        "Path": path,
        "DefaultVersionId": "v1",
        "AttachmentCount": 0,
        "IsAttachable": True,
        "CreateDate": now_iso(),
        "UpdateDate": now_iso(),
        "Description": props.get("Description", ""),
        "Versions": [{
            "VersionId": "v1",
            "IsDefaultVersion": True,
            "Document": pol_doc,
            "CreateDate": now_iso(),
        }],
        "Tags": [],
    }
    _iam_sts._policies[arn] = policy

    # Attach to roles if Roles property specified
    roles = props.get("Roles", [])
    for role_name in roles:
        role = _iam_sts._roles.get(role_name)
        if role:
            role["AttachedPolicies"].append({
                "PolicyName": name,
                "PolicyArn": arn,
            })
            policy["AttachmentCount"] += 1

    return arn, {"PolicyArn": arn}


def _iam_policy_delete(physical_id, props):
    _iam_sts._policies.pop(physical_id, None)


# --- IAM InstanceProfile ---

def _iam_ip_create(logical_id, props, stack_name):
    name = props.get("InstanceProfileName") or _physical_name(stack_name, logical_id, max_len=128)
    path = props.get("Path", "/")
    arn = f"arn:aws:iam::{get_account_id()}:instance-profile{path}{name}"
    ip_id = new_uuid().replace("-", "")[:21].upper()

    roles = []
    for rname in props.get("Roles", []):
        role = _iam_sts._roles.get(rname)
        if role:
            roles.append(role)

    profile = {
        "InstanceProfileName": name,
        "InstanceProfileId": ip_id,
        "Arn": arn,
        "Path": path,
        "Roles": roles,
        "CreateDate": now_iso(),
        "Tags": [],
    }
    _iam_sts._instance_profiles[name] = profile
    return arn, {"Arn": arn}


def _iam_ip_delete(physical_id, props):
    # physical_id is the ARN -- find the name
    for name, ip in list(_iam_sts._instance_profiles.items()):
        if ip.get("Arn") == physical_id:
            _iam_sts._instance_profiles.pop(name, None)
            return


# --- SSM Parameter ---

def _ssm_create(logical_id, props, stack_name):
    name = props.get("Name") or f"/{stack_name}/{logical_id}"
    ptype = props.get("Type", "String")
    value = props.get("Value", "")
    description = props.get("Description", "")
    # ARN: no extra slash if name starts with /
    param_arn = f"arn:aws:ssm:{REGION}:{get_account_id()}:parameter{name}"

    now = now_iso()
    _ssm._parameters[name] = {
        "Name": name,
        "Type": ptype,
        "Value": value,
        "Version": 1,
        "LastModifiedDate": now,
        "ARN": param_arn,
        "DataType": "text",
        "Description": description,
        "Tier": props.get("Tier", "Standard"),
        "AllowedPattern": props.get("AllowedPattern", ""),
        "Tags": [],
    }
    return name, {"Type": ptype, "Value": value}


def _ssm_delete(physical_id, props):
    _ssm._parameters.pop(physical_id, None)


# --- CloudWatch Logs LogGroup ---

def _cwlogs_create(logical_id, props, stack_name):
    name = props.get("LogGroupName") or f"/aws/cloudformation/{stack_name}/{logical_id}"
    arn = f"arn:aws:logs:{REGION}:{get_account_id()}:log-group:{name}:*"
    retention = props.get("RetentionInDays")

    _cw_logs._log_groups[name] = {
        "arn": arn,
        "creationTime": int(time.time() * 1000),
        "retentionInDays": int(retention) if retention else None,
        "tags": {},
        "streams": {},
        "subscriptionFilters": {},
    }
    return name, {"Arn": arn}


def _cwlogs_delete(physical_id, props):
    _cw_logs._log_groups.pop(physical_id, None)


# --- EventBridge Rule ---

def _eb_rule_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id, max_len=64)
    bus = props.get("EventBusName", "default")
    key = f"{name}|{bus}"
    arn = f"arn:aws:events:{REGION}:{get_account_id()}:rule/{bus}/{name}"

    _eb._rules[key] = {
        "Name": name,
        "Arn": arn,
        "EventBusName": bus,
        "State": props.get("State", "ENABLED"),
        "Description": props.get("Description", ""),
        "ScheduleExpression": props.get("ScheduleExpression", ""),
        "EventPattern": json.dumps(props["EventPattern"]) if isinstance(props.get("EventPattern"), dict) else props.get("EventPattern", ""),
        "RoleArn": props.get("RoleArn", ""),
    }

    targets = props.get("Targets", [])
    _eb._targets[key] = []
    for t in targets:
        _eb._targets[key].append({
            "Id": t.get("Id", ""),
            "Arn": t.get("Arn", ""),
            "RoleArn": t.get("RoleArn", ""),
            "Input": t.get("Input", ""),
            "InputPath": t.get("InputPath", ""),
        })

    return name, {"Arn": arn}


def _eb_rule_delete(physical_id, props):
    bus = props.get("EventBusName", "default")
    key = f"{physical_id}|{bus}"
    _eb._rules.pop(key, None)
    _eb._targets.pop(key, None)


# --- SecretsManager Secret ---

def _secretsmanager_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    arn = f"arn:aws:secretsmanager:{REGION}:{get_account_id()}:secret:{name}-{new_uuid()[:6]}"
    vid = new_uuid()
    now = time.time()
    _secretsmanager._secrets[name] = {
        "ARN": arn,
        "Name": name,
        "Description": props.get("Description", ""),
        "Tags": list(props.get("Tags", [])),
        "CreatedDate": now,
        "LastChangedDate": now,
        "LastAccessedDate": None,
        "DeletedDate": None,
        "RotationEnabled": False,
        "RotationLambdaARN": None,
        "RotationRules": None,
        "KmsKeyId": props.get("KmsKeyId"),
        "ReplicationStatus": [],
        "Versions": {
            vid: {
                "SecretString": props.get("SecretString"),
                "SecretBinary": None,
                "CreatedDate": now,
                "Stages": ["AWSCURRENT"],
            }
        },
    }
    return arn, {"Arn": arn}


def _secretsmanager_delete(physical_id, props):
    # physical_id is the ARN — find the name
    for name, s in list(_secretsmanager._secrets.items()):
        if s["ARN"] == physical_id:
            _secretsmanager._secrets.pop(name, None)
            _secretsmanager._resource_policies.pop(name, None)
            return


# --- Kinesis Stream ---

def _kinesis_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    shard_count = int(props.get("ShardCount", 1))
    arn = f"arn:aws:kinesis:{REGION}:{get_account_id()}:stream/{name}"
    mode = props.get("StreamModeDetails", {}).get("StreamMode", "PROVISIONED")
    _kinesis._streams[name] = {
        "StreamName": name,
        "StreamARN": arn,
        "StreamStatus": "ACTIVE",
        "StreamModeDetails": {"StreamMode": mode},
        "RetentionPeriodHours": int(props.get("RetentionPeriodHours", 24)),
        "shards": _kinesis._build_shards(shard_count),
        "tags": {},
        "CreationTimestamp": time.time(),
        "EncryptionType": "NONE",
    }
    return name, {"Arn": arn}


def _kinesis_delete(physical_id, props):
    _kinesis._streams.pop(physical_id, None)


# --- CloudWatch Alarm ---

def _cw_alarm_create(logical_id, props, stack_name):
    name = props.get("AlarmName") or _physical_name(stack_name, logical_id)
    arn = f"arn:aws:cloudwatch:{REGION}:{get_account_id()}:alarm:{name}"
    _cloudwatch._alarms[name] = {
        "AlarmName": name,
        "AlarmArn": arn,
        "AlarmDescription": props.get("AlarmDescription", ""),
        "MetricName": props.get("MetricName"),
        "Namespace": props.get("Namespace"),
        "Statistic": props.get("Statistic", "Average"),
        "ExtendedStatistic": props.get("ExtendedStatistic"),
        "Period": int(props.get("Period", 60)),
        "EvaluationPeriods": int(props.get("EvaluationPeriods", 1)),
        "DatapointsToAlarm": int(props.get("DatapointsToAlarm") or props.get("EvaluationPeriods", 1)),
        "Threshold": float(props.get("Threshold", 0)),
        "ComparisonOperator": props.get("ComparisonOperator"),
        "TreatMissingData": props.get("TreatMissingData", "missing"),
        "StateValue": "INSUFFICIENT_DATA",
        "StateReason": "Unchecked: Initial alarm creation",
        "StateUpdatedTimestamp": time.time(),
        "ActionsEnabled": props.get("ActionsEnabled", True),
        "AlarmActions": props.get("AlarmActions", []),
        "OKActions": props.get("OKActions", []),
        "InsufficientDataActions": props.get("InsufficientDataActions", []),
        "Dimensions": props.get("Dimensions", []),
        "Unit": props.get("Unit"),
        "AlarmConfigurationUpdatedTimestamp": time.time(),
    }
    return name, {"Arn": arn}


def _cw_alarm_delete(physical_id, props):
    _cloudwatch._alarms.pop(physical_id, None)


# --- CloudWatch Dashboard ---

def _cw_dashboard_create(logical_id, props, stack_name):
    name = props.get("DashboardName") or _physical_name(stack_name, logical_id)
    body = props.get("DashboardBody", "")
    _cloudwatch._dashboards[name] = {
        "DashboardName": name,
        "DashboardBody": body,
        "DashboardArn": f"arn:aws:cloudwatch::{get_account_id()}:dashboard/{name}",
        "LastModified": time.time(),
        "Size": len(body),
    }
    return name, {}


def _cw_dashboard_delete(physical_id, props):
    _cloudwatch._dashboards.pop(physical_id, None)


# --- ACM Certificate ---

def _acm_create(logical_id, props, stack_name):
    domain = props.get("DomainName", "example.com")
    arn = _acm._cert_arn()
    sans = props.get("SubjectAlternativeNames", [domain])
    if domain not in sans:
        sans = [domain] + sans
    method = props.get("ValidationMethod", "DNS")
    now = now_iso()
    _acm._certificates[arn] = {
        "CertificateArn": arn,
        "DomainName": domain,
        "SubjectAlternativeNames": sans,
        "Status": "ISSUED",
        "Type": "AMAZON_ISSUED",
        "CreatedAt": now,
        "IssuedAt": now,
        "NotBefore": now,
        "NotAfter": now,
        "DomainValidationOptions": [
            {"DomainName": d, "ValidationMethod": method, "ValidationStatus": "SUCCESS"}
            for d in sans
        ],
        "ValidationMethod": method,
        "Tags": list(props.get("Tags", [])),
        "Options": {},
    }
    return arn, {"Arn": arn}


def _acm_delete(physical_id, props):
    _acm._certificates.pop(physical_id, None)


# --- WAFv2 WebACL ---

def _waf_webacl_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    uid = new_uuid()
    arn = _waf._acl_arn(name, uid)
    lock_token = new_uuid()
    _waf._web_acls[uid] = {
        "ARN": arn, "Id": uid, "Name": name,
        "Description": props.get("Description", ""),
        "DefaultAction": props.get("DefaultAction", {"Allow": {}}),
        "Rules": props.get("Rules", []),
        "VisibilityConfig": props.get("VisibilityConfig", {}),
        "Capacity": 0,
        "LockToken": lock_token,
        "Scope": props.get("Scope", "REGIONAL"),
    }
    _waf._waf_tags[arn] = list(props.get("Tags", []))
    return arn, {"Arn": arn, "Id": uid}


def _waf_webacl_delete(physical_id, props):
    # physical_id is the ARN — find the uid
    for uid, acl in list(_waf._web_acls.items()):
        if acl["ARN"] == physical_id:
            _waf._web_acls.pop(uid, None)
            _waf._waf_tags.pop(physical_id, None)
            return


# --- WAFv2 IPSet ---

def _waf_ipset_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    uid = new_uuid()
    arn = _waf._ipset_arn(name, uid)
    lock_token = new_uuid()
    _waf._ip_sets[uid] = {
        "ARN": arn, "Id": uid, "Name": name,
        "Description": props.get("Description", ""),
        "IPAddressVersion": props.get("IPAddressVersion", "IPV4"),
        "Addresses": props.get("Addresses", []),
        "LockToken": lock_token,
        "Scope": props.get("Scope", "REGIONAL"),
    }
    _waf._waf_tags[arn] = list(props.get("Tags", []))
    return arn, {"Arn": arn, "Id": uid}


def _waf_ipset_delete(physical_id, props):
    for uid, ipset in list(_waf._ip_sets.items()):
        if ipset["ARN"] == physical_id:
            _waf._ip_sets.pop(uid, None)
            _waf._waf_tags.pop(physical_id, None)
            return


# --- WAFv2 RuleGroup ---

def _waf_rulegroup_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    uid = new_uuid()
    arn = _waf._rg_arn(name, uid)
    lock_token = new_uuid()
    _waf._rule_groups[uid] = {
        "ARN": arn, "Id": uid, "Name": name,
        "Description": props.get("Description", ""),
        "Capacity": props.get("Capacity", 0),
        "Rules": props.get("Rules", []),
        "VisibilityConfig": props.get("VisibilityConfig", {}),
        "LockToken": lock_token,
        "Scope": props.get("Scope", "REGIONAL"),
    }
    _waf._waf_tags[arn] = list(props.get("Tags", []))
    return arn, {"Arn": arn, "Id": uid}


def _waf_rulegroup_delete(physical_id, props):
    for uid, rg in list(_waf._rule_groups.items()):
        if rg["ARN"] == physical_id:
            _waf._rule_groups.pop(uid, None)
            _waf._waf_tags.pop(physical_id, None)
            return


# --- Step Functions StateMachine ---

def _sfn_create(logical_id, props, stack_name):
    name = props.get("StateMachineName") or _physical_name(stack_name, logical_id)
    arn = f"arn:aws:states:{REGION}:{get_account_id()}:stateMachine:{name}"
    definition = props.get("DefinitionString") or json.dumps(props.get("Definition", {}))
    role_arn = props.get("RoleArn", f"arn:aws:iam::{get_account_id()}:role/StepFunctionsRole")
    ts = now_iso()
    _stepfunctions._state_machines[arn] = {
        "stateMachineArn": arn,
        "name": name,
        "definition": definition,
        "roleArn": role_arn,
        "type": props.get("StateMachineType", "STANDARD"),
        "creationDate": ts,
        "status": "ACTIVE",
        "loggingConfiguration": props.get(
            "LoggingConfiguration",
            {"level": "OFF", "includeExecutionData": False}),
    }
    tags = props.get("Tags", [])
    if tags:
        _stepfunctions._tags[arn] = list(tags)
    return arn, {"Arn": arn, "Name": name}


def _sfn_delete(physical_id, props):
    _stepfunctions._state_machines.pop(physical_id, None)
    _stepfunctions._tags.pop(physical_id, None)
    # Clean up executions for this state machine
    stale = [k for k, v in _stepfunctions._executions.items() if v.get("stateMachineArn") == physical_id]
    for k in stale:
        _stepfunctions._executions.pop(k, None)


# ===========================================================================
# ECR Provisioners
# ===========================================================================

def _ecr_create(logical_id, props, stack_name):
    name = props.get("RepositoryName") or _physical_name(stack_name, logical_id, lowercase=True)
    repo = {
        "repositoryArn": _ecr._repo_arn(name),
        "registryId": _ecr._registry_id(),
        "repositoryName": name,
        "repositoryUri": _ecr._repo_uri(name),
        "createdAt": time.time(),
        "imageTagMutability": props.get("ImageTagMutability", "MUTABLE"),
        "imageScanningConfiguration": props.get("ImageScanningConfiguration", {"scanOnPush": False}),
        "encryptionConfiguration": props.get("EncryptionConfiguration", {"encryptionType": "AES256"}),
        "tags": props.get("Tags", []),
    }
    _ecr._repositories[name] = repo
    _ecr._images[name] = []
    return name, {"Arn": repo["repositoryArn"], "RepositoryUri": repo["repositoryUri"]}


def _ecr_delete(physical_id, props):
    _ecr._repositories.pop(physical_id, None)
    _ecr._images.pop(physical_id, None)
    _ecr._lifecycle_policies.pop(physical_id, None)
    _ecr._repo_policies.pop(physical_id, None)


# ===========================================================================
# ECS Provisioners
# ===========================================================================

def _ecs_cluster_create(logical_id, props, stack_name):
    name = props.get("ClusterName") or _physical_name(stack_name, logical_id)
    arn = f"arn:aws:ecs:{REGION}:{get_account_id()}:cluster/{name}"
    _ecs._clusters[name] = {
        "clusterArn": arn,
        "clusterName": name,
        "status": "ACTIVE",
        "registeredContainerInstancesCount": 0,
        "runningTasksCount": 0,
        "pendingTasksCount": 0,
        "activeServicesCount": 0,
        "tags": props.get("Tags", []),
        "settings": props.get("ClusterSettings", [
            {"name": "containerInsights", "value": "disabled"},
        ]),
        "capacityProviders": props.get("CapacityProviders", []),
        "defaultCapacityProviderStrategy": props.get("DefaultCapacityProviderStrategy", []),
        "statistics": [],
        "attachments": [],
        "attachmentsStatus": "",
    }
    return arn, {"Arn": arn}


def _ecs_cluster_delete(physical_id, props):
    # physical_id is the ARN; extract cluster name
    name = physical_id.rsplit("/", 1)[-1] if "/" in physical_id else physical_id
    cluster = _ecs._clusters.pop(name, None)
    if cluster:
        _ecs._tags.pop(cluster["clusterArn"], None)


def _ecs_taskdef_create(logical_id, props, stack_name):
    family = props.get("Family") or _physical_name(stack_name, logical_id)
    container_defs = props.get("ContainerDefinitions", [])
    for cdef in container_defs:
        cdef.setdefault("cpu", 0)
        cdef.setdefault("memory", 0)
        cdef.setdefault("memoryReservation", 0)
        cdef.setdefault("essential", True)
        cdef.setdefault("portMappings", [])
        cdef.setdefault("environment", [])
        cdef.setdefault("mountPoints", [])
        cdef.setdefault("volumesFrom", [])
        cdef.setdefault("logConfiguration", None)

    rev = _ecs._task_def_latest.get(family, 0) + 1
    _ecs._task_def_latest[family] = rev
    td_key = f"{family}:{rev}"
    arn = f"arn:aws:ecs:{REGION}:{get_account_id()}:task-definition/{td_key}"

    compat = props.get("RequiresCompatibilities", ["EC2"])
    network_mode = props.get("NetworkMode", "awsvpc" if "FARGATE" in compat else "bridge")

    _ecs._task_defs[td_key] = {
        "taskDefinitionArn": arn,
        "family": family,
        "revision": rev,
        "status": "ACTIVE",
        "containerDefinitions": container_defs,
        "volumes": props.get("Volumes", []),
        "placementConstraints": props.get("PlacementConstraints", []),
        "networkMode": network_mode,
        "requiresCompatibilities": compat,
        "cpu": props.get("Cpu", "256"),
        "memory": props.get("Memory", "512"),
        "executionRoleArn": props.get("ExecutionRoleArn", ""),
        "taskRoleArn": props.get("TaskRoleArn", ""),
        "registeredAt": now_iso(),
        "registeredBy": f"arn:aws:iam::{get_account_id()}:root",
        "compatibilities": compat + (["EC2"] if "FARGATE" in compat and "EC2" not in compat else []),
    }
    return arn, {"Arn": arn}


def _ecs_taskdef_delete(physical_id, props):
    # physical_id is the ARN; extract family:rev key
    key = physical_id.rsplit("/", 1)[-1] if "/" in physical_id else physical_id
    td = _ecs._task_defs.get(key)
    if td:
        td["status"] = "INACTIVE"
        _ecs._tags.pop(physical_id, None)


def _ecs_service_create(logical_id, props, stack_name):
    cluster_ref = props.get("Cluster", "default")
    cluster_name = cluster_ref.rsplit("/", 1)[-1] if "/" in cluster_ref else cluster_ref
    name = props.get("ServiceName") or _physical_name(stack_name, logical_id)
    svc_key = f"{cluster_name}/{name}"
    arn = f"arn:aws:ecs:{REGION}:{get_account_id()}:service/{cluster_name}/{name}"
    td_ref = props.get("TaskDefinition", "")
    desired = props.get("DesiredCount", 1)
    ts = now_iso()

    _ecs._services[svc_key] = {
        "serviceArn": arn,
        "serviceName": name,
        "clusterArn": f"arn:aws:ecs:{REGION}:{get_account_id()}:cluster/{cluster_name}",
        "taskDefinition": td_ref,
        "desiredCount": desired,
        "runningCount": desired,
        "pendingCount": 0,
        "status": "ACTIVE",
        "launchType": props.get("LaunchType", "EC2"),
        "networkConfiguration": props.get("NetworkConfiguration", {}),
        "loadBalancers": props.get("LoadBalancers", []),
        "deployments": [],
        "events": [],
        "createdAt": ts,
        "tags": props.get("Tags", []),
    }
    return arn, {"Arn": arn}


def _ecs_service_delete(physical_id, props):
    # physical_id is the ARN; extract cluster/service key
    parts = physical_id.rsplit("/", 2)
    if len(parts) >= 2:
        svc_key = f"{parts[-2]}/{parts[-1]}"
    else:
        svc_key = physical_id
    _ecs._services.pop(svc_key, None)
    _ecs._tags.pop(physical_id, None)


# ===========================================================================
# RDS Provisioners
# ===========================================================================

def _rds_instance_create(logical_id, props, stack_name):
    db_id = props.get("DBInstanceIdentifier") or _physical_name(stack_name, logical_id, lowercase=True)
    engine = props.get("Engine", "postgres")
    engine_version = props.get("EngineVersion", "15.4")
    port = int(props.get("Port", 5432))
    arn = f"arn:aws:rds:{REGION}:{get_account_id()}:db:{db_id}"
    endpoint_host = "localhost"

    instance = {
        "DBInstanceIdentifier": db_id,
        "DBInstanceClass": props.get("DBInstanceClass", "db.t3.micro"),
        "Engine": engine,
        "EngineVersion": engine_version,
        "DBInstanceStatus": "available",
        "MasterUsername": props.get("MasterUsername", "admin"),
        "DBName": props.get("DBName", ""),
        "Endpoint": {
            "Address": endpoint_host,
            "Port": port,
            "HostedZoneId": "Z2R2ITUGPM61AM",
        },
        "AllocatedStorage": int(props.get("AllocatedStorage", 20)),
        "DBInstanceArn": arn,
        "DbiResourceId": f"db-{new_uuid().replace('-', '')[:20].upper()}",
        "StorageType": props.get("StorageType", "gp2"),
        "MultiAZ": props.get("MultiAZ", False),
        "AvailabilityZone": props.get("AvailabilityZone", f"{REGION}a"),
        "DBClusterIdentifier": props.get("DBClusterIdentifier", ""),
        "TagList": props.get("Tags", []),
    }
    _rds._instances[db_id] = instance
    return db_id, {
        "Endpoint.Address": endpoint_host,
        "Endpoint.Port": str(port),
        "Arn": arn,
    }


def _rds_instance_delete(physical_id, props):
    instance = _rds._instances.pop(physical_id, None)
    if instance:
        _rds._tags.pop(instance.get("DBInstanceArn", ""), None)


def _rds_cluster_create(logical_id, props, stack_name):
    cluster_id = props.get("DBClusterIdentifier") or _physical_name(stack_name, logical_id, lowercase=True)
    engine = props.get("Engine", "aurora-postgresql")
    engine_version = props.get("EngineVersion", "15.4")
    port = int(props.get("Port", 5432))
    arn = f"arn:aws:rds:{REGION}:{get_account_id()}:cluster:{cluster_id}"
    unique_suffix = new_uuid()[:8]
    endpoint = f"{cluster_id}.cluster-{unique_suffix}.{REGION}.rds.amazonaws.com"

    _rds._clusters[cluster_id] = {
        "DBClusterIdentifier": cluster_id,
        "DBClusterArn": arn,
        "Engine": engine,
        "EngineVersion": engine_version,
        "Status": "available",
        "MasterUsername": props.get("MasterUsername", "admin"),
        "DatabaseName": props.get("DatabaseName", ""),
        "Endpoint": endpoint,
        "ReaderEndpoint": f"{cluster_id}.cluster-ro-{unique_suffix}.{REGION}.rds.amazonaws.com",
        "Port": port,
        "AvailabilityZones": props.get("AvailabilityZones", [f"{REGION}a", f"{REGION}b", f"{REGION}c"]),
        "DBClusterMembers": [],
        "TagList": props.get("Tags", []),
        "DbClusterResourceId": f"cluster-{new_uuid().replace('-', '')[:20].upper()}",
    }
    return cluster_id, {
        "Endpoint.Address": endpoint,
        "Endpoint.Port": str(port),
        "Arn": arn,
    }


def _rds_cluster_delete(physical_id, props):
    cluster = _rds._clusters.pop(physical_id, None)
    if cluster:
        _rds._tags.pop(cluster.get("DBClusterArn", ""), None)


def _rds_subnet_group_create(logical_id, props, stack_name):
    name = props.get("DBSubnetGroupName") or _physical_name(stack_name, logical_id, lowercase=True)
    desc = props.get("DBSubnetGroupDescription", name)
    subnet_ids = props.get("SubnetIds", [])
    arn = f"arn:aws:rds:{REGION}:{get_account_id()}:subgrp:{name}"

    subnets = [{"SubnetIdentifier": sid, "SubnetAvailabilityZone": {"Name": f"{REGION}a"},
                "SubnetOutpost": {}, "SubnetStatus": "Active"} for sid in subnet_ids]

    _rds._subnet_groups[name] = {
        "DBSubnetGroupName": name,
        "DBSubnetGroupDescription": desc,
        "VpcId": "vpc-00000000",
        "SubnetGroupStatus": "Complete",
        "Subnets": subnets,
        "DBSubnetGroupArn": arn,
        "SupportedNetworkTypes": ["IPV4"],
    }
    return name, {}


def _rds_subnet_group_delete(physical_id, props):
    sg = _rds._subnet_groups.pop(physical_id, None)
    if sg:
        _rds._tags.pop(sg.get("DBSubnetGroupArn", ""), None)


def _rds_param_group_create(logical_id, props, stack_name):
    name = props.get("DBParameterGroupName") or _physical_name(stack_name, logical_id, lowercase=True)
    family = props.get("Family", "postgres15")
    desc = props.get("Description", name)
    arn = f"arn:aws:rds:{REGION}:{get_account_id()}:pg:{name}"

    _rds._param_groups[name] = {
        "DBParameterGroupName": name,
        "DBParameterGroupFamily": family,
        "Description": desc,
        "DBParameterGroupArn": arn,
        "Parameters": {},
    }
    return name, {}


def _rds_param_group_delete(physical_id, props):
    pg = _rds._param_groups.pop(physical_id, None)
    if pg:
        _rds._tags.pop(pg.get("DBParameterGroupArn", ""), None)


# ---------------------------------------------------------------------------
# ElastiCache
# ---------------------------------------------------------------------------

def _elasticache_cluster_create(logical_id, props, stack_name):
    cluster_id = props.get("ClusterName") or _physical_name(stack_name, logical_id)
    engine = props.get("Engine", "redis")
    engine_version = props.get("EngineVersion") or ("7.0.12" if engine == "redis" else "1.6.17")
    node_type = props.get("CacheNodeType", "cache.t3.micro")
    num_nodes = int(props.get("NumCacheNodes", 1))
    arn = _elasticache._arn_cluster(cluster_id)
    endpoint_host = "localhost"
    endpoint_port = 6379 if engine == "redis" else 11211

    _elasticache._clusters[cluster_id] = {
        "CacheClusterId": cluster_id,
        "CacheClusterArn": arn,
        "CacheClusterStatus": "available",
        "Engine": engine,
        "EngineVersion": engine_version,
        "CacheNodeType": node_type,
        "NumCacheNodes": num_nodes,
        "CacheClusterCreateTime": time.time(),
        "PreferredAvailabilityZone": f"{REGION}a",
        "CacheParameterGroup": {
            "CacheParameterGroupName": props.get("CacheParameterGroupName", f"default.{engine}{engine_version[:3]}"),
            "ParameterApplyStatus": "in-sync",
        },
        "CacheSubnetGroupName": props.get("CacheSubnetGroupName", "default"),
        "AutoMinorVersionUpgrade": True,
        "SecurityGroups": [],
        "ReplicationGroupId": "",
        "SnapshotRetentionLimit": 0,
        "SnapshotWindow": "05:00-06:00",
        "PreferredMaintenanceWindow": "sun:05:00-sun:06:00",
        "CacheNodes": [
            {
                "CacheNodeId": f"{i:04d}",
                "CacheNodeStatus": "available",
                "CacheNodeCreateTime": time.time(),
                "Endpoint": {"Address": endpoint_host, "Port": endpoint_port},
                "ParameterGroupStatus": "in-sync",
                "SourceCacheNodeId": "",
            }
            for i in range(1, num_nodes + 1)
        ],
        "_docker_container_id": None,
        "_endpoint": {"Address": endpoint_host, "Port": endpoint_port},
    }
    attrs = {
        "ConfigurationEndpoint.Address": endpoint_host,
        "ConfigurationEndpoint.Port": str(endpoint_port),
        "Arn": arn,
    }
    return cluster_id, attrs


def _elasticache_cluster_delete(physical_id, props):
    _elasticache._clusters.pop(physical_id, None)


def _elasticache_rg_create(logical_id, props, stack_name):
    rg_id = props.get("ReplicationGroupId") or _physical_name(stack_name, logical_id)
    desc = props.get("ReplicationGroupDescription", "")
    node_type = props.get("CacheNodeType", "cache.t3.micro")
    num_node_groups = int(props.get("NumNodeGroups", 1))
    replicas = int(props.get("ReplicasPerNodeGroup", 1))
    arn = _elasticache._arn_replication_group(rg_id)
    endpoint_host = "localhost"
    endpoint_port = 6379

    node_groups = []
    for ng_idx in range(1, num_node_groups + 1):
        ng_id = f"{ng_idx:04d}"
        members = []
        for r in range(replicas + 1):
            role = "primary" if r == 0 else "replica"
            members.append({
                "CacheClusterId": f"{rg_id}-{ng_id}-{r + 1:03d}",
                "CacheNodeId": "0001",
                "CurrentRole": role,
                "PreferredAvailabilityZone": f"{REGION}{'abcdef'[r % 6]}",
                "ReadEndpoint": {"Address": endpoint_host, "Port": endpoint_port},
            })
        node_groups.append({
            "NodeGroupId": ng_id,
            "Status": "available",
            "PrimaryEndpoint": {"Address": endpoint_host, "Port": endpoint_port},
            "ReaderEndpoint": {"Address": endpoint_host, "Port": endpoint_port},
            "NodeGroupMembers": members,
        })

    _elasticache._replication_groups[rg_id] = {
        "ReplicationGroupId": rg_id,
        "Description": desc,
        "Status": "available",
        "MemberClusters": [],
        "NodeGroups": node_groups,
        "SnapshottingClusterId": "",
        "SnapshotRetentionLimit": 0,
        "SnapshotWindow": "05:00-06:00",
        "ClusterEnabled": num_node_groups > 1,
        "CacheNodeType": node_type,
        "AuthTokenEnabled": False,
        "TransitEncryptionEnabled": False,
        "AtRestEncryptionEnabled": False,
        "AutomaticFailover": "false",
        "MultiAZ": "false",
        "ConfigurationEndpoint": {"Address": endpoint_host, "Port": endpoint_port} if num_node_groups > 1 else None,
        "ARN": arn,
        "_num_node_groups": num_node_groups,
        "_replicas_per_node_group": replicas,
    }
    attrs = {
        "PrimaryEndPoint.Address": endpoint_host,
        "PrimaryEndPoint.Port": str(endpoint_port),
        "Arn": arn,
    }
    return rg_id, attrs


def _elasticache_rg_delete(physical_id, props):
    _elasticache._replication_groups.pop(physical_id, None)


def _elasticache_subnet_create(logical_id, props, stack_name):
    name = props.get("CacheSubnetGroupName") or _physical_name(stack_name, logical_id)
    desc = props.get("Description", "")
    subnet_ids = props.get("SubnetIds", [])
    arn = _elasticache._arn_subnet_group(name)

    subnets = [
        {
            "SubnetIdentifier": sid,
            "SubnetAvailabilityZone": {"Name": f"{REGION}{'abcdef'[i % 6]}"},
        }
        for i, sid in enumerate(subnet_ids)
    ]

    _elasticache._subnet_groups[name] = {
        "CacheSubnetGroupName": name,
        "CacheSubnetGroupDescription": desc,
        "VpcId": "vpc-00000000",
        "Subnets": subnets,
        "ARN": arn,
    }
    return name, {}


def _elasticache_subnet_delete(physical_id, props):
    _elasticache._subnet_groups.pop(physical_id, None)


# ---------------------------------------------------------------------------
# Glue
# ---------------------------------------------------------------------------

def _glue_db_create(logical_id, props, stack_name):
    db_input = props.get("DatabaseInput", {})
    name = db_input.get("Name") or _physical_name(stack_name, logical_id)
    _glue._databases[name] = {
        "Name": name,
        "Description": db_input.get("Description", ""),
        "LocationUri": db_input.get("LocationUri", ""),
        "Parameters": db_input.get("Parameters", {}),
        "CreateTime": time.time(),
        "CatalogId": get_account_id(),
    }
    return name, {}


def _glue_db_delete(physical_id, props):
    _glue._databases.pop(physical_id, None)
    keys_to_del = [k for k in _glue._tables if k.startswith(f"{physical_id}/")]
    for k in keys_to_del:
        _glue._tables.pop(k, None)
        _glue._partitions.pop(k, None)
        _glue._partition_indexes.pop(k, None)


def _glue_table_create(logical_id, props, stack_name):
    db_name = props.get("DatabaseName", "default")
    table_input = props.get("TableInput", {})
    name = table_input.get("Name") or _physical_name(stack_name, logical_id)
    key = f"{db_name}/{name}"
    _glue._tables[key] = {
        "Name": name,
        "DatabaseName": db_name,
        "Description": table_input.get("Description", ""),
        "Owner": table_input.get("Owner", ""),
        "CreateTime": time.time(),
        "UpdateTime": time.time(),
        "LastAccessTime": time.time(),
        "StorageDescriptor": table_input.get("StorageDescriptor", {}),
        "PartitionKeys": table_input.get("PartitionKeys", []),
        "TableType": table_input.get("TableType", "EXTERNAL_TABLE"),
        "Parameters": table_input.get("Parameters", {}),
        "IsRegisteredWithLakeFormation": False,
        "CatalogId": get_account_id(),
    }
    return name, {}


def _glue_table_delete(physical_id, props):
    db_name = props.get("DatabaseName", "default")
    key = f"{db_name}/{physical_id}"
    _glue._tables.pop(key, None)
    _glue._partitions.pop(key, None)
    _glue._partition_indexes.pop(key, None)


def _glue_crawler_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    _glue._crawlers[name] = {
        "Name": name,
        "Role": props.get("Role", ""),
        "DatabaseName": props.get("DatabaseName", ""),
        "Description": props.get("Description", ""),
        "Targets": props.get("Targets", {}),
        "Schedule": {"ScheduleExpression": props.get("Schedule", "")} if props.get("Schedule") else {},
        "Classifiers": props.get("Classifiers", []),
        "TablePrefix": props.get("TablePrefix", ""),
        "SchemaChangePolicy": props.get("SchemaChangePolicy", {}),
        "RecrawlPolicy": props.get("RecrawlPolicy", {}),
        "LineageConfiguration": props.get("LineageConfiguration", {}),
        "State": "READY",
        "CrawlElapsedTime": 0,
        "CreationTime": time.time(),
        "LastUpdated": time.time(),
        "LastCrawl": None,
        "Version": 1,
        "Configuration": props.get("Configuration", ""),
        "CrawlerSecurityConfiguration": props.get("CrawlerSecurityConfiguration", ""),
    }
    return name, {}


def _glue_crawler_delete(physical_id, props):
    _glue._crawlers.pop(physical_id, None)


def _glue_job_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    _glue._jobs[name] = {
        "Name": name,
        "Description": props.get("Description", ""),
        "Role": props.get("Role", ""),
        "Command": props.get("Command", {}),
        "DefaultArguments": props.get("DefaultArguments", {}),
        "NonOverridableArguments": props.get("NonOverridableArguments", {}),
        "Connections": props.get("Connections", {}),
        "MaxRetries": props.get("MaxRetries", 0),
        "Timeout": props.get("Timeout", 2880),
        "GlueVersion": props.get("GlueVersion", "3.0"),
        "NumberOfWorkers": props.get("NumberOfWorkers", 2),
        "WorkerType": props.get("WorkerType", "G.1X"),
        "MaxCapacity": props.get("MaxCapacity"),
        "SecurityConfiguration": props.get("SecurityConfiguration", ""),
        "Tags": props.get("Tags", {}),
        "CreatedOn": time.time(),
        "LastModifiedOn": time.time(),
    }
    _glue._job_runs[name] = []
    return name, {}


def _glue_job_delete(physical_id, props):
    _glue._jobs.pop(physical_id, None)
    _glue._job_runs.pop(physical_id, None)


def _glue_conn_create(logical_id, props, stack_name):
    conn_input = props.get("ConnectionInput", {})
    name = conn_input.get("Name") or _physical_name(stack_name, logical_id)
    _glue._connections[name] = {**conn_input, "Name": name, "CreationTime": time.time(), "LastUpdatedTime": time.time()}
    return name, {}


def _glue_conn_delete(physical_id, props):
    _glue._connections.pop(physical_id, None)


def _glue_trigger_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    trigger_type = props.get("Type", "ON_DEMAND")
    _glue._triggers[name] = {
        "Name": name,
        "Type": trigger_type,
        "State": "CREATED",
        "Schedule": props.get("Schedule", ""),
        "Predicate": props.get("Predicate", {}),
        "Actions": props.get("Actions", []),
        "Description": props.get("Description", ""),
        "WorkflowName": props.get("WorkflowName", ""),
        "Tags": props.get("Tags", {}),
        "CreatedOn": time.time(),
        "LastModifiedOn": time.time(),
    }
    if props.get("StartOnCreation", False):
        _glue._triggers[name]["State"] = "ACTIVATED"
    return name, {}


def _glue_trigger_delete(physical_id, props):
    _glue._triggers.pop(physical_id, None)


def _glue_workflow_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    _glue._workflows[name] = {
        "Name": name,
        "Description": props.get("Description", ""),
        "DefaultRunProperties": props.get("DefaultRunProperties", {}),
        "CreatedOn": time.time(),
        "LastModifiedOn": time.time(),
        "MaxConcurrentRuns": props.get("MaxConcurrentRuns", 0),
    }
    _glue._workflow_runs[name] = []
    return name, {}


def _glue_workflow_delete(physical_id, props):
    _glue._workflows.pop(physical_id, None)
    _glue._workflow_runs.pop(physical_id, None)


# ---------------------------------------------------------------------------
# Athena
# ---------------------------------------------------------------------------

def _athena_wg_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    _athena._workgroups[name] = {
        "Name": name,
        "State": "ENABLED",
        "Description": props.get("Description", ""),
        "CreationTime": time.time(),
        "Configuration": props.get("WorkGroupConfiguration", {}),
    }
    return name, {}


def _athena_wg_delete(physical_id, props):
    _athena._workgroups.pop(physical_id, None)


def _athena_nq_create(logical_id, props, stack_name):
    query_id = new_uuid()
    _athena._named_queries[query_id] = {
        "NamedQueryId": query_id,
        "Name": props.get("Name", ""),
        "Description": props.get("Description", ""),
        "Database": props.get("Database", "default"),
        "QueryString": props.get("QueryString", ""),
        "WorkGroup": props.get("WorkGroup", "primary"),
    }
    return query_id, {"NamedQueryId": query_id}


def _athena_nq_delete(physical_id, props):
    _athena._named_queries.pop(physical_id, None)


# ---------------------------------------------------------------------------
# API Gateway V2 provisioners
# ---------------------------------------------------------------------------

def _apigw_api_create(logical_id, props, stack_name):
    api_id = new_uuid()[:8]
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    protocol = props.get("ProtocolType", "HTTP")
    host = os.environ.get("MINISTACK_HOST", "localhost")
    port = os.environ.get("GATEWAY_PORT", "4566")
    endpoint = f"http://{api_id}.execute-api.{host}:{port}"
    api = {
        "apiId": api_id,
        "name": name,
        "protocolType": protocol,
        "apiEndpoint": endpoint,
        "createdDate": int(time.time()),
        "routeSelectionExpression": props.get("RouteSelectionExpression", "$request.method $request.path"),
        "tags": props.get("Tags", {}),
        "corsConfiguration": props.get("CorsConfiguration", {}),
        "disableSchemaValidation": props.get("DisableSchemaValidation", False),
        "disableExecuteApiEndpoint": props.get("DisableExecuteApiEndpoint", False),
        "version": props.get("Version", ""),
    }
    _apigateway._apis[api_id] = api
    _apigateway._routes[api_id] = {}
    _apigateway._integrations[api_id] = {}
    _apigateway._stages[api_id] = {}
    _apigateway._deployments[api_id] = {}
    _apigateway._authorizers[api_id] = {}
    return api_id, {"ApiEndpoint": endpoint, "ApiId": api_id}


def _apigw_api_delete(physical_id, props):
    _apigateway._apis.pop(physical_id, None)
    _apigateway._routes.pop(physical_id, None)
    _apigateway._integrations.pop(physical_id, None)
    _apigateway._stages.pop(physical_id, None)
    _apigateway._deployments.pop(physical_id, None)
    _apigateway._authorizers.pop(physical_id, None)
    arn = f"arn:aws:apigateway:{REGION}::/apis/{physical_id}"
    _apigateway._api_tags.pop(arn, None)


def _apigw_route_create(logical_id, props, stack_name):
    api_id = props.get("ApiId", "")
    route_id = new_uuid()[:8]
    route = {
        "routeId": route_id,
        "routeKey": props.get("RouteKey", "$default"),
        "target": props.get("Target", ""),
        "authorizationType": props.get("AuthorizationType", "NONE"),
        "apiKeyRequired": props.get("ApiKeyRequired", False),
        "operationName": props.get("OperationName", ""),
        "requestModels": props.get("RequestModels", {}),
        "requestParameters": props.get("RequestParameters", {}),
    }
    _apigateway._routes.setdefault(api_id, {})[route_id] = route
    return route_id, {}


def _apigw_route_delete(physical_id, props):
    api_id = props.get("ApiId", "")
    _apigateway._routes.get(api_id, {}).pop(physical_id, None)


def _apigw_integration_create(logical_id, props, stack_name):
    api_id = props.get("ApiId", "")
    int_id = new_uuid()[:8]
    integration = {
        "integrationId": int_id,
        "integrationType": props.get("IntegrationType", "AWS_PROXY"),
        "integrationUri": props.get("IntegrationUri", ""),
        "integrationMethod": props.get("IntegrationMethod", "POST"),
        "payloadFormatVersion": props.get("PayloadFormatVersion", "2.0"),
        "timeoutInMillis": props.get("TimeoutInMillis", 30000),
        "connectionType": props.get("ConnectionType", "INTERNET"),
        "description": props.get("Description", ""),
        "requestParameters": props.get("RequestParameters", {}),
        "requestTemplates": props.get("RequestTemplates", {}),
        "responseParameters": props.get("ResponseParameters", {}),
    }
    _apigateway._integrations.setdefault(api_id, {})[int_id] = integration
    return int_id, {}


def _apigw_integration_delete(physical_id, props):
    api_id = props.get("ApiId", "")
    _apigateway._integrations.get(api_id, {}).pop(physical_id, None)


def _apigw_stage_create(logical_id, props, stack_name):
    api_id = props.get("ApiId", "")
    stage_name = props.get("StageName", "$default")
    stage = {
        "stageName": stage_name,
        "autoDeploy": props.get("AutoDeploy", False),
        "createdDate": int(time.time()),
        "lastUpdatedDate": int(time.time()),
        "stageVariables": props.get("StageVariables", {}),
        "description": props.get("Description", ""),
        "defaultRouteSettings": props.get("DefaultRouteSettings", {}),
        "routeSettings": props.get("RouteSettings", {}),
        "tags": props.get("Tags", {}),
    }
    _apigateway._stages.setdefault(api_id, {})[stage_name] = stage
    return stage_name, {}


def _apigw_stage_delete(physical_id, props):
    api_id = props.get("ApiId", "")
    _apigateway._stages.get(api_id, {}).pop(physical_id, None)


def _apigw_deployment_create(logical_id, props, stack_name):
    api_id = props.get("ApiId", "")
    dep_id = new_uuid()[:8]
    deployment = {
        "deploymentId": dep_id,
        "deploymentStatus": "DEPLOYED",
        "createdDate": int(time.time()),
        "description": props.get("Description", ""),
    }
    _apigateway._deployments.setdefault(api_id, {})[dep_id] = deployment
    return dep_id, {}


def _apigw_deployment_delete(physical_id, props):
    api_id = props.get("ApiId", "")
    _apigateway._deployments.get(api_id, {}).pop(physical_id, None)


def _apigw_authorizer_create(logical_id, props, stack_name):
    api_id = props.get("ApiId", "")
    auth_id = new_uuid()[:8]
    authorizer = {
        "authorizerId": auth_id,
        "authorizerType": props.get("AuthorizerType", "JWT"),
        "name": props.get("Name", ""),
        "identitySource": props.get("IdentitySource", "$request.header.Authorization"),
        "jwtConfiguration": props.get("JwtConfiguration", {}),
        "authorizerUri": props.get("AuthorizerUri", ""),
        "authorizerPayloadFormatVersion": props.get("AuthorizerPayloadFormatVersion", "2.0"),
        "authorizerResultTtlInSeconds": props.get("AuthorizerResultTtlInSeconds", 300),
        "enableSimpleResponses": props.get("EnableSimpleResponses", False),
        "authorizerCredentialsArn": props.get("AuthorizerCredentialsArn", ""),
    }
    _apigateway._authorizers.setdefault(api_id, {})[auth_id] = authorizer
    return auth_id, {}


def _apigw_authorizer_delete(physical_id, props):
    api_id = props.get("ApiId", "")
    _apigateway._authorizers.get(api_id, {}).pop(physical_id, None)


# ---------------------------------------------------------------------------
# Firehose provisioners
# ---------------------------------------------------------------------------

def _firehose_create(logical_id, props, stack_name):
    name = props.get("DeliveryStreamName") or _physical_name(stack_name, logical_id)
    account = get_account_id()
    arn = f"arn:aws:firehose:{REGION}:{account}:deliverystream/{name}"
    now = int(time.time())
    destinations = []
    for dest_key in ("ExtendedS3DestinationConfiguration", "S3DestinationConfiguration",
                     "HttpEndpointDestinationConfiguration", "RedshiftDestinationConfiguration",
                     "ElasticsearchDestinationConfiguration", "SplunkDestinationConfiguration"):
        cfg = props.get(dest_key)
        if cfg is not None:
            destinations.append({"id": "destinationId-000000000001", "type": dest_key, "config": cfg, "records": []})
            break
    stream = {
        "name": name,
        "arn": arn,
        "status": "ACTIVE",
        "type": props.get("DeliveryStreamType", "DirectPut"),
        "version": 1,
        "created_at": now,
        "updated_at": now,
        "destinations": destinations,
        "tags": {},
        "encryption": None,
        "kinesis_source": None,
    }
    _firehose._streams[name] = stream
    return name, {"Arn": arn}


def _firehose_delete(physical_id, props):
    _firehose._streams.pop(physical_id, None)


# ---------------------------------------------------------------------------
# Route 53 provisioners
# ---------------------------------------------------------------------------

def _r53_zone_create(logical_id, props, stack_name):
    zone_name = props.get("Name", "example.com")
    if not zone_name.endswith("."):
        zone_name += "."
    zone_id = _route53._zone_id()
    caller_ref = new_uuid()
    zone = {
        "id": zone_id,
        "name": zone_name,
        "caller_reference": caller_ref,
        "comment": "",
        "private": False,
    }
    cfg = props.get("HostedZoneConfig", {})
    if cfg:
        zone["comment"] = cfg.get("Comment", "")
    _route53._zones[zone_id] = zone
    _route53._records[zone_id] = _route53._default_records(zone_name)
    _route53._caller_refs[caller_ref] = zone_id
    nameservers = ["ns-1.awsdns-1.com.", "ns-2.awsdns-2.net.", "ns-3.awsdns-3.org.", "ns-4.awsdns-4.co.uk."]
    return zone_id, {"Id": zone_id, "NameServers": nameservers}


def _r53_zone_delete(physical_id, props):
    zone = _route53._zones.pop(physical_id, None)
    _route53._records.pop(physical_id, None)
    if zone:
        _route53._caller_refs.pop(zone.get("caller_reference", ""), None)


def _r53_hc_create(logical_id, props, stack_name):
    hc_id = _route53._hc_id()
    caller_ref = new_uuid()
    cfg = props.get("HealthCheckConfig", {})
    hc = {"id": hc_id, "caller_reference": caller_ref, "config": cfg, "version": 1}
    _route53._health_checks[hc_id] = hc
    _route53._hc_caller_refs[caller_ref] = hc_id
    return hc_id, {}


def _r53_hc_delete(physical_id, props):
    hc = _route53._health_checks.pop(physical_id, None)
    if hc:
        _route53._hc_caller_refs.pop(hc.get("caller_reference", ""), None)


# ---------------------------------------------------------------------------
# Cognito
# ---------------------------------------------------------------------------

def _cognito_pool_create(logical_id, props, stack_name):
    name = props.get("UserPoolName") or _physical_name(stack_name, logical_id)
    pool_id = _cognito._pool_id()
    now = _cognito._now_epoch()
    pool = {
        "Id": pool_id,
        "Name": name,
        "Arn": _cognito._pool_arn(pool_id),
        "CreationDate": now,
        "LastModifiedDate": now,
        "Policies": props.get("Policies", {
            "PasswordPolicy": {
                "MinimumLength": 8, "RequireUppercase": True,
                "RequireLowercase": True, "RequireNumbers": True,
                "RequireSymbols": True, "TemporaryPasswordValidityDays": 7,
            }
        }),
        "Schema": props.get("Schema", []),
        "AutoVerifiedAttributes": props.get("AutoVerifiedAttributes", []),
        "AliasAttributes": props.get("AliasAttributes", []),
        "UsernameAttributes": props.get("UsernameAttributes", []),
        "MfaConfiguration": props.get("MfaConfiguration", "OFF"),
        "EstimatedNumberOfUsers": 0,
        "UserPoolTags": props.get("UserPoolTags", {}),
        "AdminCreateUserConfig": props.get("AdminCreateUserConfig", {
            "AllowAdminCreateUserOnly": False, "UnusedAccountValidityDays": 7,
        }),
        "Domain": None,
        "_clients": {},
        "_users": {},
        "_groups": {},
    }
    _cognito._user_pools[pool_id] = pool
    arn = pool["Arn"]
    provider = f"cognito-idp.{REGION}.amazonaws.com/{pool_id}"
    return pool_id, {"Arn": arn, "ProviderName": provider}


def _cognito_pool_delete(physical_id, props):
    pool = _cognito._user_pools.get(physical_id)
    if pool and pool.get("Domain"):
        _cognito._pool_domain_map.pop(pool["Domain"], None)
    _cognito._user_pools.pop(physical_id, None)


def _cognito_client_create(logical_id, props, stack_name):
    pool_id = props.get("UserPoolId", "")
    pool = _cognito._user_pools.get(pool_id)
    if pool is None:
        raise ValueError(f"UserPool {pool_id} not found")
    client_id = _cognito._client_id()
    now = _cognito._now_epoch()
    generate_secret = props.get("GenerateSecret", False)
    client = {
        "UserPoolId": pool_id,
        "ClientName": props.get("ClientName", ""),
        "ClientId": client_id,
        "ClientSecret": _cognito._client_secret() if generate_secret else None,
        "CreationDate": now,
        "LastModifiedDate": now,
        "ExplicitAuthFlows": props.get("ExplicitAuthFlows", []),
        "AllowedOAuthFlows": props.get("AllowedOAuthFlows", []),
        "AllowedOAuthScopes": props.get("AllowedOAuthScopes", []),
        "CallbackURLs": props.get("CallbackURLs", []),
        "LogoutURLs": props.get("LogoutURLs", []),
        "SupportedIdentityProviders": props.get("SupportedIdentityProviders", []),
    }
    pool["_clients"][client_id] = client
    return client_id, {}


def _cognito_client_delete(physical_id, props):
    pool_id = props.get("UserPoolId", "")
    pool = _cognito._user_pools.get(pool_id)
    if pool:
        pool["_clients"].pop(physical_id, None)


def _cognito_idpool_create(logical_id, props, stack_name):
    name = props.get("IdentityPoolName") or _physical_name(stack_name, logical_id)
    iid = _cognito._identity_pool_id()
    pool = {
        "IdentityPoolId": iid,
        "IdentityPoolName": name,
        "AllowUnauthenticatedIdentities": props.get("AllowUnauthenticatedIdentities", False),
        "AllowClassicFlow": props.get("AllowClassicFlow", False),
        "SupportedLoginProviders": props.get("SupportedLoginProviders", {}),
        "DeveloperProviderName": props.get("DeveloperProviderName", ""),
        "OpenIdConnectProviderARNs": props.get("OpenIdConnectProviderARNs", []),
        "CognitoIdentityProviders": props.get("CognitoIdentityProviders", []),
        "SamlProviderARNs": props.get("SamlProviderARNs", []),
        "IdentityPoolTags": props.get("IdentityPoolTags", {}),
        "_roles": {},
        "_identities": {},
    }
    _cognito._identity_pools[iid] = pool
    return iid, {}


def _cognito_idpool_delete(physical_id, props):
    _cognito._identity_pools.pop(physical_id, None)
    _cognito._identity_tags.pop(physical_id, None)


# ---------------------------------------------------------------------------
# EC2
# ---------------------------------------------------------------------------

def _ec2_instance_create(logical_id, props, stack_name):
    instance_id = _ec2._new_instance_id()
    image_id = props.get("ImageId", "ami-00000000")
    instance_type = props.get("InstanceType", "t2.micro")
    subnet_id = props.get("SubnetId", _ec2._DEFAULT_SUBNET_ID)
    key_name = props.get("KeyName", "")
    sg_ids = props.get("SecurityGroupIds", [])
    if not sg_ids:
        sg_ids = [_ec2._DEFAULT_SG_ID]
    private_ip = _ec2._random_ip("10.0")
    public_ip = _ec2._random_ip("54.")
    az = props.get("AvailabilityZone") or _ec2._subnets.get(subnet_id, {}).get("AvailabilityZone", f"{REGION}a")
    vpc_id = _ec2._subnets.get(subnet_id, {}).get("VpcId", _ec2._DEFAULT_VPC_ID)
    now = _ec2._now_ts()
    _ec2._instances[instance_id] = {
        "InstanceId": instance_id,
        "ImageId": image_id,
        "InstanceType": instance_type,
        "KeyName": key_name,
        "State": {"Code": 16, "Name": "running"},
        "SubnetId": subnet_id,
        "VpcId": vpc_id,
        "PrivateIpAddress": private_ip,
        "PublicIpAddress": public_ip,
        "Placement": {"AvailabilityZone": az, "Tenancy": "default"},
        "SecurityGroups": [{"GroupId": sg, "GroupName": sg} for sg in sg_ids],
        "LaunchTime": now,
    }
    attrs = {
        "PrivateIp": private_ip,
        "PublicIp": public_ip,
        "AvailabilityZone": az,
    }
    return instance_id, attrs


def _ec2_instance_delete(physical_id, props):
    _ec2._instances.pop(physical_id, None)


def _ec2_sg_create(logical_id, props, stack_name):
    sg_id = _ec2._new_sg_id()
    name = props.get("GroupName", _physical_name(stack_name, logical_id))
    desc = props.get("GroupDescription", name)
    vpc_id = props.get("VpcId", _ec2._DEFAULT_VPC_ID)
    _ec2._security_groups[sg_id] = {
        "GroupId": sg_id,
        "GroupName": name,
        "Description": desc,
        "VpcId": vpc_id,
        "OwnerId": get_account_id(),
        "IpPermissions": [],
        "IpPermissionsEgress": [
            {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
             "Ipv6Ranges": [], "PrefixListIds": [], "UserIdGroupPairs": []},
        ],
    }
    attrs = {"GroupId": sg_id, "VpcId": vpc_id}
    return sg_id, attrs


def _ec2_sg_delete(physical_id, props):
    _ec2._security_groups.pop(physical_id, None)


def _ec2_vpc_create(logical_id, props, stack_name):
    vpc_id = _ec2._new_vpc_id()
    cidr = props.get("CidrBlock", "10.0.0.0/16")
    _ec2._vpcs[vpc_id] = {
        "VpcId": vpc_id,
        "CidrBlock": cidr,
        "State": "available",
        "IsDefault": False,
        "DhcpOptionsId": "dopt-00000001",
        "InstanceTenancy": props.get("InstanceTenancy", "default"),
        "OwnerId": get_account_id(),
    }
    # Create a default security group for this VPC
    default_sg_id = _ec2._new_sg_id()
    _ec2._security_groups[default_sg_id] = {
        "GroupId": default_sg_id,
        "GroupName": "default",
        "Description": f"default VPC security group for {vpc_id}",
        "VpcId": vpc_id,
        "OwnerId": get_account_id(),
        "IpPermissions": [],
        "IpPermissionsEgress": [
            {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
             "Ipv6Ranges": [], "PrefixListIds": [], "UserIdGroupPairs": []},
        ],
    }
    attrs = {"VpcId": vpc_id, "CidrBlock": cidr, "DefaultSecurityGroup": default_sg_id}
    return vpc_id, attrs


def _ec2_vpc_delete(physical_id, props):
    _ec2._vpcs.pop(physical_id, None)


def _ec2_subnet_create(logical_id, props, stack_name):
    subnet_id = _ec2._new_subnet_id()
    vpc_id = props.get("VpcId", _ec2._DEFAULT_VPC_ID)
    cidr = props.get("CidrBlock", "10.0.1.0/24")
    az = props.get("AvailabilityZone", f"{REGION}a")
    _ec2._subnets[subnet_id] = {
        "SubnetId": subnet_id,
        "VpcId": vpc_id,
        "CidrBlock": cidr,
        "AvailabilityZone": az,
        "AvailableIpAddressCount": 251,
        "State": "available",
        "DefaultForAz": False,
        "MapPublicIpOnLaunch": False,
        "OwnerId": get_account_id(),
    }
    attrs = {"SubnetId": subnet_id, "VpcId": vpc_id, "AvailabilityZone": az}
    return subnet_id, attrs


def _ec2_subnet_delete(physical_id, props):
    _ec2._subnets.pop(physical_id, None)


def _ec2_igw_create(logical_id, props, stack_name):
    igw_id = _ec2._new_igw_id()
    _ec2._internet_gateways[igw_id] = {
        "InternetGatewayId": igw_id,
        "OwnerId": get_account_id(),
        "Attachments": [],
    }
    return igw_id, {}


def _ec2_igw_delete(physical_id, props):
    _ec2._internet_gateways.pop(physical_id, None)


def _ec2_eip_create(logical_id, props, stack_name):
    allocation_id = f"eipalloc-{new_uuid().replace('-', '')[:17]}"
    public_ip = _ec2._random_ip("52.")
    domain = props.get("Domain", "vpc")
    _ec2._addresses[allocation_id] = {
        "AllocationId": allocation_id,
        "PublicIp": public_ip,
        "Domain": domain,
        "AssociationId": None,
        "InstanceId": None,
        "NetworkInterfaceId": None,
        "PrivateIpAddress": None,
    }
    attrs = {"AllocationId": allocation_id, "PublicIp": public_ip}
    return allocation_id, attrs


def _ec2_eip_delete(physical_id, props):
    _ec2._addresses.pop(physical_id, None)


def _ec2_rtb_create(logical_id, props, stack_name):
    rtb_id = "rtb-" + "".join(random.choices(string.hexdigits[:16], k=17))
    vpc_id = props.get("VpcId", _ec2._DEFAULT_VPC_ID)
    _ec2._route_tables[rtb_id] = {
        "RouteTableId": rtb_id,
        "VpcId": vpc_id,
        "OwnerId": get_account_id(),
        "Routes": [
            {"DestinationCidrBlock": _ec2._vpcs.get(vpc_id, {}).get("CidrBlock", "10.0.0.0/16"),
             "GatewayId": "local", "State": "active", "Origin": "CreateRouteTable"},
        ],
        "Associations": [],
    }
    return rtb_id, {}


def _ec2_rtb_delete(physical_id, props):
    _ec2._route_tables.pop(physical_id, None)


def _ec2_eni_create(logical_id, props, stack_name):
    eni_id = "eni-" + "".join(random.choices(string.hexdigits[:16], k=17))
    subnet_id = props.get("SubnetId", _ec2._DEFAULT_SUBNET_ID)
    description = props.get("Description", "")
    private_ip = _ec2._random_ip("10.0")
    az = _ec2._subnets.get(subnet_id, {}).get("AvailabilityZone", f"{REGION}a")
    _ec2._network_interfaces[eni_id] = {
        "NetworkInterfaceId": eni_id,
        "SubnetId": subnet_id,
        "VpcId": _ec2._subnets.get(subnet_id, {}).get("VpcId", _ec2._DEFAULT_VPC_ID),
        "AvailabilityZone": az,
        "Description": description,
        "OwnerId": get_account_id(),
        "Status": "available",
        "PrivateIpAddress": private_ip,
        "InterfaceType": "interface",
        "SourceDestCheck": True,
        "Groups": [],
        "Attachment": None,
    }
    return eni_id, {}


def _ec2_eni_delete(physical_id, props):
    _ec2._network_interfaces.pop(physical_id, None)


def _ec2_vpce_create(logical_id, props, stack_name):
    vpce_id = "vpce-" + "".join(random.choices(string.hexdigits[:16], k=17))
    vpc_id = props.get("VpcId", _ec2._DEFAULT_VPC_ID)
    service_name = props.get("ServiceName", "")
    endpoint_type = props.get("VpcEndpointType", "Gateway")
    _ec2._vpc_endpoints[vpce_id] = {
        "VpcEndpointId": vpce_id,
        "VpcEndpointType": endpoint_type,
        "VpcId": vpc_id,
        "ServiceName": service_name,
        "State": "available",
        "RouteTableIds": props.get("RouteTableIds", []),
        "SubnetIds": props.get("SubnetIds", []),
        "OwnerId": get_account_id(),
    }
    return vpce_id, {}


def _ec2_vpce_delete(physical_id, props):
    _ec2._vpc_endpoints.pop(physical_id, None)


def _ec2_vol_create(logical_id, props, stack_name):
    vol_id = _ec2._new_volume_id()
    az = props.get("AvailabilityZone", f"{REGION}a")
    size = int(props.get("Size", 8))
    vol_type = props.get("VolumeType", "gp2")
    now = _ec2._now_ts()
    _ec2._volumes[vol_id] = {
        "VolumeId": vol_id,
        "Size": size,
        "AvailabilityZone": az,
        "State": "available",
        "VolumeType": vol_type,
        "SnapshotId": props.get("SnapshotId", ""),
        "Iops": int(props.get("Iops", 0)) or (3000 if vol_type in ("gp3", "io1", "io2") else 0),
        "Encrypted": str(props.get("Encrypted", "false")).lower() == "true",
        "CreateTime": now,
        "Attachments": [],
        "MultiAttachEnabled": False,
    }
    return vol_id, {}


def _ec2_vol_delete(physical_id, props):
    _ec2._volumes.pop(physical_id, None)


def _ec2_keypair_create(logical_id, props, stack_name):
    name = props.get("KeyName", _physical_name(stack_name, logical_id))
    fingerprint = ":".join(f"{random.randint(0, 255):02x}" for _ in range(20))
    _ec2._key_pairs[name] = {
        "KeyName": name,
        "KeyFingerprint": fingerprint,
        "KeyPairId": f"key-{new_uuid().replace('-', '')[:17]}",
    }
    return name, {}


def _ec2_keypair_delete(physical_id, props):
    _ec2._key_pairs.pop(physical_id, None)


# ---------------------------------------------------------------------------
# EMR
# ---------------------------------------------------------------------------

def _emr_create(logical_id, props, stack_name):
    name = props.get("Name", _physical_name(stack_name, logical_id))
    cluster_id = _emr._cluster_id()
    account = get_account_id()
    arn = f"arn:aws:elasticmapreduce:{REGION}:{account}:cluster/{cluster_id}"
    now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())

    instances = props.get("Instances", {})
    keep_alive = instances.get("KeepJobFlowAliveWhenNoSteps", False)

    _emr._clusters[cluster_id] = {
        "Id": cluster_id,
        "Name": name,
        "ClusterArn": arn,
        "Status": {
            "State": "WAITING" if keep_alive else "TERMINATED",
            "StateChangeReason": {"Code": "", "Message": ""},
            "Timeline": {"CreationDateTime": now, "ReadyDateTime": now},
        },
        "Ec2InstanceAttributes": {
            "Ec2KeyName": instances.get("Ec2KeyName", ""),
            "Ec2SubnetId": instances.get("Ec2SubnetId", ""),
            "Ec2AvailabilityZone": f"{REGION}a",
            "IamInstanceProfile": props.get("JobFlowRole", "EMR_EC2_DefaultRole"),
            "EmrManagedMasterSecurityGroup": instances.get("EmrManagedMasterSecurityGroup", ""),
            "EmrManagedSlaveSecurityGroup": instances.get("EmrManagedSlaveSecurityGroup", ""),
        },
        "InstanceCollectionType": "INSTANCE_GROUP",
        "LogUri": props.get("LogUri", ""),
        "ReleaseLabel": props.get("ReleaseLabel", "emr-6.10.0"),
        "AutoTerminate": not keep_alive,
        "TerminationProtected": instances.get("TerminationProtected", False),
        "VisibleToAllUsers": props.get("VisibleToAllUsers", True),
        "Applications": props.get("Applications", []),
        "Tags": props.get("Tags", []),
        "ServiceRole": props.get("ServiceRole", "EMR_DefaultRole"),
        "NormalizedInstanceHours": 0,
        "MasterPublicDnsName": "ec2-0-0-0-0.compute-1.amazonaws.com",
        "StepConcurrencyLevel": props.get("StepConcurrencyLevel", 1),
        "BootstrapActions": props.get("BootstrapActions", []),
        "InstanceFleets": [],
        "InstanceGroups": [],
    }
    _emr._steps[cluster_id] = []

    return cluster_id, {"Arn": arn}


def _emr_delete(physical_id, props):
    _emr._clusters.pop(physical_id, None)
    _emr._steps.pop(physical_id, None)


# ---------------------------------------------------------------------------
# ALB / ELBv2 provisioners
# ---------------------------------------------------------------------------

def _alb_lb_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    lid = _alb._short_id()
    arn = f"arn:aws:elasticloadbalancing:{REGION}:{get_account_id()}:loadbalancer/app/{name}/{lid}"
    subnets = props.get("Subnets", [])
    security_groups = props.get("SecurityGroups", [])
    lb = {
        "LoadBalancerArn": arn,
        "LoadBalancerName": name,
        "DNSName": f"{name}-{lid[:8]}.{REGION}.elb.amazonaws.com",
        "Scheme": props.get("Scheme", "internet-facing"),
        "VpcId": props.get("VpcId", "vpc-00000001"),
        "State": "active",
        "Type": props.get("Type", "application"),
        "Subnets": subnets,
        "SecurityGroups": security_groups,
        "IpAddressType": props.get("IpAddressType", "ipv4"),
        "CreatedTime": now_iso(),
    }
    _alb._lbs[arn] = lb
    _alb._tags[arn] = []
    _alb._lb_attrs[arn] = [
        {"Key": "access_logs.s3.enabled", "Value": "false"},
        {"Key": "deletion_protection.enabled", "Value": "false"},
        {"Key": "idle_timeout.timeout_seconds", "Value": "60"},
    ]
    full_name = f"app/{name}/{lid}"
    attrs = {"DNSName": lb["DNSName"], "LoadBalancerFullName": full_name, "Arn": arn}
    return arn, attrs


def _alb_lb_delete(physical_id, props):
    _alb._lbs.pop(physical_id, None)
    _alb._lb_attrs.pop(physical_id, None)
    _alb._tags.pop(physical_id, None)


def _alb_tg_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    tid = _alb._short_id()
    arn = f"arn:aws:elasticloadbalancing:{REGION}:{get_account_id()}:targetgroup/{name}/{tid}"
    tg = {
        "TargetGroupArn": arn,
        "TargetGroupName": name,
        "Protocol": props.get("Protocol", "HTTP"),
        "Port": int(props.get("Port", 80)),
        "VpcId": props.get("VpcId", ""),
        "HealthCheckProtocol": props.get("HealthCheckProtocol", "HTTP"),
        "HealthCheckPort": props.get("HealthCheckPort", "traffic-port"),
        "HealthCheckEnabled": True,
        "HealthCheckPath": props.get("HealthCheckPath", "/"),
        "HealthCheckIntervalSeconds": int(props.get("HealthCheckIntervalSeconds", 30)),
        "HealthCheckTimeoutSeconds": int(props.get("HealthCheckTimeoutSeconds", 5)),
        "HealthyThresholdCount": int(props.get("HealthyThresholdCount", 5)),
        "UnhealthyThresholdCount": int(props.get("UnhealthyThresholdCount", 2)),
        "Matcher": {"HttpCode": props.get("Matcher", {}).get("HttpCode", "200")},
        "LoadBalancerArns": [],
        "TargetType": props.get("TargetType", "instance"),
    }
    _alb._tgs[arn] = tg
    _alb._targets[arn] = []
    _alb._tags[arn] = []
    _alb._tg_attrs[arn] = [
        {"Key": "deregistration_delay.timeout_seconds", "Value": "300"},
        {"Key": "stickiness.enabled", "Value": "false"},
        {"Key": "stickiness.type", "Value": "lb_cookie"},
    ]
    full_name = f"targetgroup/{name}/{tid}"
    attrs = {"TargetGroupFullName": full_name, "Arn": arn}
    return arn, attrs


def _alb_tg_delete(physical_id, props):
    _alb._tgs.pop(physical_id, None)
    _alb._targets.pop(physical_id, None)
    _alb._tg_attrs.pop(physical_id, None)
    _alb._tags.pop(physical_id, None)


def _alb_listener_create(logical_id, props, stack_name):
    lb_arn = props.get("LoadBalancerArn", "")
    lid = _alb._short_id()
    lb = _alb._lbs.get(lb_arn, {})
    lb_name = lb.get("LoadBalancerName", "unknown")
    lb_id = lb_arn.split("/")[-1] if "/" in lb_arn else lid
    l_arn = (f"arn:aws:elasticloadbalancing:{REGION}:{get_account_id()}"
             f":listener/app/{lb_name}/{lb_id}/{lid}")
    default_actions = props.get("DefaultActions", [])
    # Link target groups to the LB
    for action in default_actions:
        tg_arn = action.get("TargetGroupArn")
        if tg_arn and tg_arn in _alb._tgs and lb_arn not in _alb._tgs[tg_arn].get("LoadBalancerArns", []):
            _alb._tgs[tg_arn]["LoadBalancerArns"].append(lb_arn)
    listener = {
        "ListenerArn": l_arn,
        "LoadBalancerArn": lb_arn,
        "Port": int(props.get("Port", 80)),
        "Protocol": props.get("Protocol", "HTTP"),
        "DefaultActions": default_actions,
    }
    _alb._listeners[l_arn] = listener
    _alb._tags[l_arn] = []
    # Auto-create default rule
    rule_id = _alb._short_id()
    rule_arn = (f"arn:aws:elasticloadbalancing:{REGION}:{get_account_id()}"
                f":listener-rule/app/{lb_name}/{lb_id}/{lid}/{rule_id}")
    _alb._rules[rule_arn] = {
        "RuleArn": rule_arn, "ListenerArn": l_arn,
        "Priority": "default", "Conditions": [],
        "Actions": default_actions, "IsDefault": True,
    }
    attrs = {"Arn": l_arn}
    return l_arn, attrs


def _alb_listener_delete(physical_id, props):
    _alb._listeners.pop(physical_id, None)
    _alb._tags.pop(physical_id, None)
    # Clean up rules associated with this listener
    for rarn in [k for k, v in list(_alb._rules.items()) if v.get("ListenerArn") == physical_id]:
        _alb._rules.pop(rarn, None)


def _alb_rule_create(logical_id, props, stack_name):
    l_arn = props.get("ListenerArn", "")
    listener = _alb._listeners.get(l_arn, {})
    lb_arn = listener.get("LoadBalancerArn", "")
    lb = _alb._lbs.get(lb_arn, {})
    lb_name = lb.get("LoadBalancerName", "unknown")
    lb_id = lb_arn.split("/")[-1] if "/" in lb_arn else "0"
    l_id = l_arn.split("/")[-1] if "/" in l_arn else "0"
    rule_id = _alb._short_id()
    rule_arn = (f"arn:aws:elasticloadbalancing:{REGION}:{get_account_id()}"
                f":listener-rule/app/{lb_name}/{lb_id}/{l_id}/{rule_id}")
    rule = {
        "RuleArn": rule_arn, "ListenerArn": l_arn,
        "Priority": props.get("Priority", "1"),
        "Conditions": props.get("Conditions", []),
        "Actions": props.get("Actions", []),
        "IsDefault": False,
    }
    _alb._rules[rule_arn] = rule
    return rule_arn, {}


def _alb_rule_delete(physical_id, props):
    _alb._rules.pop(physical_id, None)
    _alb._tags.pop(physical_id, None)


# ---------------------------------------------------------------------------
# EFS
# ---------------------------------------------------------------------------

def _efs_fs_create(logical_id, props, stack_name):
    fs_id = _efs._fs_id()
    arn = f"arn:aws:elasticfilesystem:{REGION}:{get_account_id()}:file-system/{fs_id}"
    now = _efs._now_iso()
    tags = props.get("FileSystemTags", [])
    record = {
        "FileSystemId": fs_id,
        "FileSystemArn": arn,
        "CreationToken": props.get("CreationToken", fs_id),
        "CreationTime": now,
        "LifeCycleState": "available",
        "NumberOfMountTargets": 0,
        "SizeInBytes": {"Value": 0, "Timestamp": now, "ValueInIA": 0, "ValueInStandard": 0},
        "PerformanceMode": props.get("PerformanceMode", "generalPurpose"),
        "ThroughputMode": props.get("ThroughputMode", "bursting"),
        "Encrypted": props.get("Encrypted", False),
        "KmsKeyId": props.get("KmsKeyId", ""),
        "Tags": tags,
        "OwnerId": get_account_id(),
        "Name": next((t["Value"] for t in tags if t.get("Key") == "Name"), ""),
    }
    pt = props.get("ProvisionedThroughputInMibps")
    if pt:
        record["ProvisionedThroughputInMibps"] = pt
    _efs._file_systems[fs_id] = record
    return fs_id, {"Arn": arn, "FileSystemId": fs_id}


def _efs_fs_delete(physical_id, props):
    fs = _efs._file_systems.get(physical_id)
    if fs:
        # Force NumberOfMountTargets to 0 so delete succeeds
        fs["NumberOfMountTargets"] = 0
    _efs._file_systems.pop(physical_id, None)


def _efs_mt_create(logical_id, props, stack_name):
    fs_id = props.get("FileSystemId", "")
    subnet_id = props.get("SubnetId", "")
    ip_address = props.get("IpAddress", f"10.0.{random.randint(0, 255)}.{random.randint(1, 254)}")
    security_groups = props.get("SecurityGroups", [])

    mt_id = _efs._mt_id()
    record = {
        "MountTargetId": mt_id,
        "FileSystemId": fs_id,
        "SubnetId": subnet_id,
        "AvailabilityZoneId": f"use1-az{random.randint(1, 3)}",
        "AvailabilityZoneName": f"{REGION}a",
        "VpcId": "vpc-00000001",
        "LifeCycleState": "available",
        "IpAddress": ip_address,
        "NetworkInterfaceId": f"eni-{''.join(random.choices(string.hexdigits[:16], k=17))}",
        "OwnerId": get_account_id(),
        "MountTargetArn": f"arn:aws:elasticfilesystem:{REGION}:{get_account_id()}:file-system/{fs_id}/mount-target/{mt_id}",
        "SecurityGroups": security_groups,
    }
    _efs._mount_targets[mt_id] = record
    fs = _efs._file_systems.get(fs_id)
    if fs:
        fs["NumberOfMountTargets"] = fs.get("NumberOfMountTargets", 0) + 1
    return mt_id, {}


def _efs_mt_delete(physical_id, props):
    mt = _efs._mount_targets.get(physical_id)
    if mt:
        fs = _efs._file_systems.get(mt["FileSystemId"])
        if fs:
            fs["NumberOfMountTargets"] = max(0, fs.get("NumberOfMountTargets", 1) - 1)
    _efs._mount_targets.pop(physical_id, None)


def _efs_ap_create(logical_id, props, stack_name):
    fs_id = props.get("FileSystemId", "")
    ap_id = _efs._ap_id()
    arn = f"arn:aws:elasticfilesystem:{REGION}:{get_account_id()}:access-point/{ap_id}"
    tags = props.get("AccessPointTags", [])
    record = {
        "AccessPointId": ap_id,
        "AccessPointArn": arn,
        "FileSystemId": fs_id,
        "LifeCycleState": "available",
        "ClientToken": props.get("ClientToken", ap_id),
        "PosixUser": props.get("PosixUser", {}),
        "RootDirectory": props.get("RootDirectory", {"Path": "/"}),
        "Tags": tags,
        "OwnerId": get_account_id(),
        "Name": next((t["Value"] for t in tags if t.get("Key") == "Name"), ""),
    }
    _efs._access_points[ap_id] = record
    return ap_id, {"AccessPointId": ap_id, "Arn": arn}


def _efs_ap_delete(physical_id, props):
    _efs._access_points.pop(physical_id, None)


# ---------------------------------------------------------------------------
# KMS
# ---------------------------------------------------------------------------

def _kms_key_create(logical_id, props, stack_name):
    key_id = new_uuid()
    key_spec = props.get("KeySpec", "SYMMETRIC_DEFAULT")
    key_usage = props.get("KeyUsage", "ENCRYPT_DECRYPT")
    description = props.get("Description", "")
    arn = f"arn:aws:kms:{REGION}:{get_account_id()}:key/{key_id}"
    rec = {
        "KeyId": key_id,
        "Arn": arn,
        "KeyState": "Enabled",
        "Enabled": True,
        "KeySpec": key_spec,
        "KeyUsage": key_usage,
        "Description": description,
        "CreationDate": time.time(),
        "Origin": "AWS_KMS",
        "_symmetric_key": os.urandom(32),
        "EncryptionAlgorithms": ["SYMMETRIC_DEFAULT"] if key_spec == "SYMMETRIC_DEFAULT" else [],
        "SigningAlgorithms": [],
    }
    _kms._keys[key_id] = rec
    return key_id, {"Arn": arn, "KeyId": key_id}


def _kms_key_delete(physical_id, props):
    _kms._keys.pop(physical_id, None)


def _kms_alias_create(logical_id, props, stack_name):
    alias_name = props.get("AliasName", f"alias/{_physical_name(stack_name, logical_id)}")
    target_key_id = props.get("TargetKeyId", "")
    _kms._aliases[alias_name] = target_key_id
    return alias_name, {}


def _kms_alias_delete(physical_id, props):
    _kms._aliases.pop(physical_id, None)


# --- SQS QueuePolicy ---

def _sqs_qp_create(logical_id, props, stack_name):
    policy_str = json.dumps(props["PolicyDocument"])
    for queue_url in props.get("Queues", []):
        q = _sqs._queues.get(queue_url)
        if q:
            q["attributes"]["Policy"] = policy_str
    return _physical_name(stack_name, logical_id), {}


def _sqs_qp_delete(physical_id, props):
    for queue_url in props.get("Queues", []):
        q = _sqs._queues.get(queue_url)
        if q:
            q["attributes"].pop("Policy", None)


# --- WAFv2 WebACLAssociation ---

def _wafv2_assoc_create(logical_id, props, stack_name):
    resource_arn = props["ResourceArn"]
    web_acl_arn = props["WebACLArn"]
    _waf._associations[resource_arn] = web_acl_arn
    return _physical_name(stack_name, logical_id), {}


def _wafv2_assoc_delete(physical_id, props):
    resource_arn = props.get("ResourceArn", "")
    _waf._associations.pop(resource_arn, None)


# --- S3 BucketPolicy ---

def _s3_bp_create(logical_id, props, stack_name):
    bucket_name = props["Bucket"]
    _s3._bucket_policies[bucket_name] = json.dumps(props["PolicyDocument"])
    return bucket_name, {}


def _s3_bp_delete(physical_id, props):
    _s3._bucket_policies.pop(physical_id, None)


# --- API Gateway v1: RestApi ---

def _apigw1_restapi_create(logical_id, props, stack_name):
    name = props.get("Name") or _physical_name(stack_name, logical_id)
    data = {"name": name}
    for k in ("description", "version", "binaryMediaTypes", "minimumCompressionSize",
              "apiKeySource", "endpointConfiguration", "policy", "tags"):
        if k in props:
            data[k] = props[k]
    status, _hdrs, body = _apigw1._create_rest_api(data)
    resp = json.loads(body)
    api_id = resp["id"]
    # Find the root resource ID
    root_id = ""
    for rid, res in _apigw1._resources.get(api_id, {}).items():
        if res.get("path") == "/":
            root_id = rid
            break
    return api_id, {"RootResourceId": root_id}


def _apigw1_restapi_delete(physical_id, props):
    _apigw1._delete_rest_api(physical_id)


# --- API Gateway v1: Resource ---

def _apigw1_resource_create(logical_id, props, stack_name):
    api_id = props["RestApiId"]
    parent_id = props["ParentId"]
    status, _hdrs, body = _apigw1._create_resource(api_id, parent_id, {"pathPart": props["PathPart"]})
    resp = json.loads(body)
    return resp["id"], {}


def _apigw1_resource_delete(physical_id, props):
    api_id = props.get("RestApiId", "")
    _apigw1._delete_resource(api_id, physical_id)


# --- API Gateway v1: Method ---

def _apigw1_method_create(logical_id, props, stack_name):
    api_id = props["RestApiId"]
    resource_id = props["ResourceId"]
    http_method = props["HttpMethod"]
    method_data = {}
    for k in ("authorizationType", "AuthorizationType", "authorizerId", "AuthorizerId",
              "apiKeyRequired", "ApiKeyRequired", "operationName", "OperationName",
              "requestParameters", "RequestParameters", "requestModels", "RequestModels"):
        if k in props:
            method_data[k[0].lower() + k[1:]] = props[k]
    _apigw1._put_method(api_id, resource_id, http_method, method_data)
    integration = props.get("Integration")
    if integration:
        int_data = {}
        for k, v in integration.items():
            int_data[k[0].lower() + k[1:]] = v
        _apigw1._put_integration(api_id, resource_id, http_method, int_data)
    physical_id = f"{api_id}/{resource_id}/{http_method}"
    return physical_id, {}


def _apigw1_method_delete(physical_id, props):
    api_id = props.get("RestApiId", "")
    resource_id = props.get("ResourceId", "")
    http_method = props.get("HttpMethod", "")
    _apigw1._delete_method(api_id, resource_id, http_method)


# --- API Gateway v1: Deployment ---

def _apigw1_deployment_create(logical_id, props, stack_name):
    api_id = props["RestApiId"]
    data = {}
    for k in ("description", "stageName", "stageDescription", "variables"):
        if k in props:
            data[k] = props[k]
    status, _hdrs, body = _apigw1._create_deployment(api_id, data)
    resp = json.loads(body)
    return resp["id"], {}


def _apigw1_deployment_delete(physical_id, props):
    api_id = props.get("RestApiId", "")
    _apigw1._delete_deployment(api_id, physical_id)


# --- API Gateway v1: Stage ---

def _apigw1_stage_create(logical_id, props, stack_name):
    api_id = props["RestApiId"]
    data = {"stageName": props["StageName"], "deploymentId": props.get("DeploymentId", "")}
    for k in ("description", "variables", "methodSettings", "accessLogSettings",
              "cacheClusterEnabled", "cacheClusterSize", "tracingEnabled", "tags",
              "documentationVersion"):
        if k in props:
            data[k] = props[k]
    status, _hdrs, body = _apigw1._create_stage(api_id, data)
    resp = json.loads(body)
    stage_name = resp["stageName"]
    return f"{api_id}/{stage_name}", {}


def _apigw1_stage_delete(physical_id, props):
    parts = physical_id.split("/", 1)
    api_id = parts[0]
    stage_name = parts[1] if len(parts) > 1 else ""
    _apigw1._delete_stage(api_id, stage_name)


# --- API Gateway v1: ApiKey ---

def _apigw1_apikey_create(logical_id, props, stack_name):
    data = {}
    for k in ("name", "description", "enabled", "stageKeys", "tags"):
        if k in props:
            data[k] = props[k]
    if "Name" in props:
        data["name"] = props["Name"]
    if "Enabled" in props:
        data["enabled"] = props["Enabled"]
    if "Description" in props:
        data["description"] = props["Description"]
    if "StageKeys" in props:
        data["stageKeys"] = props["StageKeys"]
    if not data.get("name"):
        data["name"] = _physical_name(stack_name, logical_id)
    status, _hdrs, body = _apigw1._create_api_key(data)
    resp = json.loads(body)
    key_id = resp["id"]
    return key_id, {"APIKeyId": key_id}


def _apigw1_apikey_delete(physical_id, props):
    _apigw1._delete_api_key(physical_id)


# --- API Gateway v1: UsagePlan ---

def _apigw1_usageplan_create(logical_id, props, stack_name):
    data = {}
    for k in ("description", "apiStages", "throttle", "quota", "tags"):
        if k in props:
            data[k] = props[k]
    if "Description" in props:
        data["description"] = props["Description"]
    if "ApiStages" in props:
        data["apiStages"] = props["ApiStages"]
    if "Throttle" in props:
        data["throttle"] = props["Throttle"]
    if "Quota" in props:
        data["quota"] = props["Quota"]
    data["name"] = props.get("UsagePlanName") or props.get("name") or _physical_name(stack_name, logical_id)
    status, _hdrs, body = _apigw1._create_usage_plan(data)
    resp = json.loads(body)
    plan_id = resp["id"]
    return plan_id, {"Id": plan_id}


def _apigw1_usageplan_delete(physical_id, props):
    _apigw1._delete_usage_plan(physical_id)


# --- API Gateway v1: UsagePlanKey ---

def _apigw1_upkey_create(logical_id, props, stack_name):
    plan_id = props["UsagePlanId"]
    data = {"keyId": props["KeyId"], "keyType": props.get("KeyType", "API_KEY")}
    status, _hdrs, body = _apigw1._create_usage_plan_key(plan_id, data)
    resp = json.loads(body)
    key_id = resp["id"]
    return f"{plan_id}/{key_id}", {}


def _apigw1_upkey_delete(physical_id, props):
    parts = physical_id.split("/", 1)
    plan_id = parts[0]
    key_id = parts[1] if len(parts) > 1 else ""
    _apigw1._delete_usage_plan_key(plan_id, key_id)


# ===========================================================================
# Resource Handler Registry
# ===========================================================================

_RESOURCE_HANDLERS = {
    "AWS::S3::Bucket": {"create": _s3_create, "delete": _s3_delete},
    "AWS::SQS::Queue": {"create": _sqs_create, "delete": _sqs_delete},
    "AWS::SNS::Topic": {"create": _sns_create, "delete": _sns_delete},
    "AWS::SNS::Subscription": {"create": _sns_sub_create, "delete": _sns_sub_delete},
    "AWS::DynamoDB::Table": {"create": _ddb_create, "delete": _ddb_delete},
    "AWS::Lambda::Function": {"create": _lambda_create, "delete": _lambda_delete},
    "AWS::IAM::Role": {"create": _iam_role_create, "delete": _iam_role_delete},
    "AWS::IAM::Policy": {"create": _iam_policy_create, "delete": _iam_policy_delete},
    "AWS::IAM::InstanceProfile": {"create": _iam_ip_create, "delete": _iam_ip_delete},
    "AWS::SSM::Parameter": {"create": _ssm_create, "delete": _ssm_delete},
    "AWS::Logs::LogGroup": {"create": _cwlogs_create, "delete": _cwlogs_delete},
    "AWS::Events::Rule": {"create": _eb_rule_create, "delete": _eb_rule_delete},
    "AWS::SecretsManager::Secret": {"create": _secretsmanager_create, "delete": _secretsmanager_delete},
    "AWS::Kinesis::Stream": {"create": _kinesis_create, "delete": _kinesis_delete},
    "AWS::CloudWatch::Alarm": {"create": _cw_alarm_create, "delete": _cw_alarm_delete},
    "AWS::CloudWatch::Dashboard": {"create": _cw_dashboard_create, "delete": _cw_dashboard_delete},
    "AWS::CertificateManager::Certificate": {"create": _acm_create, "delete": _acm_delete},
    "AWS::WAFv2::WebACL": {"create": _waf_webacl_create, "delete": _waf_webacl_delete},
    "AWS::WAFv2::IPSet": {"create": _waf_ipset_create, "delete": _waf_ipset_delete},
    "AWS::WAFv2::RuleGroup": {"create": _waf_rulegroup_create, "delete": _waf_rulegroup_delete},
    "AWS::StepFunctions::StateMachine": {"create": _sfn_create, "delete": _sfn_delete},
    "AWS::ECR::Repository": {"create": _ecr_create, "delete": _ecr_delete},
    "AWS::ECS::Cluster": {"create": _ecs_cluster_create, "delete": _ecs_cluster_delete},
    "AWS::ECS::TaskDefinition": {"create": _ecs_taskdef_create, "delete": _ecs_taskdef_delete},
    "AWS::ECS::Service": {"create": _ecs_service_create, "delete": _ecs_service_delete},
    "AWS::RDS::DBInstance": {"create": _rds_instance_create, "delete": _rds_instance_delete},
    "AWS::RDS::DBCluster": {"create": _rds_cluster_create, "delete": _rds_cluster_delete},
    "AWS::RDS::DBSubnetGroup": {"create": _rds_subnet_group_create, "delete": _rds_subnet_group_delete},
    "AWS::RDS::DBParameterGroup": {"create": _rds_param_group_create, "delete": _rds_param_group_delete},
    # ElastiCache
    "AWS::ElastiCache::CacheCluster": {"create": _elasticache_cluster_create, "delete": _elasticache_cluster_delete},
    "AWS::ElastiCache::ReplicationGroup": {"create": _elasticache_rg_create, "delete": _elasticache_rg_delete},
    "AWS::ElastiCache::SubnetGroup": {"create": _elasticache_subnet_create, "delete": _elasticache_subnet_delete},
    # Glue
    "AWS::Glue::Database": {"create": _glue_db_create, "delete": _glue_db_delete},
    "AWS::Glue::Table": {"create": _glue_table_create, "delete": _glue_table_delete},
    "AWS::Glue::Crawler": {"create": _glue_crawler_create, "delete": _glue_crawler_delete},
    "AWS::Glue::Job": {"create": _glue_job_create, "delete": _glue_job_delete},
    "AWS::Glue::Connection": {"create": _glue_conn_create, "delete": _glue_conn_delete},
    "AWS::Glue::Trigger": {"create": _glue_trigger_create, "delete": _glue_trigger_delete},
    "AWS::Glue::Workflow": {"create": _glue_workflow_create, "delete": _glue_workflow_delete},
    # Athena
    "AWS::Athena::WorkGroup": {"create": _athena_wg_create, "delete": _athena_wg_delete},
    "AWS::Athena::NamedQuery": {"create": _athena_nq_create, "delete": _athena_nq_delete},
    # API Gateway V2
    "AWS::ApiGatewayV2::Api": {"create": _apigw_api_create, "delete": _apigw_api_delete},
    "AWS::ApiGatewayV2::Route": {"create": _apigw_route_create, "delete": _apigw_route_delete},
    "AWS::ApiGatewayV2::Integration": {"create": _apigw_integration_create, "delete": _apigw_integration_delete},
    "AWS::ApiGatewayV2::Stage": {"create": _apigw_stage_create, "delete": _apigw_stage_delete},
    "AWS::ApiGatewayV2::Deployment": {"create": _apigw_deployment_create, "delete": _apigw_deployment_delete},
    "AWS::ApiGatewayV2::Authorizer": {"create": _apigw_authorizer_create, "delete": _apigw_authorizer_delete},
    # Firehose
    "AWS::KinesisFirehose::DeliveryStream": {"create": _firehose_create, "delete": _firehose_delete},
    # Route 53
    "AWS::Route53::HostedZone": {"create": _r53_zone_create, "delete": _r53_zone_delete},
    "AWS::Route53::HealthCheck": {"create": _r53_hc_create, "delete": _r53_hc_delete},
    # Cognito
    "AWS::Cognito::UserPool": {"create": _cognito_pool_create, "delete": _cognito_pool_delete},
    "AWS::Cognito::UserPoolClient": {"create": _cognito_client_create, "delete": _cognito_client_delete},
    "AWS::Cognito::IdentityPool": {"create": _cognito_idpool_create, "delete": _cognito_idpool_delete},
    # EC2
    "AWS::EC2::Instance": {"create": _ec2_instance_create, "delete": _ec2_instance_delete},
    "AWS::EC2::SecurityGroup": {"create": _ec2_sg_create, "delete": _ec2_sg_delete},
    "AWS::EC2::VPC": {"create": _ec2_vpc_create, "delete": _ec2_vpc_delete},
    "AWS::EC2::Subnet": {"create": _ec2_subnet_create, "delete": _ec2_subnet_delete},
    "AWS::EC2::InternetGateway": {"create": _ec2_igw_create, "delete": _ec2_igw_delete},
    "AWS::EC2::EIP": {"create": _ec2_eip_create, "delete": _ec2_eip_delete},
    "AWS::EC2::RouteTable": {"create": _ec2_rtb_create, "delete": _ec2_rtb_delete},
    "AWS::EC2::NetworkInterface": {"create": _ec2_eni_create, "delete": _ec2_eni_delete},
    "AWS::EC2::VPCEndpoint": {"create": _ec2_vpce_create, "delete": _ec2_vpce_delete},
    "AWS::EC2::Volume": {"create": _ec2_vol_create, "delete": _ec2_vol_delete},
    "AWS::EC2::KeyPair": {"create": _ec2_keypair_create, "delete": _ec2_keypair_delete},
    # EMR
    "AWS::EMR::Cluster": {"create": _emr_create, "delete": _emr_delete},
    # ALB/ELBv2
    "AWS::ElasticLoadBalancingV2::LoadBalancer": {"create": _alb_lb_create, "delete": _alb_lb_delete},
    "AWS::ElasticLoadBalancingV2::TargetGroup": {"create": _alb_tg_create, "delete": _alb_tg_delete},
    "AWS::ElasticLoadBalancingV2::Listener": {"create": _alb_listener_create, "delete": _alb_listener_delete},
    "AWS::ElasticLoadBalancingV2::ListenerRule": {"create": _alb_rule_create, "delete": _alb_rule_delete},
    # EFS
    "AWS::EFS::FileSystem": {"create": _efs_fs_create, "delete": _efs_fs_delete},
    "AWS::EFS::MountTarget": {"create": _efs_mt_create, "delete": _efs_mt_delete},
    "AWS::EFS::AccessPoint": {"create": _efs_ap_create, "delete": _efs_ap_delete},
    # KMS
    "AWS::KMS::Key": {"create": _kms_key_create, "delete": _kms_key_delete},
    "AWS::KMS::Alias": {"create": _kms_alias_create, "delete": _kms_alias_delete},
    # SQS QueuePolicy / S3 BucketPolicy / WAFv2 WebACLAssociation
    "AWS::SQS::QueuePolicy": {"create": _sqs_qp_create, "delete": _sqs_qp_delete},
    "AWS::WAFv2::WebACLAssociation": {"create": _wafv2_assoc_create, "delete": _wafv2_assoc_delete},
    "AWS::S3::BucketPolicy": {"create": _s3_bp_create, "delete": _s3_bp_delete},
    # API Gateway V1
    "AWS::ApiGateway::RestApi": {"create": _apigw1_restapi_create, "delete": _apigw1_restapi_delete},
    "AWS::ApiGateway::Resource": {"create": _apigw1_resource_create, "delete": _apigw1_resource_delete},
    "AWS::ApiGateway::Method": {"create": _apigw1_method_create, "delete": _apigw1_method_delete},
    "AWS::ApiGateway::Deployment": {"create": _apigw1_deployment_create, "delete": _apigw1_deployment_delete},
    "AWS::ApiGateway::Stage": {"create": _apigw1_stage_create, "delete": _apigw1_stage_delete},
    "AWS::ApiGateway::ApiKey": {"create": _apigw1_apikey_create, "delete": _apigw1_apikey_delete},
    "AWS::ApiGateway::UsagePlan": {"create": _apigw1_usageplan_create, "delete": _apigw1_usageplan_delete},
    "AWS::ApiGateway::UsagePlanKey": {"create": _apigw1_upkey_create, "delete": _apigw1_upkey_delete},
}
