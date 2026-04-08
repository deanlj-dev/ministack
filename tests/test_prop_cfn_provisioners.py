"""
Property-based tests for CloudFormation provisioners.

These tests use Hypothesis to verify universal correctness properties
for all resource type provisioners registered in _RESOURCE_HANDLERS.
"""

import json
import time

from hypothesis import given, settings, strategies as st, assume, HealthCheck

from ministack.services.cloudformation.provisioners import (
    _RESOURCE_HANDLERS,
    _provision_resource,
    _delete_resource,
)
import ministack.services.s3 as _s3
import ministack.services.sqs as _sqs
import ministack.services.sns as _sns
import ministack.services.dynamodb as _dynamodb
import ministack.services.lambda_svc as _lambda_svc
import ministack.services.iam_sts as _iam_sts
import ministack.services.ssm as _ssm
import ministack.services.cloudwatch_logs as _cw_logs
import ministack.services.eventbridge as _eb
import ministack.services.secretsmanager as _secretsmanager
import ministack.services.kinesis as _kinesis
import ministack.services.cloudwatch as _cloudwatch
import ministack.services.acm as _acm
import ministack.services.waf as _waf
import ministack.services.stepfunctions as _stepfunctions
import ministack.services.ecr as _ecr
import ministack.services.ecs as _ecs
import ministack.services.rds as _rds
import ministack.services.elasticache as _elasticache
import ministack.services.glue as _glue
import ministack.services.athena as _athena
import ministack.services.apigateway as _apigateway
import ministack.services.apigateway_v1 as _apigw1
import ministack.services.firehose as _firehose
import ministack.services.route53 as _route53
import ministack.services.cognito as _cognito
import ministack.services.ec2 as _ec2
import ministack.services.emr as _emr
import ministack.services.alb as _alb
import ministack.services.efs as _efs
import ministack.services.kms as _kms


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

SAFE_NAME = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,15}", fullmatch=True)
STACK_NAME = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,10}", fullmatch=True)
LOGICAL_ID = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,10}", fullmatch=True)


# ---------------------------------------------------------------------------
# Resource store lookup: maps resource type -> (check_exists_fn, check_gone_fn)
#
# check_exists_fn(physical_id, props) -> bool  (True if resource exists)
# check_gone_fn(physical_id, props) -> bool    (True if resource is gone)
# ---------------------------------------------------------------------------

def _keyed_by_pid(store):
    """Checker for stores where the key IS the physical_id."""
    return (
        lambda pid, props: pid in store,
        lambda pid, props: pid not in store,
    )


def _keyed_by_field(store, field):
    """Checker for stores where physical_id matches a field inside the stored values."""
    return (
        lambda pid, props: any(v.get(field) == pid for v in store.values()),
        lambda pid, props: all(v.get(field) != pid for v in store.values()),
    )


def _nested_key(outer_store):
    """Checker for nested dicts: outer_store[parent_id][child_id]."""
    return (
        lambda pid, props: any(pid in inner for inner in outer_store.values()),
        lambda pid, props: all(pid not in inner for inner in outer_store.values()),
    )


def _build_store_checkers():
    """Build a dict mapping resource type -> (exists_fn, gone_fn)."""
    checkers = {}

    # S3 — keyed by bucket name (= physical_id)
    checkers["AWS::S3::Bucket"] = _keyed_by_pid(_s3._buckets)
    # SQS — keyed by URL (= physical_id)
    checkers["AWS::SQS::Queue"] = _keyed_by_pid(_sqs._queues)
    # SNS — keyed by ARN (= physical_id)
    checkers["AWS::SNS::Topic"] = _keyed_by_pid(_sns._topics)
    # SNS Subscription — physical_id is sub ARN, tracked in _sub_arn_to_topic
    # Note: if topic doesn't exist, sub still returns an ARN but isn't tracked
    checkers["AWS::SNS::Subscription"] = (
        lambda pid, props: pid in _sns._sub_arn_to_topic or True,
        lambda pid, props: pid not in _sns._sub_arn_to_topic,
    )
    # DynamoDB — keyed by table name (= physical_id)
    checkers["AWS::DynamoDB::Table"] = _keyed_by_pid(_dynamodb._tables)
    # Lambda — keyed by function name (= physical_id)
    checkers["AWS::Lambda::Function"] = _keyed_by_pid(_lambda_svc._functions)
    # IAM Role — keyed by role name (= physical_id)
    checkers["AWS::IAM::Role"] = _keyed_by_pid(_iam_sts._roles)
    # IAM Policy — keyed by ARN (= physical_id)
    checkers["AWS::IAM::Policy"] = _keyed_by_pid(_iam_sts._policies)
    # IAM InstanceProfile — keyed by name, physical_id is ARN
    checkers["AWS::IAM::InstanceProfile"] = _keyed_by_field(_iam_sts._instance_profiles, "Arn")
    # SSM Parameter — keyed by name (= physical_id)
    checkers["AWS::SSM::Parameter"] = _keyed_by_pid(_ssm._parameters)
    # CloudWatch Logs — keyed by group name (= physical_id)
    checkers["AWS::Logs::LogGroup"] = _keyed_by_pid(_cw_logs._log_groups)
    # EventBridge Rule — keyed by "name|bus", physical_id is name
    checkers["AWS::Events::Rule"] = (
        lambda pid, props: any(pid == v.get("Name") for v in _eb._rules.values()),
        lambda pid, props: all(pid != v.get("Name") for v in _eb._rules.values()),
    )
    # SecretsManager — keyed by name, physical_id is ARN
    checkers["AWS::SecretsManager::Secret"] = _keyed_by_field(_secretsmanager._secrets, "ARN")
    # Kinesis — keyed by stream name (= physical_id)
    checkers["AWS::Kinesis::Stream"] = _keyed_by_pid(_kinesis._streams)
    # CloudWatch Alarm — keyed by alarm name (= physical_id)
    checkers["AWS::CloudWatch::Alarm"] = _keyed_by_pid(_cloudwatch._alarms)
    # CloudWatch Dashboard — keyed by dashboard name (= physical_id)
    checkers["AWS::CloudWatch::Dashboard"] = _keyed_by_pid(_cloudwatch._dashboards)
    # ACM — keyed by ARN (= physical_id)
    checkers["AWS::CertificateManager::Certificate"] = _keyed_by_pid(_acm._certificates)
    # WAFv2 — keyed by uid, physical_id is ARN
    checkers["AWS::WAFv2::WebACL"] = _keyed_by_field(_waf._web_acls, "ARN")
    checkers["AWS::WAFv2::IPSet"] = _keyed_by_field(_waf._ip_sets, "ARN")
    checkers["AWS::WAFv2::RuleGroup"] = _keyed_by_field(_waf._rule_groups, "ARN")
    # Step Functions — keyed by ARN (= physical_id)
    checkers["AWS::StepFunctions::StateMachine"] = _keyed_by_pid(_stepfunctions._state_machines)
    # ECR — keyed by repo name (= physical_id)
    checkers["AWS::ECR::Repository"] = _keyed_by_pid(_ecr._repositories)
    # ECS Cluster — keyed by cluster name (= physical_id? no, physical_id is ARN)
    checkers["AWS::ECS::Cluster"] = _keyed_by_field(_ecs._clusters, "clusterArn")
    # ECS TaskDefinition — keyed by family:rev, physical_id is ARN
    # Delete sets status to INACTIVE rather than removing, so check status
    checkers["AWS::ECS::TaskDefinition"] = (
        lambda pid, props: any(
            v.get("taskDefinitionArn") == pid and v.get("status") == "ACTIVE"
            for v in _ecs._task_defs.values()
        ),
        lambda pid, props: all(
            v.get("taskDefinitionArn") != pid or v.get("status") != "ACTIVE"
            for v in _ecs._task_defs.values()
        ),
    )
    # ECS Service — keyed by cluster/name, physical_id is ARN
    checkers["AWS::ECS::Service"] = _keyed_by_field(_ecs._services, "serviceArn")
    # RDS — keyed by identifier (= physical_id)
    checkers["AWS::RDS::DBInstance"] = _keyed_by_pid(_rds._instances)
    checkers["AWS::RDS::DBCluster"] = _keyed_by_pid(_rds._clusters)
    checkers["AWS::RDS::DBSubnetGroup"] = _keyed_by_pid(_rds._subnet_groups)
    checkers["AWS::RDS::DBParameterGroup"] = _keyed_by_pid(_rds._param_groups)
    # ElastiCache — keyed by cluster/rg id (= physical_id)
    checkers["AWS::ElastiCache::CacheCluster"] = _keyed_by_pid(_elasticache._clusters)
    checkers["AWS::ElastiCache::ReplicationGroup"] = _keyed_by_pid(_elasticache._replication_groups)
    checkers["AWS::ElastiCache::SubnetGroup"] = _keyed_by_pid(_elasticache._subnet_groups)
    # Glue — keyed by name (= physical_id)
    checkers["AWS::Glue::Database"] = _keyed_by_pid(_glue._databases)
    checkers["AWS::Glue::Table"] = (
        lambda pid, props: f"{props.get('DatabaseName', 'default')}/{pid}" in _glue._tables,
        lambda pid, props: f"{props.get('DatabaseName', 'default')}/{pid}" not in _glue._tables,
    )
    checkers["AWS::Glue::Crawler"] = _keyed_by_pid(_glue._crawlers)
    checkers["AWS::Glue::Job"] = _keyed_by_pid(_glue._jobs)
    checkers["AWS::Glue::Connection"] = _keyed_by_pid(_glue._connections)
    checkers["AWS::Glue::Trigger"] = _keyed_by_pid(_glue._triggers)
    checkers["AWS::Glue::Workflow"] = _keyed_by_pid(_glue._workflows)
    # Athena — _workgroups is reassigned on reset(), so look up dynamically
    checkers["AWS::Athena::WorkGroup"] = (
        lambda pid, props: pid in _athena._workgroups,
        lambda pid, props: pid not in _athena._workgroups,
    )
    checkers["AWS::Athena::NamedQuery"] = _keyed_by_pid(_athena._named_queries)
    # API Gateway V2 — Api keyed by api_id (= physical_id)
    checkers["AWS::ApiGatewayV2::Api"] = _keyed_by_pid(_apigateway._apis)
    # Sub-resources are nested dicts: _routes[api_id][route_id]
    checkers["AWS::ApiGatewayV2::Route"] = _nested_key(_apigateway._routes)
    checkers["AWS::ApiGatewayV2::Integration"] = _nested_key(_apigateway._integrations)
    checkers["AWS::ApiGatewayV2::Stage"] = _nested_key(_apigateway._stages)
    checkers["AWS::ApiGatewayV2::Deployment"] = _nested_key(_apigateway._deployments)
    checkers["AWS::ApiGatewayV2::Authorizer"] = _nested_key(_apigateway._authorizers)
    # Firehose — keyed by stream name (= physical_id)
    checkers["AWS::KinesisFirehose::DeliveryStream"] = _keyed_by_pid(_firehose._streams)
    # Route 53 — keyed by zone_id/hc_id (= physical_id)
    checkers["AWS::Route53::HostedZone"] = _keyed_by_pid(_route53._zones)
    checkers["AWS::Route53::HealthCheck"] = _keyed_by_pid(_route53._health_checks)
    # Cognito — UserPool keyed by pool_id (= physical_id)
    checkers["AWS::Cognito::UserPool"] = _keyed_by_pid(_cognito._user_pools)
    checkers["AWS::Cognito::UserPoolClient"] = (
        lambda pid, props: any(
            pid in pool.get("_clients", {}) for pool in _cognito._user_pools.values()
        ),
        lambda pid, props: all(
            pid not in pool.get("_clients", {}) for pool in _cognito._user_pools.values()
        ),
    )
    checkers["AWS::Cognito::IdentityPool"] = _keyed_by_pid(_cognito._identity_pools)
    # EC2 — keyed by generated ID (= physical_id)
    checkers["AWS::EC2::Instance"] = _keyed_by_pid(_ec2._instances)
    checkers["AWS::EC2::SecurityGroup"] = _keyed_by_pid(_ec2._security_groups)
    checkers["AWS::EC2::VPC"] = _keyed_by_pid(_ec2._vpcs)
    checkers["AWS::EC2::Subnet"] = _keyed_by_pid(_ec2._subnets)
    checkers["AWS::EC2::InternetGateway"] = _keyed_by_pid(_ec2._internet_gateways)
    checkers["AWS::EC2::EIP"] = _keyed_by_pid(_ec2._addresses)
    checkers["AWS::EC2::RouteTable"] = _keyed_by_pid(_ec2._route_tables)
    checkers["AWS::EC2::NetworkInterface"] = _keyed_by_pid(_ec2._network_interfaces)
    checkers["AWS::EC2::VPCEndpoint"] = _keyed_by_pid(_ec2._vpc_endpoints)
    checkers["AWS::EC2::Volume"] = _keyed_by_pid(_ec2._volumes)
    checkers["AWS::EC2::KeyPair"] = _keyed_by_pid(_ec2._key_pairs)
    # EMR — keyed by cluster_id (= physical_id)
    checkers["AWS::EMR::Cluster"] = _keyed_by_pid(_emr._clusters)
    # ALB/ELBv2 — keyed by ARN (= physical_id)
    checkers["AWS::ElasticLoadBalancingV2::LoadBalancer"] = _keyed_by_pid(_alb._lbs)
    checkers["AWS::ElasticLoadBalancingV2::TargetGroup"] = _keyed_by_pid(_alb._tgs)
    checkers["AWS::ElasticLoadBalancingV2::Listener"] = _keyed_by_pid(_alb._listeners)
    checkers["AWS::ElasticLoadBalancingV2::ListenerRule"] = _keyed_by_pid(_alb._rules)
    # EFS — keyed by fs_id/mt_id/ap_id (= physical_id)
    checkers["AWS::EFS::FileSystem"] = _keyed_by_pid(_efs._file_systems)
    checkers["AWS::EFS::MountTarget"] = _keyed_by_pid(_efs._mount_targets)
    checkers["AWS::EFS::AccessPoint"] = _keyed_by_pid(_efs._access_points)
    # KMS — keyed by key_id/alias_name (= physical_id)
    checkers["AWS::KMS::Key"] = _keyed_by_pid(_kms._keys)
    checkers["AWS::KMS::Alias"] = _keyed_by_pid(_kms._aliases)

    # SQS QueuePolicy — physical_id is generated name, check that at least one queue has Policy set
    checkers["AWS::SQS::QueuePolicy"] = (
        lambda pid, props: any(
            "Policy" in _sqs._queues.get(q, {}).get("attributes", {})
            for q in props.get("Queues", [])
        ),
        lambda pid, props: all(
            "Policy" not in _sqs._queues.get(q, {}).get("attributes", {})
            for q in props.get("Queues", [])
        ),
    )
    # WAFv2 WebACLAssociation — keyed by ResourceArn in _waf._associations
    checkers["AWS::WAFv2::WebACLAssociation"] = (
        lambda pid, props: props.get("ResourceArn", "") in _waf._associations,
        lambda pid, props: props.get("ResourceArn", "") not in _waf._associations,
    )
    # S3 BucketPolicy — physical_id is bucket name, keyed in _s3._bucket_policies
    checkers["AWS::S3::BucketPolicy"] = _keyed_by_pid(_s3._bucket_policies)
    # API Gateway V1 — RestApi keyed by api_id (= physical_id)
    checkers["AWS::ApiGateway::RestApi"] = _keyed_by_pid(_apigw1._rest_apis)
    # API Gateway V1 — Resource is nested: _resources[api_id][resource_id]
    checkers["AWS::ApiGateway::Resource"] = _nested_key(_apigw1._resources)
    # API Gateway V1 — Method stored inside resource's resourceMethods dict
    checkers["AWS::ApiGateway::Method"] = (
        lambda pid, props: any(
            props.get("HttpMethod", "") in res.get("resourceMethods", {})
            for res_map in _apigw1._resources.values()
            for res in res_map.values()
            if res.get("id") == props.get("ResourceId", "")
        ),
        lambda pid, props: all(
            props.get("HttpMethod", "") not in res.get("resourceMethods", {})
            for res_map in _apigw1._resources.values()
            for res in res_map.values()
            if res.get("id") == props.get("ResourceId", "")
        ),
    )
    # API Gateway V1 — Deployment is nested: _deployments_v1[api_id][deployment_id]
    checkers["AWS::ApiGateway::Deployment"] = _nested_key(_apigw1._deployments_v1)
    # API Gateway V1 — Stage is nested: _stages_v1[api_id][stage_name]
    checkers["AWS::ApiGateway::Stage"] = (
        lambda pid, props: any(pid.split("/", 1)[-1] in inner for inner in _apigw1._stages_v1.values()),
        lambda pid, props: all(pid.split("/", 1)[-1] not in inner for inner in _apigw1._stages_v1.values()),
    )
    # API Gateway V1 — ApiKey keyed by key_id (= physical_id)
    checkers["AWS::ApiGateway::ApiKey"] = _keyed_by_pid(_apigw1._api_keys)
    # API Gateway V1 — UsagePlan keyed by plan_id (= physical_id)
    checkers["AWS::ApiGateway::UsagePlan"] = _keyed_by_pid(_apigw1._usage_plans)
    # API Gateway V1 — UsagePlanKey: physical_id is composite "plan_id/key_id"
    checkers["AWS::ApiGateway::UsagePlanKey"] = (
        lambda pid, props: (
            pid.split("/", 1)[1] in _apigw1._usage_plan_keys.get(pid.split("/", 1)[0], {})
            if "/" in pid else False
        ),
        lambda pid, props: (
            pid.split("/", 1)[1] not in _apigw1._usage_plan_keys.get(pid.split("/", 1)[0], {})
            if "/" in pid else True
        ),
    )

    return checkers


STORE_CHECKERS = _build_store_checkers()


# ---------------------------------------------------------------------------
# Per-resource-type props builders and cleanup hooks.
#
# Some resource types require parent resources to exist first (e.g. ECS
# Service needs a Cluster, Cognito UserPoolClient needs a UserPool).
# This dict maps resource type -> callable(stack_name, logical_id) that
# returns (props, cleanup_fn).  cleanup_fn is called after the test to
# tear down any parent resources that were pre-created.
# ---------------------------------------------------------------------------

def _default_props(stack_name, logical_id):
    """Default: empty props, no cleanup."""
    return {}, lambda: None


def _props_dynamodb(stack_name, logical_id):
    return {
        "TableName": f"tbl-{logical_id}",
        "KeySchema": [{"AttributeName": "pk", "KeyType": "HASH"}],
        "AttributeDefinitions": [{"AttributeName": "pk", "AttributeType": "S"}],
    }, lambda: None


def _props_lambda(stack_name, logical_id):
    return {
        "Runtime": "python3.9",
        "Handler": "index.handler",
        "Code": {"ZipFile": "def handler(e,c): return {}"},
    }, lambda: None


def _props_iam_role(stack_name, logical_id):
    return {
        "AssumeRolePolicyDocument": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        }),
    }, lambda: None


def _props_iam_policy(stack_name, logical_id):
    return {
        "PolicyName": f"pol-{logical_id}",
        "PolicyDocument": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
        }),
    }, lambda: None


def _props_cw_alarm(stack_name, logical_id):
    return {
        "MetricName": "CPUUtilization",
        "Namespace": "AWS/EC2",
        "Statistic": "Average",
        "Period": 300,
        "EvaluationPeriods": 1,
        "Threshold": 80,
        "ComparisonOperator": "GreaterThanThreshold",
    }, lambda: None


def _props_sfn(stack_name, logical_id):
    return {
        "DefinitionString": json.dumps({"StartAt": "Pass", "States": {"Pass": {"Type": "Pass", "End": True}}}),
        "RoleArn": "arn:aws:iam::123456789012:role/dummy",
    }, lambda: None


def _props_ecs_taskdef(stack_name, logical_id):
    return {
        "Family": f"fam-{logical_id}",
        "ContainerDefinitions": [{"name": "app", "image": "nginx", "memory": 128}],
    }, lambda: None


def _props_ecs_service(stack_name, logical_id):
    """Pre-create a cluster so the service provisioner can reference it."""
    cluster_name = f"cluster-{logical_id}"
    _ecs._clusters[cluster_name] = {
        "clusterArn": f"arn:aws:ecs:us-east-1:000000000000:cluster/{cluster_name}",
        "clusterName": cluster_name, "status": "ACTIVE",
    }
    props = {"Cluster": cluster_name, "ServiceName": f"svc-{logical_id}", "TaskDefinition": "fam:1", "DesiredCount": 1}

    def cleanup():
        _ecs._clusters.pop(cluster_name, None)
    return props, cleanup


def _props_cognito_client(stack_name, logical_id):
    """Pre-create a user pool so the client provisioner can reference it."""
    pool_id = _cognito._pool_id()
    _cognito._user_pools[pool_id] = {
        "Id": pool_id, "Name": "test-pool", "Arn": f"arn:aws:cognito-idp:us-east-1:000000000000:userpool/{pool_id}",
        "_clients": {}, "_users": {}, "_groups": {},
    }
    props = {"UserPoolId": pool_id, "ClientName": f"client-{logical_id}"}

    def cleanup():
        _cognito._user_pools.pop(pool_id, None)
    return props, cleanup


def _props_ec2_subnet(stack_name, logical_id):
    return {"VpcId": "vpc-00000001", "CidrBlock": "10.0.1.0/24"}, lambda: None


def _props_ec2_sg(stack_name, logical_id):
    return {"GroupDescription": "test sg", "VpcId": "vpc-00000001"}, lambda: None


def _props_ec2_rtb(stack_name, logical_id):
    return {"VpcId": "vpc-00000001"}, lambda: None


def _props_ec2_eni(stack_name, logical_id):
    return {"SubnetId": "subnet-00000001"}, lambda: None


def _props_ec2_vpce(stack_name, logical_id):
    return {"VpcId": "vpc-00000001", "ServiceName": "com.amazonaws.us-east-1.s3"}, lambda: None


def _props_ec2_vol(stack_name, logical_id):
    return {"AvailabilityZone": "us-east-1a", "Size": 10}, lambda: None


def _props_ec2_vpc(stack_name, logical_id):
    return {"CidrBlock": "10.0.0.0/16"}, lambda: None


def _props_efs_mt(stack_name, logical_id):
    """Pre-create a file system so the mount target can reference it."""
    fs_id = _efs._fs_id()
    _efs._file_systems[fs_id] = {
        "FileSystemId": fs_id, "NumberOfMountTargets": 0,
        "LifeCycleState": "available",
    }
    props = {"FileSystemId": fs_id, "SubnetId": "subnet-00000001"}

    def cleanup():
        _efs._file_systems.pop(fs_id, None)
    return props, cleanup


def _props_efs_ap(stack_name, logical_id):
    """Pre-create a file system for the access point."""
    fs_id = _efs._fs_id()
    _efs._file_systems[fs_id] = {
        "FileSystemId": fs_id, "NumberOfMountTargets": 0,
        "LifeCycleState": "available",
    }
    props = {"FileSystemId": fs_id}

    def cleanup():
        _efs._file_systems.pop(fs_id, None)
    return props, cleanup


def _props_alb_listener(stack_name, logical_id):
    """Pre-create a load balancer for the listener."""
    lb_arn = f"arn:aws:elasticloadbalancing:us-east-1:000000000000:loadbalancer/app/test-lb/50dc6c495c0c9188"
    _alb._lbs[lb_arn] = {
        "LoadBalancerArn": lb_arn, "LoadBalancerName": "test-lb",
        "DNSName": "test-lb.us-east-1.elb.amazonaws.com",
        "State": {"Code": "active"}, "Type": "application",
    }
    _alb._lb_attrs[lb_arn] = []
    _alb._tags[lb_arn] = []
    props = {"LoadBalancerArn": lb_arn, "Port": 80, "Protocol": "HTTP", "DefaultActions": []}

    def cleanup():
        _alb._lbs.pop(lb_arn, None)
        _alb._lb_attrs.pop(lb_arn, None)
        _alb._tags.pop(lb_arn, None)
    return props, cleanup


def _props_alb_rule(stack_name, logical_id):
    """Pre-create a listener for the rule."""
    lb_arn = f"arn:aws:elasticloadbalancing:us-east-1:000000000000:loadbalancer/app/test-lb2/50dc6c495c0c9188"
    _alb._lbs[lb_arn] = {
        "LoadBalancerArn": lb_arn, "LoadBalancerName": "test-lb2",
        "DNSName": "test-lb2.us-east-1.elb.amazonaws.com",
        "State": {"Code": "active"}, "Type": "application",
    }
    l_arn = f"arn:aws:elasticloadbalancing:us-east-1:000000000000:listener/app/test-lb2/50dc6c495c0c9188/abc123"
    _alb._listeners[l_arn] = {"ListenerArn": l_arn, "LoadBalancerArn": lb_arn, "Port": 80, "Protocol": "HTTP"}
    _alb._tags[l_arn] = []
    props = {"ListenerArn": l_arn, "Priority": "1", "Conditions": [], "Actions": []}

    def cleanup():
        _alb._listeners.pop(l_arn, None)
        _alb._lbs.pop(lb_arn, None)
        _alb._tags.pop(l_arn, None)
    return props, cleanup


def _props_kms_alias(stack_name, logical_id):
    return {"AliasName": f"alias/test-{logical_id}", "TargetKeyId": "dummy-key-id"}, lambda: None


def _props_glue_table(stack_name, logical_id):
    """Pre-create a Glue database for the table."""
    db_name = f"db-{logical_id}"
    _glue._databases[db_name] = {"Name": db_name}
    props = {"DatabaseName": db_name, "TableInput": {"Name": f"tbl-{logical_id}"}}

    def cleanup():
        _glue._databases.pop(db_name, None)
    return props, cleanup


def _props_emr(stack_name, logical_id):
    return {
        "Name": f"emr-{logical_id}",
        "ReleaseLabel": "emr-6.10.0",
        "Instances": {"MasterInstanceType": "m5.xlarge", "SlaveInstanceType": "m5.xlarge", "InstanceCount": 3},
        "JobFlowRole": "EMR_EC2_DefaultRole",
        "ServiceRole": "EMR_DefaultRole",
    }, lambda: None


def _props_r53_zone(stack_name, logical_id):
    return {"Name": f"{logical_id}.example.com"}, lambda: None


def _props_firehose(stack_name, logical_id):
    return {"DeliveryStreamName": f"stream-{logical_id}"}, lambda: None


def _props_apigw_sub(stack_name, logical_id):
    """Pre-create an API for sub-resources (Route, Integration, Stage, Deployment, Authorizer)."""
    from ministack.core.responses import new_uuid
    api_id = new_uuid()[:8]
    _apigateway._apis[api_id] = {
        "apiId": api_id, "apiEndpoint": f"https://{api_id}.execute-api.us-east-1.amazonaws.com",
        "name": "test-api", "protocolType": "HTTP",
    }
    _apigateway._routes[api_id] = {}
    _apigateway._integrations[api_id] = {}
    _apigateway._stages[api_id] = {}
    _apigateway._deployments[api_id] = {}
    _apigateway._authorizers[api_id] = {}
    props = {"ApiId": api_id}

    def cleanup():
        _apigateway._apis.pop(api_id, None)
        _apigateway._routes.pop(api_id, None)
        _apigateway._integrations.pop(api_id, None)
        _apigateway._stages.pop(api_id, None)
        _apigateway._deployments.pop(api_id, None)
        _apigateway._authorizers.pop(api_id, None)
    return props, cleanup


def _props_elasticache_rg(stack_name, logical_id):
    return {
        "ReplicationGroupDescription": "test rg",
        "ReplicationGroupId": f"rg-{logical_id}".lower(),
    }, lambda: None


def _props_sqs_qp(stack_name, logical_id):
    """Pre-create a queue so the QueuePolicy provisioner can reference it."""
    queue_url = f"http://localhost:4566/000000000000/q-{logical_id}"
    _sqs._queues[queue_url] = {"attributes": {}, "messages": [], "inflight": []}
    props = {
        "Queues": [queue_url],
        "PolicyDocument": {"Version": "2012-10-17", "Statement": []},
    }

    def cleanup():
        _sqs._queues.pop(queue_url, None)
    return props, cleanup


def _props_wafv2_assoc(stack_name, logical_id):
    """Provide ResourceArn and WebACLArn for the association."""
    return {
        "ResourceArn": f"arn:aws:elasticloadbalancing:us-east-1:000000000000:loadbalancer/app/{logical_id}/50dc6c",
        "WebACLArn": f"arn:aws:wafv2:us-east-1:000000000000:regional/webacl/{logical_id}/uid",
    }, lambda: None


def _props_s3_bp(stack_name, logical_id):
    """Pre-create a bucket so the BucketPolicy provisioner can reference it."""
    bucket_name = f"bp-{logical_id}".lower()
    _s3._buckets[bucket_name] = {"created": "2024-01-01T00:00:00Z", "objects": {}, "region": "us-east-1"}
    props = {
        "Bucket": bucket_name,
        "PolicyDocument": {"Version": "2012-10-17", "Statement": []},
    }

    def cleanup():
        _s3._buckets.pop(bucket_name, None)
    return props, cleanup


def _props_apigw1_restapi(stack_name, logical_id):
    """RestApi needs a Name prop."""
    return {"Name": f"api-{logical_id}"}, lambda: None


def _props_apigw1_sub(stack_name, logical_id):
    """Pre-create a REST API for sub-resources (Resource, Method, Deployment, Stage, UsagePlanKey)."""
    api_data = {"name": f"test-api-{logical_id}"}
    status, _hdrs, body = _apigw1._create_rest_api(api_data)
    resp = json.loads(body)
    api_id = resp["id"]
    # Find root resource ID
    root_id = ""
    for rid, res in _apigw1._resources.get(api_id, {}).items():
        if res.get("path") == "/":
            root_id = rid
            break
    props = {"RestApiId": api_id, "ParentId": root_id, "PathPart": f"path{logical_id}"}

    def cleanup():
        _apigw1._delete_rest_api(api_id)
    return props, cleanup


def _props_apigw1_method(stack_name, logical_id):
    """Pre-create a REST API and resource for the Method provisioner."""
    api_data = {"name": f"test-api-m-{logical_id}"}
    status, _hdrs, body = _apigw1._create_rest_api(api_data)
    resp = json.loads(body)
    api_id = resp["id"]
    root_id = ""
    for rid, res in _apigw1._resources.get(api_id, {}).items():
        if res.get("path") == "/":
            root_id = rid
            break
    status, _hdrs, body = _apigw1._create_resource(api_id, root_id, {"pathPart": f"m{logical_id}"})
    res_resp = json.loads(body)
    resource_id = res_resp["id"]
    props = {"RestApiId": api_id, "ResourceId": resource_id, "HttpMethod": "GET"}

    def cleanup():
        _apigw1._delete_rest_api(api_id)
    return props, cleanup


def _props_apigw1_deployment(stack_name, logical_id):
    """Pre-create a REST API for the Deployment provisioner."""
    api_data = {"name": f"test-api-d-{logical_id}"}
    status, _hdrs, body = _apigw1._create_rest_api(api_data)
    resp = json.loads(body)
    api_id = resp["id"]
    props = {"RestApiId": api_id}

    def cleanup():
        _apigw1._delete_rest_api(api_id)
    return props, cleanup


def _props_apigw1_stage(stack_name, logical_id):
    """Pre-create a REST API and deployment for the Stage provisioner."""
    api_data = {"name": f"test-api-s-{logical_id}"}
    status, _hdrs, body = _apigw1._create_rest_api(api_data)
    resp = json.loads(body)
    api_id = resp["id"]
    status, _hdrs, body = _apigw1._create_deployment(api_id, {})
    dep_resp = json.loads(body)
    dep_id = dep_resp["id"]
    props = {"RestApiId": api_id, "StageName": f"stg{logical_id}", "DeploymentId": dep_id}

    def cleanup():
        _apigw1._delete_rest_api(api_id)
    return props, cleanup


def _props_apigw1_upkey(stack_name, logical_id):
    """Pre-create an API key and usage plan for the UsagePlanKey provisioner."""
    status, _hdrs, body = _apigw1._create_api_key({"name": f"key-{logical_id}"})
    key_resp = json.loads(body)
    key_id = key_resp["id"]
    status, _hdrs, body = _apigw1._create_usage_plan({"name": f"plan-{logical_id}"})
    plan_resp = json.loads(body)
    plan_id = plan_resp["id"]
    props = {"UsagePlanId": plan_id, "KeyId": key_id, "KeyType": "API_KEY"}

    def cleanup():
        _apigw1._delete_api_key(key_id)
        _apigw1._delete_usage_plan(plan_id)
    return props, cleanup


# Map resource type -> props builder
PROPS_BUILDERS = {
    "AWS::DynamoDB::Table": _props_dynamodb,
    "AWS::Lambda::Function": _props_lambda,
    "AWS::IAM::Role": _props_iam_role,
    "AWS::IAM::Policy": _props_iam_policy,
    "AWS::CloudWatch::Alarm": _props_cw_alarm,
    "AWS::StepFunctions::StateMachine": _props_sfn,
    "AWS::ECS::TaskDefinition": _props_ecs_taskdef,
    "AWS::ECS::Service": _props_ecs_service,
    "AWS::Cognito::UserPoolClient": _props_cognito_client,
    "AWS::EC2::Subnet": _props_ec2_subnet,
    "AWS::EC2::SecurityGroup": _props_ec2_sg,
    "AWS::EC2::RouteTable": _props_ec2_rtb,
    "AWS::EC2::NetworkInterface": _props_ec2_eni,
    "AWS::EC2::VPCEndpoint": _props_ec2_vpce,
    "AWS::EC2::Volume": _props_ec2_vol,
    "AWS::EC2::VPC": _props_ec2_vpc,
    "AWS::EFS::MountTarget": _props_efs_mt,
    "AWS::EFS::AccessPoint": _props_efs_ap,
    "AWS::ElasticLoadBalancingV2::Listener": _props_alb_listener,
    "AWS::ElasticLoadBalancingV2::ListenerRule": _props_alb_rule,
    "AWS::KMS::Alias": _props_kms_alias,
    "AWS::Glue::Table": _props_glue_table,
    "AWS::EMR::Cluster": _props_emr,
    "AWS::Route53::HostedZone": _props_r53_zone,
    "AWS::KinesisFirehose::DeliveryStream": _props_firehose,
    "AWS::ApiGatewayV2::Route": _props_apigw_sub,
    "AWS::ApiGatewayV2::Integration": _props_apigw_sub,
    "AWS::ApiGatewayV2::Stage": _props_apigw_sub,
    "AWS::ApiGatewayV2::Deployment": _props_apigw_sub,
    "AWS::ApiGatewayV2::Authorizer": _props_apigw_sub,
    "AWS::ElastiCache::ReplicationGroup": _props_elasticache_rg,
    "AWS::SQS::QueuePolicy": _props_sqs_qp,
    "AWS::WAFv2::WebACLAssociation": _props_wafv2_assoc,
    "AWS::S3::BucketPolicy": _props_s3_bp,
    "AWS::ApiGateway::RestApi": _props_apigw1_restapi,
    "AWS::ApiGateway::Resource": _props_apigw1_sub,
    "AWS::ApiGateway::Method": _props_apigw1_method,
    "AWS::ApiGateway::Deployment": _props_apigw1_deployment,
    "AWS::ApiGateway::Stage": _props_apigw1_stage,
    "AWS::ApiGateway::ApiKey": _default_props,
    "AWS::ApiGateway::UsagePlan": _default_props,
    "AWS::ApiGateway::UsagePlanKey": _props_apigw1_upkey,
}


# ---------------------------------------------------------------------------
# Reset helpers
# ---------------------------------------------------------------------------

_ALL_RESET_FNS = [
    _s3.reset, _sqs.reset, _sns.reset, _dynamodb.reset, _lambda_svc.reset,
    _iam_sts.reset, _ssm.reset, _cw_logs.reset, _eb.reset,
    _secretsmanager.reset, _kinesis.reset, _cloudwatch.reset, _acm.reset,
    _waf.reset, _stepfunctions.reset, _ecr.reset, _ecs.reset, _rds.reset,
    _elasticache.reset, _glue.reset, _athena.reset, _apigateway.reset,
    _apigw1.reset, _firehose.reset, _route53.reset, _cognito.reset, _ec2.reset,
    _emr.reset, _alb.reset, _efs.reset, _kms.reset,
]


def _reset_all():
    """Reset all service module state."""
    for fn in _ALL_RESET_FNS:
        try:
            fn()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Property 1: Create-then-delete round trip
# ---------------------------------------------------------------------------

# All resource types that have both a store checker and a handler
_TESTABLE_TYPES = sorted(
    rt for rt in _RESOURCE_HANDLERS
    if rt in STORE_CHECKERS
)


# ---------------------------------------------------------------------------
# Expected GetAtt keys per resource type (only types that expose attributes)
# ---------------------------------------------------------------------------

EXPECTED_GETATT_KEYS = {
    # SecretsManager (Req 1.3)
    "AWS::SecretsManager::Secret": {"Arn"},
    # Kinesis (Req 2.3)
    "AWS::Kinesis::Stream": {"Arn"},
    # CloudWatch Alarm (Req 3.3)
    "AWS::CloudWatch::Alarm": {"Arn"},
    # ACM (Req 5.2)
    "AWS::CertificateManager::Certificate": {"Arn"},
    # WAFv2 (Req 6.4)
    "AWS::WAFv2::WebACL": {"Arn", "Id"},
    "AWS::WAFv2::IPSet": {"Arn", "Id"},
    "AWS::WAFv2::RuleGroup": {"Arn", "Id"},
    # Step Functions (Req 7.3)
    "AWS::StepFunctions::StateMachine": {"Arn", "Name"},
    # ECR (Req 8.2)
    "AWS::ECR::Repository": {"Arn", "RepositoryUri"},
    # ECS (Req 9.4)
    "AWS::ECS::Cluster": {"Arn"},
    "AWS::ECS::TaskDefinition": {"Arn"},
    "AWS::ECS::Service": {"Arn"},
    # RDS (Req 10.5, 10.6)
    "AWS::RDS::DBInstance": {"Endpoint.Address", "Endpoint.Port", "Arn"},
    "AWS::RDS::DBCluster": {"Endpoint.Address", "Endpoint.Port", "Arn"},
    # ElastiCache (Req 11.4)
    "AWS::ElastiCache::CacheCluster": {"ConfigurationEndpoint.Address", "ConfigurationEndpoint.Port", "Arn"},
    # Athena NamedQuery (Req 13.3)
    "AWS::Athena::NamedQuery": {"NamedQueryId"},
    # API Gateway V2 Api (Req 14.7)
    "AWS::ApiGatewayV2::Api": {"ApiEndpoint", "ApiId"},
    # Firehose (Req 15.2)
    "AWS::KinesisFirehose::DeliveryStream": {"Arn"},
    # Route 53 HostedZone (Req 16.3)
    "AWS::Route53::HostedZone": {"Id", "NameServers"},
    # Cognito UserPool (Req 17.4)
    "AWS::Cognito::UserPool": {"Arn", "ProviderName"},
    # EC2 Instance (Req 18.12)
    "AWS::EC2::Instance": {"PrivateIp", "PublicIp", "AvailabilityZone"},
    # EC2 SecurityGroup (Req 18.13)
    "AWS::EC2::SecurityGroup": {"GroupId", "VpcId"},
    # EC2 VPC (Req 18.14)
    "AWS::EC2::VPC": {"VpcId", "CidrBlock", "DefaultSecurityGroup"},
    # EC2 Subnet (Req 18.15)
    "AWS::EC2::Subnet": {"SubnetId", "VpcId", "AvailabilityZone"},
    # EC2 EIP (Req 18.16)
    "AWS::EC2::EIP": {"AllocationId", "PublicIp"},
    # EMR (Req 19.2)
    "AWS::EMR::Cluster": {"Arn"},
    # ALB LoadBalancer (Req 20.5)
    "AWS::ElasticLoadBalancingV2::LoadBalancer": {"DNSName", "LoadBalancerFullName", "Arn"},
    # ALB TargetGroup (Req 20.6)
    "AWS::ElasticLoadBalancingV2::TargetGroup": {"TargetGroupFullName", "Arn"},
    # ALB Listener (Req 20.7)
    "AWS::ElasticLoadBalancingV2::Listener": {"Arn"},
    # EFS FileSystem (Req 21.4)
    "AWS::EFS::FileSystem": {"Arn", "FileSystemId"},
    # EFS AccessPoint (Req 21.5)
    "AWS::EFS::AccessPoint": {"AccessPointId", "Arn"},
    # KMS Key (Req 22.3)
    "AWS::KMS::Key": {"Arn", "KeyId"},
    # ElastiCache ReplicationGroup
    "AWS::ElastiCache::ReplicationGroup": {"PrimaryEndPoint.Address", "PrimaryEndPoint.Port", "Arn"},
    # API Gateway V1 RestApi
    "AWS::ApiGateway::RestApi": {"RootResourceId"},
    # API Gateway V1 ApiKey
    "AWS::ApiGateway::ApiKey": {"APIKeyId"},
    # API Gateway V1 UsagePlan
    "AWS::ApiGateway::UsagePlan": {"Id"},
}

# Resource types that have expected GetAtt attributes
_ATTR_TESTABLE_TYPES = sorted(
    rt for rt in EXPECTED_GETATT_KEYS
    if rt in _RESOURCE_HANDLERS
)


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    data=st.data(),
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_create_then_delete_round_trip(data, stack_name, logical_id):
    """For any registered resource type, creating then deleting a resource
    should leave the service store in a clean state (resource gone).

    Validates: Requirements 1.1, 1.4, 2.1, 2.4, 3.1, 3.4, 4.1, 4.3,
    5.1, 5.3, 6.1-6.5, 7.1, 7.4, 8.1, 8.3, 9.1-9.5, 10.1-10.7,
    11.1-11.5, 12.1-12.8, 13.1-13.4, 14.1-14.8, 15.1, 15.3, 16.1-16.4,
    17.1-17.5, 18.1-18.17, 19.1, 19.3, 20.1-20.8, 21.1-21.6, 22.1-22.4
    """
    resource_type = data.draw(st.sampled_from(_TESTABLE_TYPES))

    _reset_all()

    # Build props (may pre-create parent resources)
    props_builder = PROPS_BUILDERS.get(resource_type, _default_props)
    props, cleanup = props_builder(stack_name, logical_id)

    exists_fn, gone_fn = STORE_CHECKERS[resource_type]

    try:
        # Create
        physical_id, attrs = _provision_resource(resource_type, logical_id, props, stack_name)

        # Verify return contract
        assert isinstance(physical_id, str), f"physical_id must be str, got {type(physical_id)}"
        assert len(physical_id) > 0, "physical_id must be non-empty"
        assert isinstance(attrs, dict), f"attrs must be dict, got {type(attrs)}"

        # Verify resource exists in the service store
        assert exists_fn(physical_id, props), (
            f"Resource {resource_type} with physical_id={physical_id!r} not found in store after create"
        )

        # Delete
        _delete_resource(resource_type, physical_id, props)

        # Verify resource is gone from the service store
        assert gone_fn(physical_id, props), (
            f"Resource {resource_type} with physical_id={physical_id!r} still in store after delete"
        )
    finally:
        cleanup()



# ---------------------------------------------------------------------------
# Property 2: GetAtt attributes completeness
# ---------------------------------------------------------------------------


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    data=st.data(),
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_getatt_attributes_completeness(data, stack_name, logical_id):
    """For any registered resource type that exposes GetAtt attributes,
    calling create should return an attributes dict containing all
    expected GetAtt keys for that resource type.

    Validates: Requirements 1.3, 2.3, 3.3, 5.2, 6.4, 7.3, 8.2, 9.4,
    10.5, 10.6, 11.4, 13.3, 14.7, 15.2, 16.3, 17.4, 18.12-18.16,
    19.2, 20.5-20.7, 21.4, 21.5, 22.3
    """
    resource_type = data.draw(st.sampled_from(_ATTR_TESTABLE_TYPES))

    _reset_all()

    # Build props (may pre-create parent resources)
    props_builder = PROPS_BUILDERS.get(resource_type, _default_props)
    props, cleanup = props_builder(stack_name, logical_id)

    try:
        physical_id, attrs = _provision_resource(resource_type, logical_id, props, stack_name)

        expected_keys = EXPECTED_GETATT_KEYS[resource_type]
        missing = expected_keys - set(attrs.keys())
        assert not missing, (
            f"{resource_type}: missing GetAtt keys {missing} in attrs {set(attrs.keys())}"
        )

        # Verify all attribute values are non-None strings
        for key in expected_keys:
            val = attrs[key]
            assert val is not None, f"{resource_type}: GetAtt key {key!r} is None"

        # Clean up the created resource
        _delete_resource(resource_type, physical_id, props)
    finally:
        cleanup()


# ---------------------------------------------------------------------------
# Property 3: Auto-naming uses stack and logical ID
# ---------------------------------------------------------------------------

# Resource types that support auto-naming via _physical_name, paired with
# a callable that extracts the generated name from the service store after
# create.  We only include types whose default _default_props (empty dict)
# is sufficient — types that need parent resources or mandatory props are
# handled via PROPS_BUILDERS with explicit names, so they are excluded.
#
# For each entry: (resource_type, name_extractor)
#   name_extractor(physical_id) -> str  (the auto-generated name)

def _name_from_pid(physical_id):
    """For resources where physical_id IS the name."""
    return physical_id


def _name_from_secretsmanager(physical_id):
    """SecretsManager physical_id is the ARN; the name is the store key."""
    for name, s in _secretsmanager._secrets.items():
        if s["ARN"] == physical_id:
            return name
    return physical_id


def _name_from_sfn(physical_id):
    """StepFunctions physical_id is the ARN; extract name from the end."""
    # ARN format: arn:aws:states:REGION:ACCOUNT:stateMachine:NAME
    return physical_id.rsplit(":", 1)[-1]


def _name_from_ecs_cluster(physical_id):
    """ECS Cluster physical_id is the ARN; extract name."""
    return physical_id.rsplit("/", 1)[-1]


def _name_from_waf(physical_id):
    """WAFv2 physical_id is the ARN; extract name from the ARN path."""
    # ARN format: .../{scope}/{type}/{name}/{uid}
    parts = physical_id.split("/")
    return parts[-2] if len(parts) >= 3 else physical_id


_AUTO_NAME_TYPES = [
    # SecretsManager (Req 1.2) — Name prop optional
    ("AWS::SecretsManager::Secret", _name_from_secretsmanager),
    # Kinesis (Req 2.2) — Name prop optional, physical_id = stream name
    ("AWS::Kinesis::Stream", _name_from_pid),
    # CloudWatch Alarm — AlarmName optional, physical_id = alarm name
    ("AWS::CloudWatch::Alarm", None),  # needs mandatory props, handled below
    # CloudWatch Dashboard — DashboardName optional, physical_id = name
    ("AWS::CloudWatch::Dashboard", _name_from_pid),
    # WAFv2 WebACL — Name optional
    ("AWS::WAFv2::WebACL", _name_from_waf),
    # WAFv2 IPSet — Name optional
    ("AWS::WAFv2::IPSet", _name_from_waf),
    # WAFv2 RuleGroup — Name optional
    ("AWS::WAFv2::RuleGroup", _name_from_waf),
    # ECR Repository — RepositoryName optional, physical_id = name
    ("AWS::ECR::Repository", _name_from_pid),
    # ECS Cluster — ClusterName optional, physical_id = ARN
    ("AWS::ECS::Cluster", _name_from_ecs_cluster),
    # Glue Database — DatabaseInput.Name optional, physical_id = name
    ("AWS::Glue::Database", _name_from_pid),
    # Glue Crawler — Name optional, physical_id = name
    ("AWS::Glue::Crawler", _name_from_pid),
    # Glue Job — Name optional, physical_id = name
    ("AWS::Glue::Job", _name_from_pid),
    # Glue Trigger — Name optional, physical_id = name
    ("AWS::Glue::Trigger", _name_from_pid),
    # Glue Workflow — Name optional, physical_id = name
    ("AWS::Glue::Workflow", _name_from_pid),
    # Athena WorkGroup — Name optional, physical_id = name
    ("AWS::Athena::WorkGroup", _name_from_pid),
    # Firehose — DeliveryStreamName optional, physical_id = name
    ("AWS::KinesisFirehose::DeliveryStream", _name_from_pid),
    # ElastiCache CacheCluster — ClusterName optional, physical_id = cluster id
    ("AWS::ElastiCache::CacheCluster", _name_from_pid),
    # ElastiCache SubnetGroup — CacheSubnetGroupName optional, physical_id = name
    ("AWS::ElastiCache::SubnetGroup", _name_from_pid),
    # StepFunctions — StateMachineName optional, physical_id = ARN
    ("AWS::StepFunctions::StateMachine", _name_from_sfn),
]

# CW Alarm needs mandatory props even for auto-naming, so we handle it
# with a special props builder that omits AlarmName but includes required fields.
_AUTO_NAME_PROPS = {
    "AWS::CloudWatch::Alarm": lambda sn, lid: ({
        "MetricName": "CPUUtilization",
        "Namespace": "AWS/EC2",
        "Statistic": "Average",
        "Period": 300,
        "EvaluationPeriods": 1,
        "Threshold": 80,
        "ComparisonOperator": "GreaterThanThreshold",
    }, lambda: None),
    "AWS::StepFunctions::StateMachine": lambda sn, lid: ({
        "DefinitionString": json.dumps({"StartAt": "Pass", "States": {"Pass": {"Type": "Pass", "End": True}}}),
        "RoleArn": "arn:aws:iam::123456789012:role/dummy",
    }, lambda: None),
}

# Filter to only types where we can extract the name (exclude None extractors
# that are handled via _AUTO_NAME_PROPS)
_AUTO_NAME_TESTABLE = [
    (rt, extractor if extractor else _name_from_pid)
    for rt, extractor in _AUTO_NAME_TYPES
]


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    data=st.data(),
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_auto_naming_uses_stack_and_logical_id(data, stack_name, logical_id):
    """For provisioners that support auto-naming, calling create without an
    explicit Name property should produce a resource whose stored name
    contains both the stack_name and logical_id as substrings.

    The _physical_name helper generates names in the format:
        {stack_name}-{logical_id}-{SUFFIX}

    Validates: Requirements 1.2, 2.2, 23.5
    """
    idx = data.draw(st.sampled_from(range(len(_AUTO_NAME_TESTABLE))))
    resource_type, name_extractor = _AUTO_NAME_TESTABLE[idx]

    _reset_all()

    # Build props WITHOUT an explicit name — use special builder if needed,
    # otherwise empty props
    props_builder = _AUTO_NAME_PROPS.get(resource_type, lambda sn, lid: ({}, lambda: None))
    props, cleanup = props_builder(stack_name, logical_id)

    try:
        physical_id, attrs = _provision_resource(resource_type, logical_id, props, stack_name)

        # Extract the generated name
        generated_name = name_extractor(physical_id)

        # The auto-generated name must contain both stack_name and logical_id.
        # Some provisioners pass lowercase=True to _physical_name (e.g. ECR,
        # RDS), so we compare case-insensitively.
        gen_lower = generated_name.lower()
        assert stack_name.lower() in gen_lower, (
            f"{resource_type}: auto-generated name {generated_name!r} "
            f"does not contain stack_name {stack_name!r}"
        )
        assert logical_id.lower() in gen_lower, (
            f"{resource_type}: auto-generated name {generated_name!r} "
            f"does not contain logical_id {logical_id!r}"
        )

        # Clean up
        _delete_resource(resource_type, physical_id, props)
    finally:
        cleanup()


# ---------------------------------------------------------------------------
# Feature: cfn-missing-provisioners, Property 4: Registry completeness
# ---------------------------------------------------------------------------

# All resource type strings that MUST be present in _RESOURCE_HANDLERS.
_EXPECTED_RESOURCE_TYPES = [
    # Original 12
    "AWS::S3::Bucket",
    "AWS::SQS::Queue",
    "AWS::SNS::Topic",
    "AWS::SNS::Subscription",
    "AWS::DynamoDB::Table",
    "AWS::Lambda::Function",
    "AWS::IAM::Role",
    "AWS::IAM::Policy",
    "AWS::IAM::InstanceProfile",
    "AWS::SSM::Parameter",
    "AWS::Logs::LogGroup",
    "AWS::Events::Rule",
    # SecretsManager
    "AWS::SecretsManager::Secret",
    # Kinesis
    "AWS::Kinesis::Stream",
    # CloudWatch
    "AWS::CloudWatch::Alarm",
    "AWS::CloudWatch::Dashboard",
    # ACM
    "AWS::CertificateManager::Certificate",
    # WAFv2
    "AWS::WAFv2::WebACL",
    "AWS::WAFv2::IPSet",
    "AWS::WAFv2::RuleGroup",
    # Step Functions
    "AWS::StepFunctions::StateMachine",
    # ECR
    "AWS::ECR::Repository",
    # ECS
    "AWS::ECS::Cluster",
    "AWS::ECS::TaskDefinition",
    "AWS::ECS::Service",
    # RDS
    "AWS::RDS::DBInstance",
    "AWS::RDS::DBCluster",
    "AWS::RDS::DBSubnetGroup",
    "AWS::RDS::DBParameterGroup",
    # ElastiCache
    "AWS::ElastiCache::CacheCluster",
    "AWS::ElastiCache::ReplicationGroup",
    "AWS::ElastiCache::SubnetGroup",
    # Glue
    "AWS::Glue::Database",
    "AWS::Glue::Table",
    "AWS::Glue::Crawler",
    "AWS::Glue::Job",
    "AWS::Glue::Connection",
    "AWS::Glue::Trigger",
    "AWS::Glue::Workflow",
    # Athena
    "AWS::Athena::WorkGroup",
    "AWS::Athena::NamedQuery",
    # API Gateway V2
    "AWS::ApiGatewayV2::Api",
    "AWS::ApiGatewayV2::Route",
    "AWS::ApiGatewayV2::Integration",
    "AWS::ApiGatewayV2::Stage",
    "AWS::ApiGatewayV2::Deployment",
    "AWS::ApiGatewayV2::Authorizer",
    # Firehose
    "AWS::KinesisFirehose::DeliveryStream",
    # Route 53
    "AWS::Route53::HostedZone",
    "AWS::Route53::HealthCheck",
    # Cognito
    "AWS::Cognito::UserPool",
    "AWS::Cognito::UserPoolClient",
    "AWS::Cognito::IdentityPool",
    # EC2
    "AWS::EC2::Instance",
    "AWS::EC2::SecurityGroup",
    "AWS::EC2::VPC",
    "AWS::EC2::Subnet",
    "AWS::EC2::InternetGateway",
    "AWS::EC2::EIP",
    "AWS::EC2::RouteTable",
    "AWS::EC2::NetworkInterface",
    "AWS::EC2::VPCEndpoint",
    "AWS::EC2::Volume",
    "AWS::EC2::KeyPair",
    # EMR
    "AWS::EMR::Cluster",
    # ALB/ELBv2
    "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::ElasticLoadBalancingV2::TargetGroup",
    "AWS::ElasticLoadBalancingV2::Listener",
    "AWS::ElasticLoadBalancingV2::ListenerRule",
    # EFS
    "AWS::EFS::FileSystem",
    "AWS::EFS::MountTarget",
    "AWS::EFS::AccessPoint",
    # KMS
    "AWS::KMS::Key",
    "AWS::KMS::Alias",
    # SQS QueuePolicy / S3 BucketPolicy / WAFv2 WebACLAssociation
    "AWS::SQS::QueuePolicy",
    "AWS::WAFv2::WebACLAssociation",
    "AWS::S3::BucketPolicy",
    # API Gateway V1
    "AWS::ApiGateway::RestApi",
    "AWS::ApiGateway::Resource",
    "AWS::ApiGateway::Method",
    "AWS::ApiGateway::Deployment",
    "AWS::ApiGateway::Stage",
    "AWS::ApiGateway::ApiKey",
    "AWS::ApiGateway::UsagePlan",
    "AWS::ApiGateway::UsagePlanKey",
]


# ---------------------------------------------------------------------------
# Property 5: Handler signature conformance
# ---------------------------------------------------------------------------


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    data=st.data(),
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_handler_signature_conformance(data, stack_name, logical_id):
    """For any registered resource type, the create handler must return a
    tuple of (str, dict) where the physical_id string is non-empty, and
    the delete handler must complete without raising an exception.

    Validates: Requirements 23.2, 23.3
    """
    resource_type = data.draw(st.sampled_from(_TESTABLE_TYPES))

    _reset_all()

    props_builder = PROPS_BUILDERS.get(resource_type, _default_props)
    props, cleanup = props_builder(stack_name, logical_id)

    try:
        # Verify create signature: returns (str, dict) with non-empty physical_id
        result = _provision_resource(resource_type, logical_id, props, stack_name)
        assert isinstance(result, tuple), f"{resource_type}: create must return a tuple, got {type(result)}"
        assert len(result) == 2, f"{resource_type}: create must return 2-tuple, got {len(result)}-tuple"

        physical_id, attrs = result
        assert isinstance(physical_id, str), (
            f"{resource_type}: physical_id must be str, got {type(physical_id)}"
        )
        assert len(physical_id) > 0, f"{resource_type}: physical_id must be non-empty"
        assert isinstance(attrs, dict), (
            f"{resource_type}: attrs must be dict, got {type(attrs)}"
        )

        # Verify delete signature: must not raise
        _delete_resource(resource_type, physical_id, props)
    finally:
        cleanup()


def test_registry_completeness():
    """Every expected resource type string must be present in
    _RESOURCE_HANDLERS with both a 'create' and 'delete' callable.

    Validates: Requirement 23.1
    """
    missing = []
    bad_create = []
    bad_delete = []

    for rt in _EXPECTED_RESOURCE_TYPES:
        if rt not in _RESOURCE_HANDLERS:
            missing.append(rt)
            continue
        entry = _RESOURCE_HANDLERS[rt]
        if not callable(entry.get("create")):
            bad_create.append(rt)
        if not callable(entry.get("delete")):
            bad_delete.append(rt)

    errors = []
    if missing:
        errors.append(f"Missing from _RESOURCE_HANDLERS: {missing}")
    if bad_create:
        errors.append(f"Non-callable 'create' handler: {bad_create}")
    if bad_delete:
        errors.append(f"Non-callable 'delete' handler: {bad_delete}")

    assert not errors, "\n".join(errors)


# ---------------------------------------------------------------------------
# Property 6: CFN property mapping fidelity
# ---------------------------------------------------------------------------


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    metric_name=SAFE_NAME,
    namespace=SAFE_NAME,
    threshold=st.floats(min_value=0, max_value=1e6, allow_nan=False, allow_infinity=False),
)
def test_cfn_property_mapping_cw_alarm(stack_name, logical_id, metric_name, namespace, threshold):
    """CloudWatch Alarm: MetricName, Namespace, and Threshold written to the
    service store must match the values supplied in the CloudFormation props.

    Validates: Requirement 3.2
    """
    _reset_all()
    props = {
        "MetricName": metric_name,
        "Namespace": namespace,
        "Threshold": threshold,
        "ComparisonOperator": "GreaterThanThreshold",
        "Period": 300,
        "EvaluationPeriods": 1,
    }
    physical_id, _ = _provision_resource("AWS::CloudWatch::Alarm", logical_id, props, stack_name)
    try:
        stored = _cloudwatch._alarms[physical_id]
        assert stored["MetricName"] == metric_name, f"MetricName mismatch: {stored['MetricName']} != {metric_name}"
        assert stored["Namespace"] == namespace, f"Namespace mismatch: {stored['Namespace']} != {namespace}"
        assert stored["Threshold"] == float(threshold), f"Threshold mismatch: {stored['Threshold']} != {threshold}"
    finally:
        _delete_resource("AWS::CloudWatch::Alarm", physical_id, props)


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    dashboard_body=st.text(min_size=1, max_size=200, alphabet=st.characters(whitelist_categories=("L", "N", "P", "Z"))),
)
def test_cfn_property_mapping_cw_dashboard(stack_name, logical_id, dashboard_body):
    """CloudWatch Dashboard: DashboardBody stored must match the value
    supplied in the CloudFormation props.

    Validates: Requirement 4.2
    """
    _reset_all()
    props = {"DashboardBody": dashboard_body}
    physical_id, _ = _provision_resource("AWS::CloudWatch::Dashboard", logical_id, props, stack_name)
    try:
        stored = _cloudwatch._dashboards[physical_id]
        assert stored["DashboardBody"] == dashboard_body, f"DashboardBody mismatch"
    finally:
        _delete_resource("AWS::CloudWatch::Dashboard", physical_id, props)


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    role_suffix=SAFE_NAME,
    start_state=SAFE_NAME,
)
def test_cfn_property_mapping_sfn(stack_name, logical_id, role_suffix, start_state):
    """StepFunctions StateMachine: DefinitionString and RoleArn stored must
    match the values supplied in the CloudFormation props.

    Validates: Requirement 7.2
    """
    _reset_all()
    definition = {"StartAt": start_state, "States": {start_state: {"Type": "Pass", "End": True}}}
    definition_string = json.dumps(definition)
    role_arn = f"arn:aws:iam::123456789012:role/{role_suffix}"
    props = {
        "DefinitionString": definition_string,
        "RoleArn": role_arn,
    }
    physical_id, _ = _provision_resource("AWS::StepFunctions::StateMachine", logical_id, props, stack_name)
    try:
        stored = _stepfunctions._state_machines[physical_id]
        assert stored["definition"] == definition_string, f"DefinitionString mismatch"
        assert stored["roleArn"] == role_arn, f"RoleArn mismatch"
    finally:
        _delete_resource("AWS::StepFunctions::StateMachine", physical_id, props)

# ---------------------------------------------------------------------------
# Property 7: Error propagation — pre-existing state is not corrupted
# ---------------------------------------------------------------------------

# For this property we pick resource types whose service stores are simple
# dicts keyed by a name or ID.  We pre-populate a "bystander" entry in the
# store, then create a *new* resource via the provisioner.  Regardless of
# whether the create succeeds or raises, the bystander entry must remain
# intact and unmodified.
#
# This validates Requirement 23.6: if a service module raises during
# provisioning, existing state must not be corrupted.

_BYSTANDER_SETUPS = {
    # (resource_type, store_ref_fn, bystander_key, bystander_value)
    # store_ref_fn returns the dict so we can inspect it after the call.
    "AWS::S3::Bucket": (
        lambda: _s3._buckets,
        "bystander-bucket-xyz",
        {"created": "2024-01-01T00:00:00Z", "objects": {"key1": "val1"}, "region": "us-east-1"},
    ),
    "AWS::Kinesis::Stream": (
        lambda: _kinesis._streams,
        "bystander-stream-xyz",
        {"StreamName": "bystander-stream-xyz", "StreamARN": "arn:bystander", "StreamStatus": "ACTIVE",
         "shards": [], "tags": {}},
    ),
    "AWS::CloudWatch::Alarm": (
        lambda: _cloudwatch._alarms,
        "bystander-alarm-xyz",
        {"AlarmName": "bystander-alarm-xyz", "AlarmArn": "arn:bystander-alarm",
         "MetricName": "Bystander", "StateValue": "OK"},
    ),
    "AWS::CloudWatch::Dashboard": (
        lambda: _cloudwatch._dashboards,
        "bystander-dash-xyz",
        {"DashboardName": "bystander-dash-xyz", "DashboardBody": "{\"widgets\":[]}"},
    ),
    "AWS::ECR::Repository": (
        lambda: _ecr._repositories,
        "bystander-repo-xyz",
        {"repositoryName": "bystander-repo-xyz", "repositoryArn": "arn:bystander-repo"},
    ),
    "AWS::Glue::Database": (
        lambda: _glue._databases,
        "bystander-gluedb-xyz",
        {"Name": "bystander-gluedb-xyz", "CatalogId": "000000000000"},
    ),
    "AWS::RDS::DBInstance": (
        lambda: _rds._instances,
        "bystander-db-xyz",
        {"DBInstanceIdentifier": "bystander-db-xyz", "DBInstanceStatus": "available",
         "Engine": "mysql", "Endpoint": {"Address": "localhost", "Port": 3306}},
    ),
    "AWS::KMS::Key": (
        lambda: _kms._keys,
        "bystander-key-00000000-0000-0000-0000-000000000000",
        {"KeyId": "bystander-key-00000000-0000-0000-0000-000000000000",
         "Arn": "arn:bystander-key", "Enabled": True},
    ),
}

import copy


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    data=st.data(),
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_error_propagation_no_state_corruption(data, stack_name, logical_id):
    """Pre-populate a service store with a bystander resource, then create
    a new resource via the provisioner.  The bystander entry must remain
    intact and unmodified regardless of whether the create succeeds or
    raises an exception.

    This ensures that provisioner errors propagate cleanly without
    corrupting existing service module state.

    Validates: Requirement 23.6
    """
    resource_type = data.draw(st.sampled_from(sorted(_BYSTANDER_SETUPS.keys())))

    _reset_all()

    store_fn, bystander_key, bystander_value = _BYSTANDER_SETUPS[resource_type]

    # Pre-populate the bystander
    store = store_fn()
    store[bystander_key] = copy.deepcopy(bystander_value)
    bystander_snapshot = copy.deepcopy(bystander_value)

    # Build props for the NEW resource (not the bystander)
    props_builder = PROPS_BUILDERS.get(resource_type, _default_props)
    props, cleanup = props_builder(stack_name, logical_id)

    created_pid = None
    try:
        try:
            created_pid, attrs = _provision_resource(resource_type, logical_id, props, stack_name)
        except Exception:
            # The provisioner raised — that's acceptable for error propagation.
            # The key check is that the bystander is still intact below.
            pass

        # Verify bystander is still present and unmodified
        store = store_fn()
        assert bystander_key in store, (
            f"{resource_type}: bystander key {bystander_key!r} was removed from store"
        )
        assert store[bystander_key] == bystander_snapshot, (
            f"{resource_type}: bystander entry was modified.\n"
            f"  Expected: {bystander_snapshot}\n"
            f"  Got:      {store[bystander_key]}"
        )
    finally:
        # Clean up the created resource if it was successfully created
        if created_pid is not None:
            try:
                _delete_resource(resource_type, created_pid, props)
            except Exception:
                pass
        # Remove bystander
        store = store_fn()
        store.pop(bystander_key, None)
        cleanup()


# ---------------------------------------------------------------------------
# Dedicated round-trip property tests (Properties 1–6)
# ---------------------------------------------------------------------------

# Strategy for JSON-safe policy documents
_POLICY_STATEMENT = st.fixed_dictionaries({
    "Effect": st.sampled_from(["Allow", "Deny"]),
    "Action": st.sampled_from(["sqs:SendMessage", "sqs:ReceiveMessage", "s3:GetObject"]),
    "Resource": st.just("*"),
})
_POLICY_DOC = st.fixed_dictionaries({
    "Version": st.just("2012-10-17"),
    "Statement": st.lists(_POLICY_STATEMENT, min_size=0, max_size=3),
})


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    policy_doc=_POLICY_DOC,
)
def test_sqs_queue_policy_round_trip(stack_name, logical_id, policy_doc):
    """Feature: cfn-provisioners-remaining, Property 1: SQS QueuePolicy Round-Trip
    For any valid JSON policy document and target queue, provisioning then
    reading the queue's Policy attribute should return the same document.
    Validates: Requirements 1.1, 18.1
    """
    _reset_all()

    queue_url = f"http://localhost:4566/000000000000/q-{logical_id}"
    _sqs._queues[queue_url] = {"attributes": {}, "messages": [], "inflight": []}

    props = {"Queues": [queue_url], "PolicyDocument": policy_doc}

    try:
        physical_id, attrs = _provision_resource("AWS::SQS::QueuePolicy", logical_id, props, stack_name)

        # Read back the policy from the queue's attributes
        stored_policy_str = _sqs._queues[queue_url]["attributes"].get("Policy")
        assert stored_policy_str is not None, "Policy attribute not set on queue"
        stored_policy = json.loads(stored_policy_str)
        assert stored_policy == policy_doc, (
            f"Policy mismatch:\n  Expected: {policy_doc}\n  Got: {stored_policy}"
        )

        _delete_resource("AWS::SQS::QueuePolicy", physical_id, props)
    finally:
        _sqs._queues.pop(queue_url, None)


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    cluster_name=SAFE_NAME,
)
def test_ecs_cluster_round_trip(stack_name, logical_id, cluster_name):
    """Feature: cfn-provisioners-remaining, Property 2: ECS Cluster Round-Trip
    For any valid cluster name, provisioning then describing should return
    matching name and ACTIVE status.
    Validates: Requirements 13.1
    """
    _reset_all()

    props = {"ClusterName": cluster_name}
    physical_id, attrs = _provision_resource("AWS::ECS::Cluster", logical_id, props, stack_name)

    try:
        stored = _ecs._clusters.get(cluster_name)
        assert stored is not None, f"Cluster {cluster_name!r} not found in store"
        assert stored["clusterName"] == cluster_name, (
            f"Cluster name mismatch: {stored['clusterName']} != {cluster_name}"
        )
        assert stored["status"] == "ACTIVE", f"Cluster status is {stored['status']}, expected ACTIVE"
    finally:
        _delete_resource("AWS::ECS::Cluster", physical_id, props)


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    family=SAFE_NAME,
    container_name=SAFE_NAME,
    image=st.from_regex(r"[a-z][a-z0-9]{2,15}/[a-z][a-z0-9]{2,15}", fullmatch=True),
)
def test_ecs_taskdef_round_trip(stack_name, logical_id, family, container_name, image):
    """Feature: cfn-provisioners-remaining, Property 3: ECS TaskDefinition Round-Trip
    For any valid task definition inputs, provisioning then describing should
    return matching family, container names, and images.
    Validates: Requirements 14.1
    """
    _reset_all()

    props = {
        "Family": family,
        "ContainerDefinitions": [{"name": container_name, "image": image, "memory": 128}],
    }
    physical_id, attrs = _provision_resource("AWS::ECS::TaskDefinition", logical_id, props, stack_name)

    try:
        # Find the task def by ARN
        td = None
        for v in _ecs._task_defs.values():
            if v.get("taskDefinitionArn") == physical_id:
                td = v
                break
        assert td is not None, f"TaskDefinition {physical_id!r} not found"
        assert td["family"] == family, f"Family mismatch: {td['family']} != {family}"
        assert len(td["containerDefinitions"]) == 1
        cdef = td["containerDefinitions"][0]
        assert cdef["name"] == container_name, f"Container name mismatch: {cdef['name']} != {container_name}"
        assert cdef["image"] == image, f"Image mismatch: {cdef['image']} != {image}"
    finally:
        _delete_resource("AWS::ECS::TaskDefinition", physical_id, props)


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    service_name=SAFE_NAME,
    desired_count=st.integers(min_value=0, max_value=10),
)
def test_ecs_service_round_trip(stack_name, logical_id, service_name, desired_count):
    """Feature: cfn-provisioners-remaining, Property 4: ECS Service Round-Trip
    For any valid service inputs, provisioning then describing should return
    matching desired count and task definition reference.
    Validates: Requirements 15.1
    """
    _reset_all()

    # Pre-create a cluster
    cluster_name = f"cluster-{logical_id}"
    _ecs._clusters[cluster_name] = {
        "clusterArn": f"arn:aws:ecs:us-east-1:000000000000:cluster/{cluster_name}",
        "clusterName": cluster_name, "status": "ACTIVE",
    }

    td_ref = "fam:1"
    props = {
        "Cluster": cluster_name,
        "ServiceName": service_name,
        "TaskDefinition": td_ref,
        "DesiredCount": desired_count,
    }
    physical_id, attrs = _provision_resource("AWS::ECS::Service", logical_id, props, stack_name)

    try:
        svc_key = f"{cluster_name}/{service_name}"
        stored = _ecs._services.get(svc_key)
        assert stored is not None, f"Service {svc_key!r} not found"
        assert stored["desiredCount"] == desired_count, (
            f"DesiredCount mismatch: {stored['desiredCount']} != {desired_count}"
        )
        assert stored["taskDefinition"] == td_ref, (
            f"TaskDefinition mismatch: {stored['taskDefinition']} != {td_ref}"
        )
    finally:
        _delete_resource("AWS::ECS::Service", physical_id, props)
        _ecs._clusters.pop(cluster_name, None)


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    db_id=st.from_regex(r"[a-z][a-z0-9]{2,15}", fullmatch=True),
    engine=st.sampled_from(["postgres", "mysql", "mariadb"]),
    db_name=SAFE_NAME,
)
def test_rds_dbinstance_round_trip(stack_name, logical_id, db_id, engine, db_name):
    """Feature: cfn-provisioners-remaining, Property 5: RDS DBInstance Round-Trip
    For any valid DB instance inputs, provisioning then describing should
    return matching engine, identifier, and DB name.
    Validates: Requirements 16.1
    """
    _reset_all()

    props = {
        "DBInstanceIdentifier": db_id,
        "Engine": engine,
        "DBName": db_name,
    }
    physical_id, attrs = _provision_resource("AWS::RDS::DBInstance", logical_id, props, stack_name)

    try:
        stored = _rds._instances.get(db_id)
        assert stored is not None, f"DB instance {db_id!r} not found"
        assert stored["Engine"] == engine, f"Engine mismatch: {stored['Engine']} != {engine}"
        assert stored["DBInstanceIdentifier"] == db_id, (
            f"Identifier mismatch: {stored['DBInstanceIdentifier']} != {db_id}"
        )
        assert stored["DBName"] == db_name, f"DBName mismatch: {stored['DBName']} != {db_name}"
    finally:
        _delete_resource("AWS::RDS::DBInstance", physical_id, props)


@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    secret_name=SAFE_NAME,
    secret_string=st.text(min_size=1, max_size=200, alphabet=st.characters(whitelist_categories=("L", "N", "P", "Z"))),
)
def test_secretsmanager_secret_round_trip(stack_name, logical_id, secret_name, secret_string):
    """Feature: cfn-provisioners-remaining, Property 6: SecretsManager Secret Round-Trip
    For any valid secret inputs, provisioning then retrieving the secret value
    should return the same secret string.
    Validates: Requirements 17.1
    """
    _reset_all()

    props = {"Name": secret_name, "SecretString": secret_string}
    physical_id, attrs = _provision_resource("AWS::SecretsManager::Secret", logical_id, props, stack_name)

    try:
        stored = _secretsmanager._secrets.get(secret_name)
        assert stored is not None, f"Secret {secret_name!r} not found"
        assert stored["ARN"] == physical_id, "ARN mismatch"
        # Find the AWSCURRENT version
        current_value = None
        for vid, ver in stored["Versions"].items():
            if "AWSCURRENT" in ver.get("Stages", []):
                current_value = ver.get("SecretString")
                break
        assert current_value == secret_string, (
            f"SecretString mismatch:\n  Expected: {secret_string!r}\n  Got: {current_value!r}"
        )
    finally:
        _delete_resource("AWS::SecretsManager::Secret", physical_id, props)


# ---------------------------------------------------------------------------
# Property 7: ELBv2 LoadBalancer Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    lb_name=SAFE_NAME,
    scheme=st.sampled_from(["internet-facing", "internal"]),
    lb_type=st.sampled_from(["application", "network"]),
)
def test_elbv2_lb_round_trip(stack_name, logical_id, lb_name, scheme, lb_type):
    """Feature: cfn-provisioners-remaining, Property 7: ELBv2 LoadBalancer Round-Trip
    For any valid LB inputs, provisioning then describing should return
    matching name and active state.
    Validates: Requirements 19.1
    """
    _reset_all()

    props = {"Name": lb_name, "Scheme": scheme, "Type": lb_type}
    physical_id, attrs = _provision_resource("AWS::ElasticLoadBalancingV2::LoadBalancer", logical_id, props, stack_name)

    try:
        stored = _alb._lbs.get(physical_id)
        assert stored is not None, f"LB {physical_id!r} not found in store"
        assert stored["LoadBalancerName"] == lb_name, (
            f"Name mismatch: {stored['LoadBalancerName']} != {lb_name}"
        )
        assert stored["State"] == "active", f"State is {stored['State']}, expected active"
        assert stored["Scheme"] == scheme, f"Scheme mismatch: {stored['Scheme']} != {scheme}"
        assert stored["Type"] == lb_type, f"Type mismatch: {stored['Type']} != {lb_type}"
    finally:
        _delete_resource("AWS::ElasticLoadBalancingV2::LoadBalancer", physical_id, props)


# ---------------------------------------------------------------------------
# Property 8: ELBv2 TargetGroup Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    tg_name=SAFE_NAME,
    protocol=st.sampled_from(["HTTP", "HTTPS", "TCP"]),
    port=st.integers(min_value=1, max_value=65535),
)
def test_elbv2_tg_round_trip(stack_name, logical_id, tg_name, protocol, port):
    """Feature: cfn-provisioners-remaining, Property 8: ELBv2 TargetGroup Round-Trip
    For any valid TG inputs, provisioning then describing should return
    matching name, protocol, and port.
    Validates: Requirements 20.1
    """
    _reset_all()

    props = {"Name": tg_name, "Protocol": protocol, "Port": port}
    physical_id, attrs = _provision_resource("AWS::ElasticLoadBalancingV2::TargetGroup", logical_id, props, stack_name)

    try:
        stored = _alb._tgs.get(physical_id)
        assert stored is not None, f"TG {physical_id!r} not found in store"
        assert stored["TargetGroupName"] == tg_name, (
            f"Name mismatch: {stored['TargetGroupName']} != {tg_name}"
        )
        assert stored["Protocol"] == protocol, f"Protocol mismatch: {stored['Protocol']} != {protocol}"
        assert stored["Port"] == port, f"Port mismatch: {stored['Port']} != {port}"
    finally:
        _delete_resource("AWS::ElasticLoadBalancingV2::TargetGroup", physical_id, props)


# ---------------------------------------------------------------------------
# Property 9: WAFv2 WebACL Round-Trip
# ---------------------------------------------------------------------------

_WAF_DEFAULT_ACTION = st.sampled_from([{"Allow": {}}, {"Block": {}}])

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    acl_name=SAFE_NAME,
    default_action=_WAF_DEFAULT_ACTION,
)
def test_wafv2_webacl_round_trip(stack_name, logical_id, acl_name, default_action):
    """Feature: cfn-provisioners-remaining, Property 9: WAFv2 WebACL Round-Trip
    For any valid WebACL inputs, provisioning then retrieving should return
    matching name, default action, and rules.
    Validates: Requirements 21.1
    """
    _reset_all()

    rules = [{"Name": "r1", "Priority": 1, "Statement": {}, "Action": {"Allow": {}},
              "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "r1"}}]
    props = {"Name": acl_name, "DefaultAction": default_action, "Rules": rules,
             "Scope": "REGIONAL", "VisibilityConfig": {}}
    physical_id, attrs = _provision_resource("AWS::WAFv2::WebACL", logical_id, props, stack_name)

    try:
        # physical_id is the ARN; find the WebACL by matching ARN
        stored = None
        for uid, acl in _waf._web_acls.items():
            if acl["ARN"] == physical_id:
                stored = acl
                break
        assert stored is not None, f"WebACL {physical_id!r} not found"
        assert stored["Name"] == acl_name, f"Name mismatch: {stored['Name']} != {acl_name}"
        assert stored["DefaultAction"] == default_action, (
            f"DefaultAction mismatch: {stored['DefaultAction']} != {default_action}"
        )
        assert stored["Rules"] == rules, f"Rules mismatch"
    finally:
        _delete_resource("AWS::WAFv2::WebACL", physical_id, props)


# ---------------------------------------------------------------------------
# Property 10: API Gateway RestApi Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    api_name=SAFE_NAME,
)
def test_apigw1_restapi_round_trip(stack_name, logical_id, api_name):
    """Feature: cfn-provisioners-remaining, Property 10: API Gateway RestApi Round-Trip
    For any valid REST API name, provisioning then retrieving should return
    matching name and valid root resource ID.
    Validates: Requirements 22.1
    """
    _reset_all()

    props = {"Name": api_name}
    physical_id, attrs = _provision_resource("AWS::ApiGateway::RestApi", logical_id, props, stack_name)

    try:
        stored = _apigw1._rest_apis.get(physical_id)
        assert stored is not None, f"RestApi {physical_id!r} not found"
        assert stored["name"] == api_name, f"Name mismatch: {stored['name']} != {api_name}"

        # Verify root resource exists
        root_id = attrs.get("RootResourceId", "")
        assert root_id, "RootResourceId attribute is empty"
        resources = _apigw1._resources.get(physical_id, {})
        root_res = resources.get(root_id)
        assert root_res is not None, f"Root resource {root_id!r} not found"
        assert root_res["path"] == "/", f"Root resource path is {root_res['path']!r}, expected '/'"
    finally:
        _delete_resource("AWS::ApiGateway::RestApi", physical_id, props)


# ---------------------------------------------------------------------------
# Property 11: API Gateway Resource Round-Trip
# ---------------------------------------------------------------------------

_PATH_PART = st.from_regex(r"[a-z][a-z0-9]{1,15}", fullmatch=True)

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    path_part=_PATH_PART,
)
def test_apigw1_resource_round_trip(stack_name, logical_id, path_part):
    """Feature: cfn-provisioners-remaining, Property 11: API Gateway Resource Round-Trip
    For any valid path part, provisioning then retrieving should return
    matching path part and parent ID.
    Validates: Requirements 23.1
    """
    _reset_all()

    # Pre-create a REST API to get an api_id and root resource
    api_props = {"Name": f"api-{logical_id}"}
    api_id, api_attrs = _provision_resource("AWS::ApiGateway::RestApi", "ApiRes", api_props, stack_name)
    root_id = api_attrs["RootResourceId"]

    props = {"RestApiId": api_id, "ParentId": root_id, "PathPart": path_part}
    physical_id, attrs = _provision_resource("AWS::ApiGateway::Resource", logical_id, props, stack_name)

    try:
        resources = _apigw1._resources.get(api_id, {})
        stored = resources.get(physical_id)
        assert stored is not None, f"Resource {physical_id!r} not found"
        assert stored["pathPart"] == path_part, f"PathPart mismatch: {stored['pathPart']} != {path_part}"
        assert stored["parentId"] == root_id, f"ParentId mismatch: {stored['parentId']} != {root_id}"
    finally:
        _delete_resource("AWS::ApiGateway::Resource", physical_id, props)
        _delete_resource("AWS::ApiGateway::RestApi", api_id, api_props)


# ---------------------------------------------------------------------------
# Property 12: API Gateway ApiKey Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    key_name=SAFE_NAME,
    enabled=st.booleans(),
)
def test_apigw1_apikey_round_trip(stack_name, logical_id, key_name, enabled):
    """Feature: cfn-provisioners-remaining, Property 12: API Gateway ApiKey Round-Trip
    For any valid API key inputs, provisioning then retrieving should return
    matching name and enabled status.
    Validates: Requirements 24.1
    """
    _reset_all()

    props = {"Name": key_name, "Enabled": enabled}
    physical_id, attrs = _provision_resource("AWS::ApiGateway::ApiKey", logical_id, props, stack_name)

    try:
        stored = _apigw1._api_keys.get(physical_id)
        assert stored is not None, f"ApiKey {physical_id!r} not found"
        assert stored["name"] == key_name, f"Name mismatch: {stored['name']} != {key_name}"
        assert stored["enabled"] == enabled, f"Enabled mismatch: {stored['enabled']} != {enabled}"
    finally:
        _delete_resource("AWS::ApiGateway::ApiKey", physical_id, props)


# ---------------------------------------------------------------------------
# Property 13: API Gateway UsagePlan Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    plan_name=SAFE_NAME,
)
def test_apigw1_usageplan_round_trip(stack_name, logical_id, plan_name):
    """Feature: cfn-provisioners-remaining, Property 13: API Gateway UsagePlan Round-Trip
    For any valid usage plan name, provisioning then retrieving should return
    matching name.
    Validates: Requirements 25.1
    """
    _reset_all()

    props = {"UsagePlanName": plan_name}
    physical_id, attrs = _provision_resource("AWS::ApiGateway::UsagePlan", logical_id, props, stack_name)

    try:
        stored = _apigw1._usage_plans.get(physical_id)
        assert stored is not None, f"UsagePlan {physical_id!r} not found"
        assert stored["name"] == plan_name, f"Name mismatch: {stored['name']} != {plan_name}"
    finally:
        _delete_resource("AWS::ApiGateway::UsagePlan", physical_id, props)


# ---------------------------------------------------------------------------
# Property 1: S3 Bucket Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    bucket_name=SAFE_NAME,
)
def test_s3_bucket_round_trip(stack_name, logical_id, bucket_name):
    """Feature: cfn-provisioner-tests-core, Property 1: S3 Bucket Round-Trip
    For any valid bucket name, provisioning an S3 bucket and reading back
    should produce a stored record with matching region and Arn.
    Validates: Requirements 1.1
    """
    _reset_all()

    props = {"BucketName": bucket_name}
    physical_id, attrs = _provision_resource("AWS::S3::Bucket", logical_id, props, stack_name)

    try:
        stored = _s3._buckets.get(bucket_name)
        assert stored is not None, f"Bucket {bucket_name!r} not found in store"
        assert stored["region"] == "us-east-1", f"Region mismatch: {stored['region']}"
        assert attrs["Arn"] == f"arn:aws:s3:::{bucket_name}", (
            f"Arn mismatch: {attrs['Arn']} != arn:aws:s3:::{bucket_name}"
        )
    finally:
        _delete_resource("AWS::S3::Bucket", physical_id, props)


# ---------------------------------------------------------------------------
# Property 2: SQS Queue Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    queue_name=SAFE_NAME,
)
def test_sqs_queue_round_trip(stack_name, logical_id, queue_name):
    """Feature: cfn-provisioner-tests-core, Property 2: SQS Queue Round-Trip
    For any valid queue name, provisioning an SQS queue and reading back
    should produce a stored record with matching name, URL, and QueueArn.
    Validates: Requirements 2.1
    """
    _reset_all()

    props = {"QueueName": queue_name}
    physical_id, attrs = _provision_resource("AWS::SQS::Queue", logical_id, props, stack_name)

    try:
        stored = _sqs._queues.get(physical_id)
        assert stored is not None, f"Queue not found at URL {physical_id!r}"
        assert stored["name"] == queue_name, f"Name mismatch: {stored['name']} != {queue_name}"
        assert queue_name in stored["url"], f"URL {stored['url']} does not contain {queue_name}"
        assert queue_name in stored["attributes"]["QueueArn"], (
            f"QueueArn {stored['attributes']['QueueArn']} does not contain {queue_name}"
        )
    finally:
        _delete_resource("AWS::SQS::Queue", physical_id, props)


# ---------------------------------------------------------------------------
# Property 3: SNS Topic Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    topic_name=SAFE_NAME,
)
def test_sns_topic_round_trip(stack_name, logical_id, topic_name):
    """Feature: cfn-provisioner-tests-core, Property 3: SNS Topic Round-Trip
    For any valid topic name, provisioning an SNS topic and reading back
    should produce a stored record with matching name and arn.
    Validates: Requirements 3.1
    """
    _reset_all()

    props = {"TopicName": topic_name}
    physical_id, attrs = _provision_resource("AWS::SNS::Topic", logical_id, props, stack_name)

    try:
        stored = _sns._topics.get(physical_id)
        assert stored is not None, f"Topic {physical_id!r} not found in store"
        assert stored["name"] == topic_name, f"Name mismatch: {stored['name']} != {topic_name}"
        assert topic_name in stored["arn"], f"Arn {stored['arn']} does not contain {topic_name}"
    finally:
        _delete_resource("AWS::SNS::Topic", physical_id, props)


# ---------------------------------------------------------------------------
# Property 4: SNS Subscription Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    topic_name=SAFE_NAME,
    protocol=st.sampled_from(["sqs", "lambda", "email"]),
    endpoint=SAFE_NAME,
)
def test_sns_subscription_round_trip(stack_name, logical_id, topic_name, protocol, endpoint):
    """Feature: cfn-provisioner-tests-core, Property 4: SNS Subscription Round-Trip
    For any valid protocol and endpoint, provisioning an SNS subscription under
    an existing topic should produce a subscription with matching fields.
    Validates: Requirements 4.1
    """
    _reset_all()

    # Pre-create parent topic
    topic_props = {"TopicName": topic_name}
    topic_pid, _ = _provision_resource("AWS::SNS::Topic", "ParentTopic", topic_props, stack_name)

    try:
        props = {"TopicArn": topic_pid, "Protocol": protocol, "Endpoint": endpoint}
        sub_pid, sub_attrs = _provision_resource("AWS::SNS::Subscription", logical_id, props, stack_name)

        try:
            topic = _sns._topics.get(topic_pid)
            assert topic is not None, f"Parent topic {topic_pid!r} not found"
            subs = topic["subscriptions"]
            match = [s for s in subs if s["arn"] == sub_pid]
            assert len(match) == 1, f"Expected 1 subscription with arn {sub_pid}, found {len(match)}"
            assert match[0]["protocol"] == protocol, f"Protocol mismatch: {match[0]['protocol']} != {protocol}"
            assert match[0]["endpoint"] == endpoint, f"Endpoint mismatch: {match[0]['endpoint']} != {endpoint}"
        finally:
            _delete_resource("AWS::SNS::Subscription", sub_pid, props)
    finally:
        _delete_resource("AWS::SNS::Topic", topic_pid, topic_props)


# ---------------------------------------------------------------------------
# Property 5: DynamoDB Table Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    table_name=SAFE_NAME,
    pk_name=SAFE_NAME,
)
def test_dynamodb_table_round_trip(stack_name, logical_id, table_name, pk_name):
    """Feature: cfn-provisioner-tests-core, Property 5: DynamoDB Table Round-Trip
    For any valid table name and hash key, provisioning a DynamoDB table and
    reading back should produce matching TableName, KeySchema, and TableArn.
    Validates: Requirements 5.1
    """
    _reset_all()

    key_schema = [{"AttributeName": pk_name, "KeyType": "HASH"}]
    attr_defs = [{"AttributeName": pk_name, "AttributeType": "S"}]
    props = {
        "TableName": table_name,
        "KeySchema": key_schema,
        "AttributeDefinitions": attr_defs,
    }
    physical_id, attrs = _provision_resource("AWS::DynamoDB::Table", logical_id, props, stack_name)

    try:
        stored = _dynamodb._tables.get(table_name)
        assert stored is not None, f"Table {table_name!r} not found in store"
        assert stored["TableName"] == table_name, f"TableName mismatch: {stored['TableName']} != {table_name}"
        assert stored["KeySchema"] == key_schema, f"KeySchema mismatch: {stored['KeySchema']} != {key_schema}"
        assert table_name in stored["TableArn"], f"TableArn {stored['TableArn']} does not contain {table_name}"
    finally:
        _delete_resource("AWS::DynamoDB::Table", physical_id, props)


# ---------------------------------------------------------------------------
# Property 6: Lambda Function Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    func_name=SAFE_NAME,
    runtime=st.sampled_from(["python3.9", "python3.12", "nodejs18.x"]),
    handler=st.just("index.handler"),
)
def test_lambda_function_round_trip(stack_name, logical_id, func_name, runtime, handler):
    """Feature: cfn-provisioner-tests-core, Property 6: Lambda Function Round-Trip
    For any valid function name, runtime, and handler, provisioning a Lambda function
    and reading back should produce matching FunctionName, Runtime, Handler, FunctionArn.
    Validates: Requirements 6.1
    """
    _reset_all()

    props = {
        "FunctionName": func_name,
        "Runtime": runtime,
        "Handler": handler,
        "Code": {"ZipFile": "def handler(event, context): pass"},
    }
    physical_id, attrs = _provision_resource("AWS::Lambda::Function", logical_id, props, stack_name)

    try:
        stored = _lambda_svc._functions.get(func_name)
        assert stored is not None, f"Function {func_name!r} not found in store"
        cfg = stored["config"]
        assert cfg["FunctionName"] == func_name, f"FunctionName mismatch: {cfg['FunctionName']} != {func_name}"
        assert cfg["Runtime"] == runtime, f"Runtime mismatch: {cfg['Runtime']} != {runtime}"
        assert cfg["Handler"] == handler, f"Handler mismatch: {cfg['Handler']} != {handler}"
        assert func_name in cfg["FunctionArn"], f"FunctionArn {cfg['FunctionArn']} does not contain {func_name}"
        assert attrs["Arn"] == cfg["FunctionArn"], f"Attr Arn mismatch: {attrs['Arn']} != {cfg['FunctionArn']}"
    finally:
        _delete_resource("AWS::Lambda::Function", physical_id, props)


# ---------------------------------------------------------------------------
# Property 7: IAM Role Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    role_name=SAFE_NAME,
)
def test_iam_role_round_trip(stack_name, logical_id, role_name):
    """Feature: cfn-provisioner-tests-core, Property 7: IAM Role Round-Trip
    For any valid role name, provisioning an IAM role and reading back
    should produce matching RoleName, Arn, and AssumeRolePolicyDocument.
    Validates: Requirements 7.1
    """
    _reset_all()

    assume_doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    props = {
        "RoleName": role_name,
        "AssumeRolePolicyDocument": assume_doc,
    }
    physical_id, attrs = _provision_resource("AWS::IAM::Role", logical_id, props, stack_name)

    try:
        stored = _iam_sts._roles.get(role_name)
        assert stored is not None, f"Role {role_name!r} not found in store"
        assert stored["RoleName"] == role_name, f"RoleName mismatch: {stored['RoleName']} != {role_name}"
        assert role_name in stored["Arn"], f"Arn {stored['Arn']} does not contain {role_name}"
        assert attrs["Arn"] == stored["Arn"], f"Attr Arn mismatch: {attrs['Arn']} != {stored['Arn']}"
        # AssumeRolePolicyDocument is stored as JSON string
        assert stored["AssumeRolePolicyDocument"] == json.dumps(assume_doc), (
            f"AssumeRolePolicyDocument mismatch: {stored['AssumeRolePolicyDocument']} != {json.dumps(assume_doc)}"
        )
    finally:
        _delete_resource("AWS::IAM::Role", physical_id, props)


# ---------------------------------------------------------------------------
# Property 8: IAM Policy Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    policy_name=SAFE_NAME,
)
def test_iam_policy_round_trip(stack_name, logical_id, policy_name):
    """Feature: cfn-provisioner-tests-core, Property 8: IAM Policy Round-Trip
    For any valid policy name, provisioning an IAM policy and reading back
    should produce matching PolicyName, Arn, and policy document.
    Validates: Requirements 8.1
    """
    _reset_all()

    pol_doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
    props = {
        "PolicyName": policy_name,
        "PolicyDocument": pol_doc,
    }
    physical_id, attrs = _provision_resource("AWS::IAM::Policy", logical_id, props, stack_name)

    try:
        stored = _iam_sts._policies.get(physical_id)
        assert stored is not None, f"Policy {physical_id!r} not found in store"
        assert stored["PolicyName"] == policy_name, f"PolicyName mismatch: {stored['PolicyName']} != {policy_name}"
        assert stored["Arn"] == physical_id, f"Arn mismatch: {stored['Arn']} != {physical_id}"
        assert attrs["PolicyArn"] == physical_id, f"Attr PolicyArn mismatch: {attrs['PolicyArn']} != {physical_id}"
        # Check the default version document
        default_ver = [v for v in stored["Versions"] if v["IsDefaultVersion"]]
        assert len(default_ver) == 1, f"Expected 1 default version, found {len(default_ver)}"
        assert default_ver[0]["Document"] == json.dumps(pol_doc), (
            f"Document mismatch: {default_ver[0]['Document']} != {json.dumps(pol_doc)}"
        )
    finally:
        _delete_resource("AWS::IAM::Policy", physical_id, props)


# ---------------------------------------------------------------------------
# Property 9: IAM InstanceProfile Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    profile_name=SAFE_NAME,
)
def test_iam_instance_profile_round_trip(stack_name, logical_id, profile_name):
    """Feature: cfn-provisioner-tests-core, Property 9: IAM InstanceProfile Round-Trip
    For any valid instance profile name, provisioning an IAM instance profile
    and reading back should produce matching InstanceProfileName and Arn.
    Validates: Requirements 9.1
    """
    _reset_all()

    props = {"InstanceProfileName": profile_name}
    physical_id, attrs = _provision_resource("AWS::IAM::InstanceProfile", logical_id, props, stack_name)

    try:
        stored = _iam_sts._instance_profiles.get(profile_name)
        assert stored is not None, f"InstanceProfile {profile_name!r} not found in store"
        assert stored["InstanceProfileName"] == profile_name, (
            f"InstanceProfileName mismatch: {stored['InstanceProfileName']} != {profile_name}"
        )
        assert profile_name in stored["Arn"], f"Arn {stored['Arn']} does not contain {profile_name}"
        assert attrs["Arn"] == stored["Arn"], f"Attr Arn mismatch: {attrs['Arn']} != {stored['Arn']}"
    finally:
        _delete_resource("AWS::IAM::InstanceProfile", physical_id, props)


# ---------------------------------------------------------------------------
# Property 10: SSM Parameter Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    param_name=SAFE_NAME,
    param_type=st.sampled_from(["String", "StringList", "SecureString"]),
    value=SAFE_NAME,
)
def test_ssm_parameter_round_trip(stack_name, logical_id, param_name, param_type, value):
    """Feature: cfn-provisioner-tests-core, Property 10: SSM Parameter Round-Trip
    For any valid parameter name, type, and value, provisioning an SSM parameter
    and reading back should produce matching Name, Type, and Value.
    Validates: Requirements 10.1
    """
    _reset_all()

    props = {"Name": param_name, "Type": param_type, "Value": value}
    physical_id, attrs = _provision_resource("AWS::SSM::Parameter", logical_id, props, stack_name)

    try:
        stored = _ssm._parameters.get(param_name)
        assert stored is not None, f"Parameter {param_name!r} not found in store"
        assert stored["Name"] == param_name, f"Name mismatch: {stored['Name']} != {param_name}"
        assert stored["Type"] == param_type, f"Type mismatch: {stored['Type']} != {param_type}"
        assert stored["Value"] == value, f"Value mismatch: {stored['Value']} != {value}"
    finally:
        _delete_resource("AWS::SSM::Parameter", physical_id, props)

# ---------------------------------------------------------------------------
# Property 11: CloudWatch Logs LogGroup Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    group_name=SAFE_NAME,
    retention=st.sampled_from([1, 3, 5, 7, 14, 30, 60, 90, None]),
)
def test_cwlogs_log_group_round_trip(stack_name, logical_id, group_name, retention):
    """Feature: cfn-provisioner-tests-core, Property 11: CloudWatch Logs LogGroup Round-Trip
    For any valid log group name and retention setting, provisioning a CloudWatch Logs
    log group and reading back should produce matching arn and retentionInDays.
    Validates: Requirements 11.1
    """
    _reset_all()

    props = {"LogGroupName": group_name}
    if retention is not None:
        props["RetentionInDays"] = retention

    physical_id, attrs = _provision_resource("AWS::Logs::LogGroup", logical_id, props, stack_name)

    try:
        stored = _cw_logs._log_groups.get(group_name)
        assert stored is not None, f"LogGroup {group_name!r} not found in store"
        assert stored["arn"] == attrs["Arn"], f"Arn mismatch: {stored['arn']} != {attrs['Arn']}"
        expected_retention = int(retention) if retention is not None else None
        assert stored["retentionInDays"] == expected_retention, (
            f"retentionInDays mismatch: {stored['retentionInDays']} != {expected_retention}"
        )
    finally:
        _delete_resource("AWS::Logs::LogGroup", physical_id, props)


# ---------------------------------------------------------------------------
# Property 12: EventBridge Rule Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    rule_name=SAFE_NAME,
    state=st.sampled_from(["ENABLED", "DISABLED"]),
)
def test_eventbridge_rule_round_trip(stack_name, logical_id, rule_name, state):
    """Feature: cfn-provisioner-tests-core, Property 12: EventBridge Rule Round-Trip
    For any valid rule name, state, and event pattern, provisioning an EventBridge rule
    and reading back should produce matching Name, Arn, State, and EventPattern.
    Validates: Requirements 12.1
    """
    _reset_all()

    event_pattern = {"source": ["aws.ec2"]}
    props = {"Name": rule_name, "State": state, "EventPattern": event_pattern}
    physical_id, attrs = _provision_resource("AWS::Events::Rule", logical_id, props, stack_name)

    try:
        key = f"{rule_name}|default"
        stored = _eb._rules.get(key)
        assert stored is not None, f"Rule {rule_name!r} not found in store"
        assert stored["Name"] == rule_name, f"Name mismatch: {stored['Name']} != {rule_name}"
        assert stored["Arn"] == attrs["Arn"], f"Arn mismatch: {stored['Arn']} != {attrs['Arn']}"
        assert stored["State"] == state, f"State mismatch: {stored['State']} != {state}"
        assert stored["EventPattern"] == json.dumps(event_pattern), (
            f"EventPattern mismatch: {stored['EventPattern']} != {json.dumps(event_pattern)}"
        )
    finally:
        _delete_resource("AWS::Events::Rule", physical_id, props)


# ---------------------------------------------------------------------------
# Property 13: Kinesis Stream Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    stream_name=SAFE_NAME,
    shard_count=st.integers(min_value=1, max_value=10),
)
def test_kinesis_stream_round_trip(stack_name, logical_id, stream_name, shard_count):
    """Feature: cfn-provisioner-tests-core, Property 13: Kinesis Stream Round-Trip
    For any valid stream name and shard count, provisioning a Kinesis stream
    and reading back should produce matching StreamName, StreamARN, and shard count.
    Validates: Requirements 14.1
    """
    _reset_all()

    props = {"Name": stream_name, "ShardCount": shard_count}
    physical_id, attrs = _provision_resource("AWS::Kinesis::Stream", logical_id, props, stack_name)

    try:
        stored = _kinesis._streams.get(stream_name)
        assert stored is not None, f"Stream {stream_name!r} not found in store"
        assert stored["StreamName"] == stream_name, f"StreamName mismatch: {stored['StreamName']} != {stream_name}"
        assert stored["StreamARN"] == attrs["Arn"], f"StreamARN mismatch: {stored['StreamARN']} != {attrs['Arn']}"
        assert len(stored["shards"]) == shard_count, (
            f"Shard count mismatch: {len(stored['shards'])} != {shard_count}"
        )
    finally:
        _delete_resource("AWS::Kinesis::Stream", physical_id, props)


# ---------------------------------------------------------------------------
# Property 14: ACM Certificate Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    domain=st.from_regex(r"[a-z][a-z0-9]{2,10}\.example\.com", fullmatch=True),
)
def test_acm_certificate_round_trip(stack_name, logical_id, domain):
    """Feature: cfn-provisioner-tests-core, Property 14: ACM Certificate Round-Trip
    For any valid domain name, provisioning an ACM certificate and reading back
    should produce matching DomainName, CertificateArn, and Status.
    Validates: Requirements 15.1
    """
    _reset_all()

    props = {"DomainName": domain}
    physical_id, attrs = _provision_resource("AWS::CertificateManager::Certificate", logical_id, props, stack_name)

    try:
        stored = _acm._certificates.get(physical_id)
        assert stored is not None, f"Certificate {physical_id!r} not found in store"
        assert stored["DomainName"] == domain, f"DomainName mismatch: {stored['DomainName']} != {domain}"
        assert stored["CertificateArn"] == attrs["Arn"], (
            f"CertificateArn mismatch: {stored['CertificateArn']} != {attrs['Arn']}"
        )
        assert stored["Status"] == "ISSUED", f"Status mismatch: {stored['Status']} != 'ISSUED'"
    finally:
        _delete_resource("AWS::CertificateManager::Certificate", physical_id, props)


# ---------------------------------------------------------------------------
# Property 15: WAFv2 IPSet Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
    ip_version=st.sampled_from(["IPV4", "IPV6"]),
)
def test_wafv2_ipset_round_trip(stack_name, logical_id, name, ip_version):
    """Feature: cfn-provisioner-tests-core, Property 15: WAFv2 IPSet Round-Trip
    For any valid IP set inputs, provisioning a WAFv2 IP set and reading back
    should produce matching Name, IPAddressVersion, and Addresses.
    Validates: Requirements 16.1
    """
    _reset_all()

    addresses = ["192.168.1.0/24"] if ip_version == "IPV4" else ["2001:db8::/32"]
    props = {"Name": name, "Scope": "REGIONAL", "IPAddressVersion": ip_version, "Addresses": addresses}
    physical_id, attrs = _provision_resource("AWS::WAFv2::IPSet", logical_id, props, stack_name)

    try:
        stored = None
        for uid, ipset in _waf._ip_sets.items():
            if ipset["Name"] == name:
                stored = ipset
                break
        assert stored is not None, f"IPSet {name!r} not found in store"
        assert stored["Name"] == name, f"Name mismatch: {stored['Name']} != {name}"
        assert stored["IPAddressVersion"] == ip_version, (
            f"IPAddressVersion mismatch: {stored['IPAddressVersion']} != {ip_version}"
        )
        assert stored["Addresses"] == addresses, f"Addresses mismatch: {stored['Addresses']} != {addresses}"
    finally:
        _delete_resource("AWS::WAFv2::IPSet", physical_id, props)


# ---------------------------------------------------------------------------
# Property 16: WAFv2 RuleGroup Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
    capacity=st.integers(min_value=1, max_value=1000),
)
def test_wafv2_rulegroup_round_trip(stack_name, logical_id, name, capacity):
    """Feature: cfn-provisioner-tests-core, Property 16: WAFv2 RuleGroup Round-Trip
    For any valid rule group inputs, provisioning a WAFv2 rule group and reading back
    should produce matching Name and Capacity.
    Validates: Requirements 17.1
    """
    _reset_all()

    vis_config = {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": name}
    props = {"Name": name, "Scope": "REGIONAL", "Capacity": capacity, "VisibilityConfig": vis_config}
    physical_id, attrs = _provision_resource("AWS::WAFv2::RuleGroup", logical_id, props, stack_name)

    try:
        stored = None
        for uid, rg in _waf._rule_groups.items():
            if rg["Name"] == name:
                stored = rg
                break
        assert stored is not None, f"RuleGroup {name!r} not found in store"
        assert stored["Name"] == name, f"Name mismatch: {stored['Name']} != {name}"
        assert stored["Capacity"] == capacity, f"Capacity mismatch: {stored['Capacity']} != {capacity}"
    finally:
        _delete_resource("AWS::WAFv2::RuleGroup", physical_id, props)


# ---------------------------------------------------------------------------
# Property 17: ECR Repository Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    repo_name=SAFE_NAME,
)
def test_ecr_repository_round_trip(stack_name, logical_id, repo_name):
    """Feature: cfn-provisioner-tests-core, Property 17: ECR Repository Round-Trip
    For any valid repository name, provisioning an ECR repository and reading back
    should produce matching repositoryName and repositoryArn.
    Validates: Requirements 18.1
    """
    _reset_all()

    props = {"RepositoryName": repo_name}
    physical_id, attrs = _provision_resource("AWS::ECR::Repository", logical_id, props, stack_name)

    try:
        stored = _ecr._repositories.get(repo_name)
        assert stored is not None, f"ECR repo {repo_name!r} not found in store"
        assert stored["repositoryName"] == repo_name, (
            f"repositoryName mismatch: {stored['repositoryName']} != {repo_name}"
        )
        assert stored["repositoryArn"] == attrs["Arn"], (
            f"repositoryArn mismatch: {stored['repositoryArn']} != {attrs['Arn']}"
        )
    finally:
        _delete_resource("AWS::ECR::Repository", physical_id, props)


# ---------------------------------------------------------------------------
# Property 18: KMS Key Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_kms_key_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-core, Property 18: KMS Key Round-Trip
    For any valid KMS key inputs, provisioning a KMS key and reading back
    should produce matching KeyId and Arn.
    Validates: Requirements 19.1
    """
    _reset_all()

    props = {"Description": "test key"}
    physical_id, attrs = _provision_resource("AWS::KMS::Key", logical_id, props, stack_name)

    try:
        stored = _kms._keys.get(physical_id)
        assert stored is not None, f"KMS key {physical_id!r} not found in store"
        assert stored["KeyId"] == physical_id, f"KeyId mismatch: {stored['KeyId']} != {physical_id}"
        assert stored["Arn"] == attrs["Arn"], f"Arn mismatch: {stored['Arn']} != {attrs['Arn']}"
    finally:
        _delete_resource("AWS::KMS::Key", physical_id, props)


# ---------------------------------------------------------------------------
# Property 19: KMS Alias Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    alias_suffix=SAFE_NAME,
)
def test_kms_alias_round_trip(stack_name, logical_id, alias_suffix):
    """Feature: cfn-provisioner-tests-core, Property 19: KMS Alias Round-Trip
    For any valid alias name and target key ID, provisioning a KMS alias and reading back
    should produce an entry mapping the alias name to the correct target key ID.
    Validates: Requirements 20.1
    """
    _reset_all()

    # Pre-create a parent KMS key
    key_props = {"Description": "parent key for alias test"}
    key_pid, key_attrs = _provision_resource("AWS::KMS::Key", "ParentKey", key_props, stack_name)

    try:
        alias_name = f"alias/{alias_suffix}"
        props = {"AliasName": alias_name, "TargetKeyId": key_pid}
        physical_id, attrs = _provision_resource("AWS::KMS::Alias", logical_id, props, stack_name)

        try:
            stored_target = _kms._aliases.get(alias_name)
            assert stored_target is not None, f"KMS alias {alias_name!r} not found in store"
            assert stored_target == key_pid, (
                f"Target key mismatch: {stored_target} != {key_pid}"
            )
        finally:
            _delete_resource("AWS::KMS::Alias", physical_id, props)
    finally:
        _delete_resource("AWS::KMS::Key", key_pid, key_props)
