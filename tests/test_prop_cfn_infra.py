"""
Property-based round-trip tests for CloudFormation infrastructure provisioners.

These tests use Hypothesis to verify field-level correctness of MiniStack's
infrastructure service provisioners (EC2, ECS, RDS, ELBv2, ElastiCache, EMR,
EFS, Route53, Cognito). Each test generates valid inputs, calls the provisioner's
create function via _provision_resource, reads back from the service module's
in-memory state dict, and asserts consistency.
"""

from hypothesis import given, settings, strategies as st, HealthCheck

from ministack.services.cloudformation.provisioners import (
    _provision_resource,
    _delete_resource,
)
from ministack.core.account_context import account_context

import ministack.services.ec2 as _ec2
import ministack.services.ecs as _ecs
import ministack.services.rds as _rds
import ministack.services.alb as _alb
import ministack.services.elasticache as _elasticache
import ministack.services.emr as _emr
import ministack.services.efs as _efs
import ministack.services.route53 as _route53
import ministack.services.cognito as _cognito


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

SAFE_NAME = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,15}", fullmatch=True)
STACK_NAME = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,10}", fullmatch=True)
LOGICAL_ID = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,10}", fullmatch=True)
CIDR_BLOCK = st.builds(
    lambda a, b, mask: f"10.{a}.{b}.0/{mask}",
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.sampled_from([16, 20, 24, 28]),
)
INSTANCE_TYPE = st.sampled_from([
    "t2.micro", "t2.small", "t2.medium", "t2.large",
    "t3.micro", "t3.small", "t3.medium", "t3.large",
    "m5.large", "m5.xlarge",
])
RDS_ENGINE = st.sampled_from(["mysql", "postgres", "mariadb"])
ELASTICACHE_ENGINE = st.sampled_from(["redis", "memcached"])
PORT = st.integers(min_value=1, max_value=65535)
AZ = st.sampled_from(["us-east-1a", "us-east-1b", "us-east-1c", "us-west-2a", "us-west-2b"])


# ---------------------------------------------------------------------------
# Reset helper
# ---------------------------------------------------------------------------

_ALL_RESET_FNS = [
    _ec2.reset, _ecs.reset, _rds.reset, _alb.reset,
    _elasticache.reset, _emr.reset, _efs.reset, _route53.reset, _cognito.reset,
]


def _reset_all():
    """Reset all 9 infrastructure service modules."""
    for fn in _ALL_RESET_FNS:
        try:
            fn()
        except Exception:
            pass


# ===========================================================================
# EC2 Service Family Tests (11 tests)
# ===========================================================================


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    cidr=CIDR_BLOCK,
)
def test_ec2_vpc_round_trip(stack_name, logical_id, cidr):
    """Feature: cfn-provisioner-tests-infra, Property 1: EC2 VPC Round-Trip
    For any valid CIDR block, creating a VPC via the provisioner and reading
    back from _ec2._vpcs should yield a record with matching VpcId and CidrBlock.
    Validates: Requirements 1.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource("AWS::EC2::VPC", logical_id, {"CidrBlock": cidr}, stack_name)
        stored = _ec2._vpcs.get(physical_id)
        assert stored is not None, f"VPC {physical_id!r} not found in _ec2._vpcs"
        assert stored["VpcId"] == physical_id
        assert stored["CidrBlock"] == cidr
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    cidr=CIDR_BLOCK,
)
def test_ec2_subnet_round_trip(stack_name, logical_id, cidr):
    """Feature: cfn-provisioner-tests-infra, Property 2: EC2 Subnet Round-Trip
    For any valid CIDR block and parent VPC, creating a subnet via the provisioner
    and reading back from _ec2._subnets should yield matching SubnetId, VpcId, CidrBlock.
    Validates: Requirements 2.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Pre-create parent VPC
        vpc_id = "vpc-parenttest01"
        _ec2._vpcs[vpc_id] = {"VpcId": vpc_id, "CidrBlock": "10.0.0.0/16", "State": "available"}
        physical_id, attrs = _provision_resource(
            "AWS::EC2::Subnet", logical_id, {"VpcId": vpc_id, "CidrBlock": cidr}, stack_name
        )
        stored = _ec2._subnets.get(physical_id)
        assert stored is not None, f"Subnet {physical_id!r} not found in _ec2._subnets"
        assert stored["SubnetId"] == physical_id
        assert stored["VpcId"] == vpc_id
        assert stored["CidrBlock"] == cidr
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    group_name=SAFE_NAME,
)
def test_ec2_security_group_round_trip(stack_name, logical_id, group_name):
    """Feature: cfn-provisioner-tests-infra, Property 3: EC2 SecurityGroup Round-Trip
    For any valid group name and parent VPC, creating a security group via the
    provisioner and reading back should yield matching GroupName and VpcId.
    Validates: Requirements 3.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        vpc_id = "vpc-parenttest02"
        _ec2._vpcs[vpc_id] = {"VpcId": vpc_id, "CidrBlock": "10.0.0.0/16", "State": "available"}
        physical_id, attrs = _provision_resource(
            "AWS::EC2::SecurityGroup", logical_id,
            {"GroupName": group_name, "GroupDescription": group_name, "VpcId": vpc_id},
            stack_name,
        )
        stored = _ec2._security_groups.get(physical_id)
        assert stored is not None, f"SG {physical_id!r} not found in _ec2._security_groups"
        assert stored["GroupName"] == group_name
        assert stored["VpcId"] == vpc_id
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    instance_type=INSTANCE_TYPE,
)
def test_ec2_instance_round_trip(stack_name, logical_id, instance_type):
    """Feature: cfn-provisioner-tests-infra, Property 4: EC2 Instance Round-Trip
    For any valid instance type, creating an instance via the provisioner and
    reading back should yield matching InstanceId and InstanceType.
    Validates: Requirements 4.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::EC2::Instance", logical_id, {"InstanceType": instance_type}, stack_name
        )
        stored = _ec2._instances.get(physical_id)
        assert stored is not None, f"Instance {physical_id!r} not found in _ec2._instances"
        assert stored["InstanceId"] == physical_id
        assert stored["InstanceType"] == instance_type
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_ec2_internet_gateway_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 5: EC2 InternetGateway Round-Trip
    For any invocation, creating an internet gateway via the provisioner and
    reading back should yield matching InternetGatewayId.
    Validates: Requirements 5.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::EC2::InternetGateway", logical_id, {}, stack_name
        )
        stored = _ec2._internet_gateways.get(physical_id)
        assert stored is not None, f"IGW {physical_id!r} not found in _ec2._internet_gateways"
        assert stored["InternetGatewayId"] == physical_id
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_ec2_eip_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 6: EC2 EIP Round-Trip
    For any invocation, creating an EIP via the provisioner and reading back
    should yield matching AllocationId.
    Validates: Requirements 6.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource("AWS::EC2::EIP", logical_id, {}, stack_name)
        stored = _ec2._addresses.get(physical_id)
        assert stored is not None, f"EIP {physical_id!r} not found in _ec2._addresses"
        assert stored["AllocationId"] == physical_id
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_ec2_route_table_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 7: EC2 RouteTable Round-Trip
    For any parent VPC, creating a route table via the provisioner and reading
    back should yield matching RouteTableId and VpcId.
    Validates: Requirements 7.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        vpc_id = "vpc-parenttest03"
        _ec2._vpcs[vpc_id] = {"VpcId": vpc_id, "CidrBlock": "10.0.0.0/16", "State": "available"}
        physical_id, attrs = _provision_resource(
            "AWS::EC2::RouteTable", logical_id, {"VpcId": vpc_id}, stack_name
        )
        stored = _ec2._route_tables.get(physical_id)
        assert stored is not None, f"RTB {physical_id!r} not found in _ec2._route_tables"
        assert stored["RouteTableId"] == physical_id
        assert stored["VpcId"] == vpc_id
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_ec2_network_interface_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 8: EC2 NetworkInterface Round-Trip
    For any parent subnet, creating a network interface via the provisioner and
    reading back should yield matching NetworkInterfaceId and SubnetId.
    Validates: Requirements 8.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        vpc_id = "vpc-parenttest04"
        subnet_id = "subnet-parenttest04"
        _ec2._vpcs[vpc_id] = {"VpcId": vpc_id, "CidrBlock": "10.0.0.0/16", "State": "available"}
        _ec2._subnets[subnet_id] = {
            "SubnetId": subnet_id, "VpcId": vpc_id,
            "CidrBlock": "10.0.1.0/24", "AvailabilityZone": "us-east-1a", "State": "available",
        }
        physical_id, attrs = _provision_resource(
            "AWS::EC2::NetworkInterface", logical_id, {"SubnetId": subnet_id}, stack_name
        )
        stored = _ec2._network_interfaces.get(physical_id)
        assert stored is not None, f"ENI {physical_id!r} not found in _ec2._network_interfaces"
        assert stored["NetworkInterfaceId"] == physical_id
        assert stored["SubnetId"] == subnet_id
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_ec2_vpc_endpoint_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 9: EC2 VPCEndpoint Round-Trip
    For any parent VPC, creating a VPC endpoint via the provisioner and reading
    back should yield matching VpcEndpointId and VpcId.
    Validates: Requirements 9.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        vpc_id = "vpc-parenttest05"
        _ec2._vpcs[vpc_id] = {"VpcId": vpc_id, "CidrBlock": "10.0.0.0/16", "State": "available"}
        physical_id, attrs = _provision_resource(
            "AWS::EC2::VPCEndpoint", logical_id,
            {"VpcId": vpc_id, "ServiceName": "com.amazonaws.us-east-1.s3"},
            stack_name,
        )
        stored = _ec2._vpc_endpoints.get(physical_id)
        assert stored is not None, f"VPCE {physical_id!r} not found in _ec2._vpc_endpoints"
        assert stored["VpcEndpointId"] == physical_id
        assert stored["VpcId"] == vpc_id
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    size=st.integers(min_value=1, max_value=16384),
    az=AZ,
)
def test_ec2_volume_round_trip(stack_name, logical_id, size, az):
    """Feature: cfn-provisioner-tests-infra, Property 10: EC2 Volume Round-Trip
    For any valid size and availability zone, creating a volume via the provisioner
    and reading back should yield matching VolumeId, Size, and AvailabilityZone.
    Validates: Requirements 10.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::EC2::Volume", logical_id,
            {"Size": size, "AvailabilityZone": az},
            stack_name,
        )
        stored = _ec2._volumes.get(physical_id)
        assert stored is not None, f"Volume {physical_id!r} not found in _ec2._volumes"
        assert stored["VolumeId"] == physical_id
        assert stored["Size"] == size
        assert stored["AvailabilityZone"] == az
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    key_name=SAFE_NAME,
)
def test_ec2_key_pair_round_trip(stack_name, logical_id, key_name):
    """Feature: cfn-provisioner-tests-infra, Property 11: EC2 KeyPair Round-Trip
    For any valid key name, creating a key pair via the provisioner and reading
    back should yield matching KeyName.
    Validates: Requirements 11.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::EC2::KeyPair", logical_id, {"KeyName": key_name}, stack_name
        )
        stored = _ec2._key_pairs.get(key_name)
        assert stored is not None, f"KeyPair {key_name!r} not found in _ec2._key_pairs"
        assert stored["KeyName"] == key_name
    finally:
        _reset_all()
        account_context.reset(token)


# ===========================================================================
# ECS Service Family Tests (3 tests)
# ===========================================================================


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    cluster_name=SAFE_NAME,
)
def test_ecs_cluster_round_trip(stack_name, logical_id, cluster_name):
    """Feature: cfn-provisioner-tests-infra, Property 12: ECS Cluster Round-Trip
    For any valid cluster name, creating a cluster via the provisioner and reading
    back from _ecs._clusters should yield matching clusterName and ACTIVE status.
    Validates: Requirements 12.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::ECS::Cluster", logical_id, {"ClusterName": cluster_name}, stack_name
        )
        stored = _ecs._clusters.get(cluster_name)
        assert stored is not None, f"Cluster {cluster_name!r} not found in _ecs._clusters"
        assert stored["clusterName"] == cluster_name
        assert stored["status"] == "ACTIVE"
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    family=SAFE_NAME,
    container_name=SAFE_NAME,
    image=SAFE_NAME,
)
def test_ecs_taskdef_round_trip(stack_name, logical_id, family, container_name, image):
    """Feature: cfn-provisioner-tests-infra, Property 13: ECS TaskDefinition Round-Trip
    For any valid family name and container definitions, creating a task definition
    via the provisioner and reading back from _ecs._task_defs should yield matching
    family, container names, and image values.
    Validates: Requirements 13.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        props = {
            "Family": family,
            "ContainerDefinitions": [{"name": container_name, "image": image}],
        }
        physical_id, attrs = _provision_resource(
            "AWS::ECS::TaskDefinition", logical_id, props, stack_name
        )
        td_key = f"{family}:1"
        stored = _ecs._task_defs.get(td_key)
        assert stored is not None, f"TaskDef {td_key!r} not found in _ecs._task_defs"
        assert stored["family"] == family
        assert len(stored["containerDefinitions"]) == 1
        assert stored["containerDefinitions"][0]["name"] == container_name
        assert stored["containerDefinitions"][0]["image"] == image
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    service_name=SAFE_NAME,
    desired_count=st.integers(min_value=0, max_value=10),
)
def test_ecs_service_round_trip(stack_name, logical_id, service_name, desired_count):
    """Feature: cfn-provisioner-tests-infra, Property 14: ECS Service Round-Trip
    For any valid service name, desired count, and task definition reference,
    creating a service via the provisioner and reading back from _ecs._services
    should yield matching desiredCount and taskDefinition.
    Validates: Requirements 14.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Pre-create parent Cluster
        cluster_name = "testcluster"
        _ecs._clusters[cluster_name] = {
            "clusterArn": f"arn:aws:ecs:us-east-1:123456789012:cluster/{cluster_name}",
            "clusterName": cluster_name,
            "status": "ACTIVE",
            "registeredContainerInstancesCount": 0,
            "runningTasksCount": 0,
            "pendingTasksCount": 0,
            "activeServicesCount": 0,
            "tags": [],
            "settings": [],
            "capacityProviders": [],
            "defaultCapacityProviderStrategy": [],
            "statistics": [],
            "attachments": [],
            "attachmentsStatus": "",
        }
        # Pre-create TaskDefinition
        td_arn = "arn:aws:ecs:us-east-1:123456789012:task-definition/testfamily:1"
        _ecs._task_defs["testfamily:1"] = {
            "taskDefinitionArn": td_arn,
            "family": "testfamily",
            "revision": 1,
            "status": "ACTIVE",
            "containerDefinitions": [{"name": "app", "image": "nginx"}],
        }
        props = {
            "Cluster": cluster_name,
            "ServiceName": service_name,
            "TaskDefinition": td_arn,
            "DesiredCount": desired_count,
        }
        physical_id, attrs = _provision_resource(
            "AWS::ECS::Service", logical_id, props, stack_name
        )
        svc_key = f"{cluster_name}/{service_name}"
        stored = _ecs._services.get(svc_key)
        assert stored is not None, f"Service {svc_key!r} not found in _ecs._services"
        assert stored["desiredCount"] == desired_count
        assert stored["taskDefinition"] == td_arn
    finally:
        _reset_all()
        account_context.reset(token)


# ===========================================================================
# RDS Service Family Tests (4 tests)
# ===========================================================================


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    db_id=SAFE_NAME,
    engine=RDS_ENGINE,
    db_name=SAFE_NAME,
)
def test_rds_dbinstance_round_trip(stack_name, logical_id, db_id, engine, db_name):
    """Feature: cfn-provisioner-tests-infra, Property 15: RDS DBInstance Round-Trip
    For any valid DB identifier, engine, and DB name, creating a DB instance via
    the provisioner and reading back from _rds._instances should yield matching
    Engine, DBInstanceIdentifier, and DBName.
    Validates: Requirements 15.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        props = {
            "DBInstanceIdentifier": db_id,
            "Engine": engine,
            "DBName": db_name,
        }
        physical_id, attrs = _provision_resource(
            "AWS::RDS::DBInstance", logical_id, props, stack_name
        )
        stored = _rds._instances.get(db_id)
        assert stored is not None, f"DBInstance {db_id!r} not found in _rds._instances"
        assert stored["DBInstanceIdentifier"] == db_id
        assert stored["Engine"] == engine
        assert stored["DBName"] == db_name
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    cluster_id=SAFE_NAME,
    engine=st.sampled_from(["aurora-postgresql", "aurora-mysql"]),
)
def test_rds_dbcluster_round_trip(stack_name, logical_id, cluster_id, engine):
    """Feature: cfn-provisioner-tests-infra, Property 16: RDS DBCluster Round-Trip
    For any valid cluster identifier and engine, creating a DB cluster via the
    provisioner and reading back from _rds._clusters should yield matching
    DBClusterIdentifier and Engine.
    Validates: Requirements 16.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        props = {
            "DBClusterIdentifier": cluster_id,
            "Engine": engine,
        }
        physical_id, attrs = _provision_resource(
            "AWS::RDS::DBCluster", logical_id, props, stack_name
        )
        stored = _rds._clusters.get(cluster_id)
        assert stored is not None, f"DBCluster {cluster_id!r} not found in _rds._clusters"
        assert stored["DBClusterIdentifier"] == cluster_id
        assert stored["Engine"] == engine
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    group_name=SAFE_NAME,
    description=SAFE_NAME,
)
def test_rds_dbsubnetgroup_round_trip(stack_name, logical_id, group_name, description):
    """Feature: cfn-provisioner-tests-infra, Property 17: RDS DBSubnetGroup Round-Trip
    For any valid group name and description, creating a DB subnet group via the
    provisioner and reading back from _rds._subnet_groups should yield matching
    DBSubnetGroupName and DBSubnetGroupDescription.
    Validates: Requirements 17.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        props = {
            "DBSubnetGroupName": group_name,
            "DBSubnetGroupDescription": description,
        }
        physical_id, attrs = _provision_resource(
            "AWS::RDS::DBSubnetGroup", logical_id, props, stack_name
        )
        stored = _rds._subnet_groups.get(group_name)
        assert stored is not None, f"DBSubnetGroup {group_name!r} not found in _rds._subnet_groups"
        assert stored["DBSubnetGroupName"] == group_name
        assert stored["DBSubnetGroupDescription"] == description
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    group_name=SAFE_NAME,
    family=st.sampled_from(["postgres15", "mysql8.0", "mariadb10.6"]),
)
def test_rds_dbparametergroup_round_trip(stack_name, logical_id, group_name, family):
    """Feature: cfn-provisioner-tests-infra, Property 18: RDS DBParameterGroup Round-Trip
    For any valid group name and family, creating a DB parameter group via the
    provisioner and reading back from _rds._param_groups should yield matching
    DBParameterGroupName and DBParameterGroupFamily.
    Validates: Requirements 18.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        props = {
            "DBParameterGroupName": group_name,
            "Family": family,
        }
        physical_id, attrs = _provision_resource(
            "AWS::RDS::DBParameterGroup", logical_id, props, stack_name
        )
        stored = _rds._param_groups.get(group_name)
        assert stored is not None, f"DBParameterGroup {group_name!r} not found in _rds._param_groups"
        assert stored["DBParameterGroupName"] == group_name
        assert stored["DBParameterGroupFamily"] == family
    finally:
        _reset_all()
        account_context.reset(token)


# ===========================================================================
# ELBv2 Service Family Tests (4 tests)
# ===========================================================================

PROTOCOL = st.sampled_from(["HTTP", "HTTPS", "TCP", "UDP", "TLS"])


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    lb_name=SAFE_NAME,
)
def test_elbv2_loadbalancer_round_trip(stack_name, logical_id, lb_name):
    """Feature: cfn-provisioner-tests-infra, Property 19: ELBv2 LoadBalancer Round-Trip
    For any valid load balancer name, creating a load balancer via the provisioner
    and reading back from _alb._lbs should yield matching LoadBalancerName and active State.
    Validates: Requirements 19.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::LoadBalancer", logical_id,
            {"Name": lb_name}, stack_name,
        )
        stored = _alb._lbs.get(physical_id)
        assert stored is not None, f"LB {physical_id!r} not found in _alb._lbs"
        assert stored["LoadBalancerName"] == lb_name
        assert stored["State"] == "active"
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    tg_name=SAFE_NAME,
    protocol=PROTOCOL,
    port=PORT,
)
def test_elbv2_targetgroup_round_trip(stack_name, logical_id, tg_name, protocol, port):
    """Feature: cfn-provisioner-tests-infra, Property 20: ELBv2 TargetGroup Round-Trip
    For any valid target group name, protocol, and port, creating a target group
    via the provisioner and reading back from _alb._tgs should yield matching
    TargetGroupName, Protocol, and Port.
    Validates: Requirements 20.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::TargetGroup", logical_id,
            {"Name": tg_name, "Protocol": protocol, "Port": port}, stack_name,
        )
        stored = _alb._tgs.get(physical_id)
        assert stored is not None, f"TG {physical_id!r} not found in _alb._tgs"
        assert stored["TargetGroupName"] == tg_name
        assert stored["Protocol"] == protocol
        assert stored["Port"] == port
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_elbv2_listener_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 21: ELBv2 Listener Round-Trip
    For any parent load balancer, creating a listener via the provisioner and
    reading back from _alb._listeners should yield matching ListenerArn and LoadBalancerArn.
    Validates: Requirements 21.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Pre-create parent LoadBalancer
        lb_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/testlb/abc123"
        _alb._lbs[lb_arn] = {
            "LoadBalancerArn": lb_arn,
            "LoadBalancerName": "testlb",
            "State": "active",
            "Type": "application",
        }
        physical_id, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::Listener", logical_id,
            {"LoadBalancerArn": lb_arn, "Port": 80, "Protocol": "HTTP"}, stack_name,
        )
        stored = _alb._listeners.get(physical_id)
        assert stored is not None, f"Listener {physical_id!r} not found in _alb._listeners"
        assert stored["ListenerArn"] == physical_id
        assert stored["LoadBalancerArn"] == lb_arn
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_elbv2_listenerrule_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 22: ELBv2 ListenerRule Round-Trip
    For any parent listener, creating a listener rule via the provisioner and
    reading back from _alb._rules should yield matching RuleArn and ListenerArn.
    Validates: Requirements 22.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Pre-create parent LoadBalancer
        lb_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/testlb/abc123"
        _alb._lbs[lb_arn] = {
            "LoadBalancerArn": lb_arn,
            "LoadBalancerName": "testlb",
            "State": "active",
            "Type": "application",
        }
        # Pre-create parent Listener
        l_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:listener/app/testlb/abc123/def456"
        _alb._listeners[l_arn] = {
            "ListenerArn": l_arn,
            "LoadBalancerArn": lb_arn,
            "Port": 80,
            "Protocol": "HTTP",
            "DefaultActions": [],
        }
        physical_id, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::ListenerRule", logical_id,
            {"ListenerArn": l_arn, "Priority": "10", "Conditions": [], "Actions": []},
            stack_name,
        )
        stored = _alb._rules.get(physical_id)
        assert stored is not None, f"Rule {physical_id!r} not found in _alb._rules"
        assert stored["RuleArn"] == physical_id
        assert stored["ListenerArn"] == l_arn
    finally:
        _reset_all()
        account_context.reset(token)

# ===========================================================================
# ElastiCache Service Family Tests (3 tests)
# ===========================================================================


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    cluster_id=SAFE_NAME,
    engine=ELASTICACHE_ENGINE,
)
def test_elasticache_cachecluster_round_trip(stack_name, logical_id, cluster_id, engine):
    """Feature: cfn-provisioner-tests-infra, Property 23: ElastiCache CacheCluster Round-Trip
    For any valid cluster ID and engine, creating a cache cluster via the provisioner and
    reading back from _elasticache._clusters should yield matching CacheClusterId and Engine.
    Validates: Requirements 23.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::ElastiCache::CacheCluster", logical_id,
            {"ClusterName": cluster_id, "Engine": engine},
            stack_name,
        )
        stored = _elasticache._clusters.get(physical_id)
        assert stored is not None, f"Cluster {physical_id!r} not found in _elasticache._clusters"
        assert stored["CacheClusterId"] == cluster_id
        assert stored["Engine"] == engine
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    rg_id=SAFE_NAME,
    description=SAFE_NAME,
)
def test_elasticache_replicationgroup_round_trip(stack_name, logical_id, rg_id, description):
    """Feature: cfn-provisioner-tests-infra, Property 24: ElastiCache ReplicationGroup Round-Trip
    For any valid replication group ID and description, creating a replication group via the
    provisioner and reading back from _elasticache._replication_groups should yield matching
    ReplicationGroupId and Description.
    Validates: Requirements 24.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::ElastiCache::ReplicationGroup", logical_id,
            {"ReplicationGroupId": rg_id, "ReplicationGroupDescription": description},
            stack_name,
        )
        stored = _elasticache._replication_groups.get(physical_id)
        assert stored is not None, f"ReplicationGroup {physical_id!r} not found in _elasticache._replication_groups"
        assert stored["ReplicationGroupId"] == rg_id
        assert stored["Description"] == description
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    group_name=SAFE_NAME,
    description=SAFE_NAME,
)
def test_elasticache_subnetgroup_round_trip(stack_name, logical_id, group_name, description):
    """Feature: cfn-provisioner-tests-infra, Property 25: ElastiCache SubnetGroup Round-Trip
    For any valid subnet group name and description, creating a subnet group via the provisioner
    and reading back from _elasticache._subnet_groups should yield matching CacheSubnetGroupName
    and CacheSubnetGroupDescription.
    Validates: Requirements 25.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::ElastiCache::SubnetGroup", logical_id,
            {"CacheSubnetGroupName": group_name, "Description": description, "SubnetIds": []},
            stack_name,
        )
        stored = _elasticache._subnet_groups.get(physical_id)
        assert stored is not None, f"SubnetGroup {physical_id!r} not found in _elasticache._subnet_groups"
        assert stored["CacheSubnetGroupName"] == group_name
        assert stored["CacheSubnetGroupDescription"] == description
    finally:
        _reset_all()
        account_context.reset(token)


# ===========================================================================
# EMR Service Family Tests (1 test)
# ===========================================================================


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    cluster_name=SAFE_NAME,
)
def test_emr_cluster_round_trip(stack_name, logical_id, cluster_name):
    """Feature: cfn-provisioner-tests-infra, Property 26: EMR Cluster Round-Trip
    For any valid cluster name, creating an EMR cluster via the provisioner and
    reading back from _emr._clusters should yield matching Name and Id.
    Validates: Requirements 26.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::EMR::Cluster", logical_id, {"Name": cluster_name}, stack_name
        )
        stored = _emr._clusters.get(physical_id)
        assert stored is not None, f"EMR Cluster {physical_id!r} not found in _emr._clusters"
        assert stored["Id"] == physical_id
        assert stored["Name"] == cluster_name
    finally:
        _reset_all()
        account_context.reset(token)


# ===========================================================================
# EFS Service Family Tests (3 tests)
# ===========================================================================


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_efs_filesystem_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 27: EFS FileSystem Round-Trip
    For any invocation, creating a file system via the provisioner and reading
    back from _efs._file_systems should yield matching FileSystemId.
    Validates: Requirements 27.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::EFS::FileSystem", logical_id, {}, stack_name
        )
        stored = _efs._file_systems.get(physical_id)
        assert stored is not None, f"EFS {physical_id!r} not found in _efs._file_systems"
        assert stored["FileSystemId"] == physical_id
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_efs_mounttarget_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 28: EFS MountTarget Round-Trip
    For any parent file system and subnet, creating a mount target via the provisioner
    and reading back from _efs._mount_targets should yield matching MountTargetId and FileSystemId.
    Validates: Requirements 28.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Pre-create parent VPC and Subnet
        vpc_id = "vpc-efstest01"
        subnet_id = "subnet-efstest01"
        _ec2._vpcs[vpc_id] = {"VpcId": vpc_id, "CidrBlock": "10.0.0.0/16", "State": "available"}
        _ec2._subnets[subnet_id] = {
            "SubnetId": subnet_id, "VpcId": vpc_id,
            "CidrBlock": "10.0.1.0/24", "AvailabilityZone": "us-east-1a", "State": "available",
        }
        # Pre-create parent FileSystem
        fs_id = "fs-efstest0000000001"
        _efs._file_systems[fs_id] = {
            "FileSystemId": fs_id, "LifeCycleState": "available", "NumberOfMountTargets": 0,
        }
        physical_id, attrs = _provision_resource(
            "AWS::EFS::MountTarget", logical_id,
            {"FileSystemId": fs_id, "SubnetId": subnet_id}, stack_name,
        )
        stored = _efs._mount_targets.get(physical_id)
        assert stored is not None, f"MountTarget {physical_id!r} not found in _efs._mount_targets"
        assert stored["MountTargetId"] == physical_id
        assert stored["FileSystemId"] == fs_id
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_efs_accesspoint_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-infra, Property 29: EFS AccessPoint Round-Trip
    For any parent file system, creating an access point via the provisioner and
    reading back from _efs._access_points should yield matching AccessPointId and FileSystemId.
    Validates: Requirements 29.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Pre-create parent FileSystem
        fs_id = "fs-efstest0000000002"
        _efs._file_systems[fs_id] = {
            "FileSystemId": fs_id, "LifeCycleState": "available", "NumberOfMountTargets": 0,
        }
        physical_id, attrs = _provision_resource(
            "AWS::EFS::AccessPoint", logical_id,
            {"FileSystemId": fs_id}, stack_name,
        )
        stored = _efs._access_points.get(physical_id)
        assert stored is not None, f"AccessPoint {physical_id!r} not found in _efs._access_points"
        assert stored["AccessPointId"] == physical_id
        assert stored["FileSystemId"] == fs_id
    finally:
        _reset_all()
        account_context.reset(token)


# ===========================================================================
# Route53 Service Family Tests (2 tests)
# ===========================================================================


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    zone_name=SAFE_NAME,
)
def test_route53_hostedzone_round_trip(stack_name, logical_id, zone_name):
    """Feature: cfn-provisioner-tests-infra, Property 30: Route53 HostedZone Round-Trip
    For any valid zone name, creating a hosted zone via the provisioner and reading
    back from _route53._zones should yield matching zone name and id.
    Validates: Requirements 30.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Route53::HostedZone", logical_id, {"Name": zone_name}, stack_name
        )
        stored = _route53._zones.get(physical_id)
        assert stored is not None, f"HostedZone {physical_id!r} not found in _route53._zones"
        assert stored["id"] == physical_id
        # Provisioner appends trailing dot if missing
        expected_name = zone_name if zone_name.endswith(".") else zone_name + "."
        assert stored["name"] == expected_name
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    hc_type=st.sampled_from(["HTTP", "HTTPS", "TCP"]),
)
def test_route53_healthcheck_round_trip(stack_name, logical_id, hc_type):
    """Feature: cfn-provisioner-tests-infra, Property 31: Route53 HealthCheck Round-Trip
    For any valid health check type, creating a health check via the provisioner and
    reading back from _route53._health_checks should yield matching id and config type.
    Validates: Requirements 31.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Route53::HealthCheck", logical_id,
            {"HealthCheckConfig": {"Type": hc_type}}, stack_name,
        )
        stored = _route53._health_checks.get(physical_id)
        assert stored is not None, f"HealthCheck {physical_id!r} not found in _route53._health_checks"
        assert stored["id"] == physical_id
        assert stored["config"]["Type"] == hc_type
    finally:
        _reset_all()
        account_context.reset(token)


# ===========================================================================
# Cognito Service Family Tests (3 tests)
# ===========================================================================


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    pool_name=SAFE_NAME,
)
def test_cognito_userpool_round_trip(stack_name, logical_id, pool_name):
    """Feature: cfn-provisioner-tests-infra, Property 32: Cognito UserPool Round-Trip
    For any valid pool name, creating a user pool via the provisioner and reading
    back from _cognito._user_pools should yield matching Name and Id.
    Validates: Requirements 32.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Cognito::UserPool", logical_id,
            {"UserPoolName": pool_name}, stack_name,
        )
        stored = _cognito._user_pools.get(physical_id)
        assert stored is not None, f"UserPool {physical_id!r} not found in _cognito._user_pools"
        assert stored["Id"] == physical_id
        assert stored["Name"] == pool_name
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    client_name=SAFE_NAME,
)
def test_cognito_userpoolclient_round_trip(stack_name, logical_id, client_name):
    """Feature: cfn-provisioner-tests-infra, Property 33: Cognito UserPoolClient Round-Trip
    For any valid client name and parent user pool, creating a user pool client via
    the provisioner and reading back from the pool's _clients dict should yield
    matching ClientName.
    Validates: Requirements 33.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Pre-create parent UserPool
        pool_id = _cognito._pool_id()
        _cognito._user_pools[pool_id] = {
            "Id": pool_id,
            "Name": "testpool",
            "Arn": _cognito._pool_arn(pool_id),
            "_clients": {},
            "_users": {},
            "_groups": {},
        }
        physical_id, attrs = _provision_resource(
            "AWS::Cognito::UserPoolClient", logical_id,
            {"UserPoolId": pool_id, "ClientName": client_name}, stack_name,
        )
        pool = _cognito._user_pools.get(pool_id)
        assert pool is not None
        stored = pool["_clients"].get(physical_id)
        assert stored is not None, f"Client {physical_id!r} not found in pool _clients"
        assert stored["ClientName"] == client_name
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    pool_name=SAFE_NAME,
)
def test_cognito_identitypool_round_trip(stack_name, logical_id, pool_name):
    """Feature: cfn-provisioner-tests-infra, Property 34: Cognito IdentityPool Round-Trip
    For any valid identity pool name, creating an identity pool via the provisioner
    and reading back from _cognito._identity_pools should yield matching IdentityPoolName.
    Validates: Requirements 34.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Cognito::IdentityPool", logical_id,
            {"IdentityPoolName": pool_name}, stack_name,
        )
        stored = _cognito._identity_pools.get(physical_id)
        assert stored is not None, f"IdentityPool {physical_id!r} not found in _cognito._identity_pools"
        assert stored["IdentityPoolName"] == pool_name
    finally:
        _reset_all()
        account_context.reset(token)
