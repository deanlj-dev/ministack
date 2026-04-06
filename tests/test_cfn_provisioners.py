"""
Unit tests for CloudFormation provisioners — service groups 1–11.

Each test verifies exact physical_id format, attribute values, and
create/delete round-trip for one representative resource type per group.
Edge cases: empty props, missing optional fields.
"""

import time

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
import ministack.services.firehose as _firehose
import ministack.services.route53 as _route53
import ministack.services.cognito as _cognito
import ministack.services.ec2 as _ec2
import ministack.services.emr as _emr
import ministack.services.alb as _alb
import ministack.services.efs as _efs
import ministack.services.kms as _kms

from ministack.services.cloudformation.provisioners import (
    _provision_resource,
    _delete_resource,
    _physical_name,
)


def _reset_services():
    for mod in (
        _secretsmanager, _kinesis, _cloudwatch, _acm, _waf,
        _stepfunctions, _ecr, _ecs, _rds, _elasticache,
        _glue, _athena, _apigateway, _firehose, _route53,
        _cognito, _ec2, _emr, _alb, _efs, _kms,
    ):
        mod.reset()


# ===================================================================
# Group 1: SecretsManager
# ===================================================================

class TestSecretsManager:
    def setup_method(self):
        _reset_services()

    def test_create_with_explicit_name(self):
        pid, attrs = _provision_resource(
            "AWS::SecretsManager::Secret", "MySecret",
            {"Name": "prod-db-creds", "SecretString": '{"user":"admin"}'},
            "TestStack",
        )
        assert pid.startswith("arn:aws:secretsmanager:")
        assert ":secret:prod-db-creds-" in pid
        assert "Arn" in attrs
        assert attrs["Arn"] == pid
        assert "prod-db-creds" in _secretsmanager._secrets
        secret = _secretsmanager._secrets["prod-db-creds"]
        assert secret["Name"] == "prod-db-creds"

    def test_create_auto_name(self):
        pid, attrs = _provision_resource(
            "AWS::SecretsManager::Secret", "AutoSec", {}, "MyStack",
        )
        # auto-name should contain stack and logical id
        name = None
        for k in _secretsmanager._secrets:
            name = k
        assert name is not None
        assert "MyStack" in name or "AutoSec" in name

    def test_delete_removes_secret(self):
        pid, _ = _provision_resource(
            "AWS::SecretsManager::Secret", "DelSec",
            {"Name": "del-me"}, "S",
        )
        assert "del-me" in _secretsmanager._secrets
        _delete_resource("AWS::SecretsManager::Secret", pid, {"Name": "del-me"})
        assert "del-me" not in _secretsmanager._secrets

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::SecretsManager::Secret", "Empty", {}, "Stack",
        )
        assert isinstance(pid, str) and len(pid) > 0
        assert "Arn" in attrs


# ===================================================================
# Group 2: Kinesis
# ===================================================================

class TestKinesis:
    def setup_method(self):
        _reset_services()

    def test_create_with_name(self):
        pid, attrs = _provision_resource(
            "AWS::Kinesis::Stream", "MyStream",
            {"Name": "click-stream", "ShardCount": 2}, "Stack",
        )
        assert pid == "click-stream"
        assert "Arn" in attrs
        assert "click-stream" in attrs["Arn"]
        stream = _kinesis._streams["click-stream"]
        assert stream["StreamStatus"] == "ACTIVE"
        assert len(stream["shards"]) == 2

    def test_create_auto_name(self):
        pid, attrs = _provision_resource(
            "AWS::Kinesis::Stream", "AutoStr", {}, "Stk",
        )
        assert pid in _kinesis._streams
        assert "Stk" in pid or "AutoStr" in pid

    def test_delete(self):
        pid, _ = _provision_resource(
            "AWS::Kinesis::Stream", "Del", {"Name": "gone"}, "S",
        )
        _delete_resource("AWS::Kinesis::Stream", pid, {})
        assert "gone" not in _kinesis._streams

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::Kinesis::Stream", "E", {}, "S",
        )
        assert pid in _kinesis._streams
        assert "Arn" in attrs


# ===================================================================
# Group 3: CloudWatch Alarm
# ===================================================================

class TestCloudWatchAlarm:
    def setup_method(self):
        _reset_services()

    def test_create_with_full_props(self):
        pid, attrs = _provision_resource(
            "AWS::CloudWatch::Alarm", "HighCPU",
            {
                "AlarmName": "high-cpu",
                "MetricName": "CPUUtilization",
                "Namespace": "AWS/EC2",
                "Statistic": "Average",
                "Period": 300,
                "EvaluationPeriods": 2,
                "Threshold": 80.0,
                "ComparisonOperator": "GreaterThanThreshold",
            },
            "Stack",
        )
        assert pid == "high-cpu"
        assert "Arn" in attrs
        assert ":alarm:high-cpu" in attrs["Arn"]
        alarm = _cloudwatch._alarms["high-cpu"]
        assert alarm["MetricName"] == "CPUUtilization"
        assert alarm["Namespace"] == "AWS/EC2"
        assert alarm["Threshold"] == 80.0
        assert alarm["StateValue"] == "INSUFFICIENT_DATA"

    def test_delete(self):
        pid, _ = _provision_resource(
            "AWS::CloudWatch::Alarm", "A", {"AlarmName": "rm-me"}, "S",
        )
        _delete_resource("AWS::CloudWatch::Alarm", pid, {})
        assert "rm-me" not in _cloudwatch._alarms

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::CloudWatch::Alarm", "X", {}, "S",
        )
        assert pid in _cloudwatch._alarms
        assert "Arn" in attrs


# ===================================================================
# Group 4: CloudWatch Dashboard
# ===================================================================

class TestCloudWatchDashboard:
    def setup_method(self):
        _reset_services()

    def test_create(self):
        body = '{"widgets":[]}'
        pid, attrs = _provision_resource(
            "AWS::CloudWatch::Dashboard", "Dash",
            {"DashboardName": "ops-dash", "DashboardBody": body}, "S",
        )
        assert pid == "ops-dash"
        dash = _cloudwatch._dashboards["ops-dash"]
        assert dash["DashboardBody"] == body

    def test_delete(self):
        pid, _ = _provision_resource(
            "AWS::CloudWatch::Dashboard", "D",
            {"DashboardName": "bye"}, "S",
        )
        _delete_resource("AWS::CloudWatch::Dashboard", pid, {})
        assert "bye" not in _cloudwatch._dashboards

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::CloudWatch::Dashboard", "E", {}, "S",
        )
        assert pid in _cloudwatch._dashboards


# ===================================================================
# Group 5: ACM Certificate
# ===================================================================

class TestACM:
    def setup_method(self):
        _reset_services()

    def test_create(self):
        pid, attrs = _provision_resource(
            "AWS::CertificateManager::Certificate", "Cert",
            {"DomainName": "example.com"}, "S",
        )
        assert pid.startswith("arn:aws:acm:")
        assert "Arn" in attrs
        assert attrs["Arn"] == pid
        cert = _acm._certificates[pid]
        assert cert["DomainName"] == "example.com"
        assert cert["Status"] == "ISSUED"

    def test_delete(self):
        pid, _ = _provision_resource(
            "AWS::CertificateManager::Certificate", "C", {}, "S",
        )
        _delete_resource("AWS::CertificateManager::Certificate", pid, {})
        assert pid not in _acm._certificates

    def test_empty_props_defaults_domain(self):
        pid, attrs = _provision_resource(
            "AWS::CertificateManager::Certificate", "E", {}, "S",
        )
        cert = _acm._certificates[pid]
        assert cert["DomainName"] == "example.com"


# ===================================================================
# Group 6: WAFv2
# ===================================================================

class TestWAFv2:
    def setup_method(self):
        _reset_services()

    def test_webacl_create(self):
        pid, attrs = _provision_resource(
            "AWS::WAFv2::WebACL", "Acl",
            {"Name": "my-acl", "Scope": "REGIONAL"}, "S",
        )
        assert pid.startswith("arn:aws:wafv2:")
        assert "Arn" in attrs and "Id" in attrs
        assert attrs["Arn"] == pid
        uid = attrs["Id"]
        assert uid in _waf._web_acls
        assert _waf._web_acls[uid]["Name"] == "my-acl"

    def test_ipset_create(self):
        pid, attrs = _provision_resource(
            "AWS::WAFv2::IPSet", "IPs",
            {"Name": "block-list", "Addresses": ["1.2.3.4/32"]}, "S",
        )
        assert "Arn" in attrs and "Id" in attrs
        uid = attrs["Id"]
        assert _waf._ip_sets[uid]["Addresses"] == ["1.2.3.4/32"]

    def test_rulegroup_create(self):
        pid, attrs = _provision_resource(
            "AWS::WAFv2::RuleGroup", "RG",
            {"Name": "my-rg", "Capacity": 100}, "S",
        )
        assert "Arn" in attrs and "Id" in attrs
        uid = attrs["Id"]
        assert _waf._rule_groups[uid]["Capacity"] == 100

    def test_webacl_delete(self):
        pid, attrs = _provision_resource(
            "AWS::WAFv2::WebACL", "A", {"Name": "del"}, "S",
        )
        uid = attrs["Id"]
        _delete_resource("AWS::WAFv2::WebACL", pid, {})
        assert uid not in _waf._web_acls

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::WAFv2::WebACL", "E", {}, "S",
        )
        assert isinstance(pid, str) and len(pid) > 0
        assert "Arn" in attrs and "Id" in attrs


# ===================================================================
# Group 7: Step Functions
# ===================================================================

class TestStepFunctions:
    def setup_method(self):
        _reset_services()

    def test_create(self):
        defn = '{"StartAt":"S","States":{"S":{"Type":"Pass","End":true}}}'
        pid, attrs = _provision_resource(
            "AWS::StepFunctions::StateMachine", "SM",
            {
                "StateMachineName": "my-sm",
                "DefinitionString": defn,
                "RoleArn": "arn:aws:iam::123456789012:role/R",
            },
            "S",
        )
        assert pid.startswith("arn:aws:states:")
        assert ":stateMachine:my-sm" in pid
        assert attrs["Arn"] == pid
        assert attrs["Name"] == "my-sm"
        sm = _stepfunctions._state_machines[pid]
        assert sm["definition"] == defn
        assert sm["status"] == "ACTIVE"

    def test_definition_dict_serialized(self):
        """When Definition is a dict (not DefinitionString), it should be JSON-serialized."""
        pid, _ = _provision_resource(
            "AWS::StepFunctions::StateMachine", "SM2",
            {"Definition": {"StartAt": "X", "States": {"X": {"Type": "Pass", "End": True}}}},
            "S",
        )
        sm = _stepfunctions._state_machines[pid]
        import json
        parsed = json.loads(sm["definition"])
        assert parsed["StartAt"] == "X"

    def test_delete(self):
        pid, _ = _provision_resource(
            "AWS::StepFunctions::StateMachine", "D",
            {"StateMachineName": "rm"}, "S",
        )
        _delete_resource("AWS::StepFunctions::StateMachine", pid, {})
        assert pid not in _stepfunctions._state_machines

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::StepFunctions::StateMachine", "E", {}, "S",
        )
        assert "Arn" in attrs and "Name" in attrs


# ===================================================================
# Group 8: ECR
# ===================================================================

class TestECR:
    def setup_method(self):
        _reset_services()

    def test_create(self):
        pid, attrs = _provision_resource(
            "AWS::ECR::Repository", "Repo",
            {"RepositoryName": "my-app"}, "S",
        )
        assert pid == "my-app"
        assert "Arn" in attrs and "RepositoryUri" in attrs
        assert "my-app" in attrs["Arn"]
        assert "my-app" in attrs["RepositoryUri"]
        assert "my-app" in _ecr._repositories
        assert _ecr._images["my-app"] == []

    def test_delete(self):
        pid, _ = _provision_resource(
            "AWS::ECR::Repository", "R", {"RepositoryName": "gone"}, "S",
        )
        _delete_resource("AWS::ECR::Repository", pid, {})
        assert "gone" not in _ecr._repositories
        assert "gone" not in _ecr._images

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::ECR::Repository", "E", {}, "S",
        )
        assert pid in _ecr._repositories
        assert "Arn" in attrs and "RepositoryUri" in attrs


# ===================================================================
# Group 9: ECS
# ===================================================================

class TestECS:
    def setup_method(self):
        _reset_services()

    def test_cluster_create(self):
        pid, attrs = _provision_resource(
            "AWS::ECS::Cluster", "Cl",
            {"ClusterName": "prod"}, "S",
        )
        assert pid.startswith("arn:aws:ecs:")
        assert ":cluster/prod" in pid
        assert attrs["Arn"] == pid
        assert "prod" in _ecs._clusters
        assert _ecs._clusters["prod"]["status"] == "ACTIVE"

    def test_taskdef_create(self):
        pid, attrs = _provision_resource(
            "AWS::ECS::TaskDefinition", "TD",
            {
                "Family": "web",
                "ContainerDefinitions": [{"name": "app", "image": "nginx"}],
            },
            "S",
        )
        assert pid.startswith("arn:aws:ecs:")
        assert ":task-definition/web:1" in pid
        assert "web:1" in _ecs._task_defs
        assert _ecs._task_def_latest["web"] == 1

    def test_taskdef_revision_increments(self):
        _provision_resource(
            "AWS::ECS::TaskDefinition", "T1",
            {"Family": "api", "ContainerDefinitions": [{"name": "c", "image": "i"}]},
            "S",
        )
        pid2, _ = _provision_resource(
            "AWS::ECS::TaskDefinition", "T2",
            {"Family": "api", "ContainerDefinitions": [{"name": "c", "image": "i"}]},
            "S",
        )
        assert ":task-definition/api:2" in pid2
        assert _ecs._task_def_latest["api"] == 2

    def test_service_create(self):
        # Create cluster first
        _provision_resource("AWS::ECS::Cluster", "C", {"ClusterName": "cl"}, "S")
        pid, attrs = _provision_resource(
            "AWS::ECS::Service", "Svc",
            {"Cluster": "cl", "ServiceName": "web-svc", "DesiredCount": 3},
            "S",
        )
        assert pid.startswith("arn:aws:ecs:")
        assert "/cl/web-svc" in pid
        assert "cl/web-svc" in _ecs._services
        assert _ecs._services["cl/web-svc"]["desiredCount"] == 3

    def test_cluster_delete(self):
        pid, _ = _provision_resource(
            "AWS::ECS::Cluster", "C", {"ClusterName": "rm"}, "S",
        )
        _delete_resource("AWS::ECS::Cluster", pid, {})
        assert "rm" not in _ecs._clusters

    def test_service_delete(self):
        _provision_resource("AWS::ECS::Cluster", "C", {"ClusterName": "c"}, "S")
        pid, _ = _provision_resource(
            "AWS::ECS::Service", "Sv",
            {"Cluster": "c", "ServiceName": "s"}, "S",
        )
        _delete_resource("AWS::ECS::Service", pid, {})
        assert "c/s" not in _ecs._services

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::ECS::Cluster", "E", {}, "S",
        )
        assert "Arn" in attrs


# ===================================================================
# Group 10: RDS
# ===================================================================

class TestRDS:
    def setup_method(self):
        _reset_services()

    def test_dbinstance_create(self):
        pid, attrs = _provision_resource(
            "AWS::RDS::DBInstance", "DB",
            {"DBInstanceIdentifier": "mydb", "Engine": "mysql", "Port": 3306},
            "S",
        )
        assert pid == "mydb"
        assert attrs["Endpoint.Address"] == "localhost"
        assert attrs["Endpoint.Port"] == "3306"
        assert "Arn" in attrs
        assert ":db:mydb" in attrs["Arn"]
        inst = _rds._instances["mydb"]
        assert inst["Engine"] == "mysql"
        assert inst["DBInstanceStatus"] == "available"

    def test_dbcluster_create(self):
        pid, attrs = _provision_resource(
            "AWS::RDS::DBCluster", "Cl",
            {"DBClusterIdentifier": "mycluster", "Engine": "aurora-postgresql"},
            "S",
        )
        assert pid == "mycluster"
        assert "Endpoint.Address" in attrs
        assert "mycluster" in attrs["Endpoint.Address"]
        assert "Arn" in attrs

    def test_subnet_group_create(self):
        pid, attrs = _provision_resource(
            "AWS::RDS::DBSubnetGroup", "SG",
            {"DBSubnetGroupName": "my-sg", "SubnetIds": ["subnet-1", "subnet-2"]},
            "S",
        )
        assert pid == "my-sg"
        assert "my-sg" in _rds._subnet_groups

    def test_param_group_create(self):
        pid, attrs = _provision_resource(
            "AWS::RDS::DBParameterGroup", "PG",
            {"DBParameterGroupName": "my-pg", "Family": "mysql8.0"},
            "S",
        )
        assert pid == "my-pg"
        assert _rds._param_groups["my-pg"]["DBParameterGroupFamily"] == "mysql8.0"

    def test_dbinstance_delete(self):
        pid, _ = _provision_resource(
            "AWS::RDS::DBInstance", "D",
            {"DBInstanceIdentifier": "rm"}, "S",
        )
        _delete_resource("AWS::RDS::DBInstance", pid, {})
        assert "rm" not in _rds._instances

    def test_dbcluster_delete(self):
        pid, _ = _provision_resource(
            "AWS::RDS::DBCluster", "C",
            {"DBClusterIdentifier": "rm"}, "S",
        )
        _delete_resource("AWS::RDS::DBCluster", pid, {})
        assert "rm" not in _rds._clusters

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::RDS::DBInstance", "E", {}, "S",
        )
        assert pid in _rds._instances
        assert "Endpoint.Address" in attrs
        assert "Arn" in attrs


# ===================================================================
# Group 11: ElastiCache
# ===================================================================

class TestElastiCache:
    def setup_method(self):
        _reset_services()

    def test_cache_cluster_create(self):
        pid, attrs = _provision_resource(
            "AWS::ElastiCache::CacheCluster", "CC",
            {"ClusterName": "my-cache", "Engine": "redis", "NumCacheNodes": 2},
            "S",
        )
        assert pid == "my-cache"
        assert attrs["ConfigurationEndpoint.Address"] == "localhost"
        assert attrs["ConfigurationEndpoint.Port"] == "6379"
        assert "Arn" in attrs
        cluster = _elasticache._clusters["my-cache"]
        assert cluster["NumCacheNodes"] == 2
        assert cluster["Engine"] == "redis"
        assert len(cluster["CacheNodes"]) == 2

    def test_replication_group_create(self):
        pid, attrs = _provision_resource(
            "AWS::ElastiCache::ReplicationGroup", "RG",
            {"ReplicationGroupId": "my-rg", "ReplicationGroupDescription": "test"},
            "S",
        )
        assert pid == "my-rg"
        assert "PrimaryEndPoint.Address" in attrs
        assert "Arn" in attrs
        rg = _elasticache._replication_groups["my-rg"]
        assert rg["Status"] == "available"

    def test_subnet_group_create(self):
        pid, attrs = _provision_resource(
            "AWS::ElastiCache::SubnetGroup", "SG",
            {"CacheSubnetGroupName": "my-sng", "SubnetIds": ["subnet-a"]},
            "S",
        )
        assert pid == "my-sng"
        assert "my-sng" in _elasticache._subnet_groups

    def test_cache_cluster_delete(self):
        pid, _ = _provision_resource(
            "AWS::ElastiCache::CacheCluster", "C",
            {"ClusterName": "rm"}, "S",
        )
        _delete_resource("AWS::ElastiCache::CacheCluster", pid, {})
        assert "rm" not in _elasticache._clusters

    def test_replication_group_delete(self):
        pid, _ = _provision_resource(
            "AWS::ElastiCache::ReplicationGroup", "R",
            {"ReplicationGroupId": "rm-rg", "ReplicationGroupDescription": "x"},
            "S",
        )
        _delete_resource("AWS::ElastiCache::ReplicationGroup", pid, {})
        assert "rm-rg" not in _elasticache._replication_groups

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::ElastiCache::CacheCluster", "E", {}, "S",
        )
        assert pid in _elasticache._clusters
        assert "ConfigurationEndpoint.Address" in attrs
        assert "Arn" in attrs

    def test_memcached_engine(self):
        pid, attrs = _provision_resource(
            "AWS::ElastiCache::CacheCluster", "MC",
            {"ClusterName": "mc", "Engine": "memcached"}, "S",
        )
        assert attrs["ConfigurationEndpoint.Port"] == "11211"
        assert _elasticache._clusters["mc"]["Engine"] == "memcached"

# ===================================================================
# Group 12: Glue
# ===================================================================

class TestGlue:
    def setup_method(self):
        _reset_services()

    def test_database_create(self):
        pid, attrs = _provision_resource(
            "AWS::Glue::Database", "GDB",
            {"DatabaseInput": {"Name": "analytics_db", "Description": "Main DB"}},
            "Stack",
        )
        assert pid == "analytics_db"
        assert "analytics_db" in _glue._databases
        db = _glue._databases["analytics_db"]
        assert db["Name"] == "analytics_db"
        assert db["Description"] == "Main DB"

    def test_table_create(self):
        _provision_resource(
            "AWS::Glue::Database", "DB",
            {"DatabaseInput": {"Name": "mydb"}}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::Glue::Table", "Tbl",
            {"DatabaseName": "mydb", "TableInput": {"Name": "events"}},
            "S",
        )
        assert pid == "events"
        assert "mydb/events" in _glue._tables
        assert _glue._tables["mydb/events"]["DatabaseName"] == "mydb"

    def test_crawler_create(self):
        pid, attrs = _provision_resource(
            "AWS::Glue::Crawler", "Cr",
            {"Name": "my-crawler", "Role": "arn:aws:iam::123:role/R",
             "DatabaseName": "db1", "Targets": {"S3Targets": [{"Path": "s3://bucket"}]}},
            "S",
        )
        assert pid == "my-crawler"
        assert _glue._crawlers["my-crawler"]["State"] == "READY"
        assert _glue._crawlers["my-crawler"]["Role"] == "arn:aws:iam::123:role/R"

    def test_job_create(self):
        pid, attrs = _provision_resource(
            "AWS::Glue::Job", "J",
            {"Name": "etl-job", "Role": "arn:aws:iam::123:role/R",
             "Command": {"Name": "glueetl", "ScriptLocation": "s3://scripts/etl.py"}},
            "S",
        )
        assert pid == "etl-job"
        assert _glue._jobs["etl-job"]["Command"]["Name"] == "glueetl"
        assert _glue._job_runs["etl-job"] == []

    def test_connection_create(self):
        pid, attrs = _provision_resource(
            "AWS::Glue::Connection", "Conn",
            {"ConnectionInput": {"Name": "jdbc-conn", "ConnectionType": "JDBC"}},
            "S",
        )
        assert pid == "jdbc-conn"
        assert _glue._connections["jdbc-conn"]["ConnectionType"] == "JDBC"

    def test_trigger_create(self):
        pid, attrs = _provision_resource(
            "AWS::Glue::Trigger", "Tr",
            {"Name": "daily-trigger", "Type": "SCHEDULED",
             "Schedule": "cron(0 12 * * ? *)", "Actions": [{"JobName": "etl-job"}]},
            "S",
        )
        assert pid == "daily-trigger"
        assert _glue._triggers["daily-trigger"]["Type"] == "SCHEDULED"
        assert _glue._triggers["daily-trigger"]["State"] == "CREATED"

    def test_workflow_create(self):
        pid, attrs = _provision_resource(
            "AWS::Glue::Workflow", "WF",
            {"Name": "etl-workflow", "Description": "Main ETL"},
            "S",
        )
        assert pid == "etl-workflow"
        assert _glue._workflows["etl-workflow"]["Description"] == "Main ETL"
        assert _glue._workflow_runs["etl-workflow"] == []

    def test_database_delete(self):
        pid, _ = _provision_resource(
            "AWS::Glue::Database", "D",
            {"DatabaseInput": {"Name": "rm-db"}}, "S",
        )
        _delete_resource("AWS::Glue::Database", pid, {})
        assert "rm-db" not in _glue._databases

    def test_table_delete(self):
        _provision_resource(
            "AWS::Glue::Database", "DB",
            {"DatabaseInput": {"Name": "db"}}, "S",
        )
        pid, _ = _provision_resource(
            "AWS::Glue::Table", "T",
            {"DatabaseName": "db", "TableInput": {"Name": "tbl"}}, "S",
        )
        _delete_resource("AWS::Glue::Table", pid, {"DatabaseName": "db"})
        assert "db/tbl" not in _glue._tables

    def test_job_delete(self):
        pid, _ = _provision_resource(
            "AWS::Glue::Job", "J", {"Name": "rm-job"}, "S",
        )
        _delete_resource("AWS::Glue::Job", pid, {})
        assert "rm-job" not in _glue._jobs
        assert "rm-job" not in _glue._job_runs

    def test_empty_props_database(self):
        pid, attrs = _provision_resource(
            "AWS::Glue::Database", "E", {}, "S",
        )
        assert pid in _glue._databases

    def test_empty_props_crawler(self):
        pid, attrs = _provision_resource(
            "AWS::Glue::Crawler", "E", {}, "S",
        )
        assert pid in _glue._crawlers

    def test_trigger_start_on_creation(self):
        pid, _ = _provision_resource(
            "AWS::Glue::Trigger", "T",
            {"Name": "auto-tr", "StartOnCreation": True}, "S",
        )
        assert _glue._triggers["auto-tr"]["State"] == "ACTIVATED"


# ===================================================================
# Group 13: Athena
# ===================================================================

class TestAthena:
    def setup_method(self):
        _reset_services()

    def test_workgroup_create(self):
        pid, attrs = _provision_resource(
            "AWS::Athena::WorkGroup", "WG",
            {"Name": "analytics", "Description": "Main WG"}, "S",
        )
        assert pid == "analytics"
        assert _athena._workgroups["analytics"]["State"] == "ENABLED"
        assert _athena._workgroups["analytics"]["Description"] == "Main WG"

    def test_named_query_create(self):
        pid, attrs = _provision_resource(
            "AWS::Athena::NamedQuery", "NQ",
            {"Name": "top-users", "Database": "mydb",
             "QueryString": "SELECT * FROM users LIMIT 10"},
            "S",
        )
        assert len(pid) > 0
        assert "NamedQueryId" in attrs
        assert attrs["NamedQueryId"] == pid
        nq = _athena._named_queries[pid]
        assert nq["Database"] == "mydb"
        assert nq["QueryString"] == "SELECT * FROM users LIMIT 10"

    def test_workgroup_delete(self):
        pid, _ = _provision_resource(
            "AWS::Athena::WorkGroup", "W", {"Name": "rm-wg"}, "S",
        )
        _delete_resource("AWS::Athena::WorkGroup", pid, {})
        assert "rm-wg" not in _athena._workgroups

    def test_named_query_delete(self):
        pid, _ = _provision_resource(
            "AWS::Athena::NamedQuery", "N",
            {"Name": "q", "QueryString": "SELECT 1"}, "S",
        )
        _delete_resource("AWS::Athena::NamedQuery", pid, {})
        assert pid not in _athena._named_queries

    def test_empty_props_workgroup(self):
        pid, attrs = _provision_resource(
            "AWS::Athena::WorkGroup", "E", {}, "S",
        )
        assert pid in _athena._workgroups
        assert _athena._workgroups[pid]["State"] == "ENABLED"

    def test_empty_props_named_query(self):
        pid, attrs = _provision_resource(
            "AWS::Athena::NamedQuery", "E", {}, "S",
        )
        assert pid in _athena._named_queries
        assert "NamedQueryId" in attrs


# ===================================================================
# Group 14: API Gateway V2
# ===================================================================

class TestApiGatewayV2:
    def setup_method(self):
        _reset_services()

    def test_api_create(self):
        pid, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Api", "Api",
            {"Name": "my-api", "ProtocolType": "HTTP"}, "S",
        )
        assert len(pid) == 8
        assert "ApiEndpoint" in attrs
        assert pid in attrs["ApiEndpoint"]
        assert pid in _apigateway._apis
        api = _apigateway._apis[pid]
        assert api["name"] == "my-api"
        assert api["protocolType"] == "HTTP"
        assert _apigateway._routes[pid] == {}
        assert _apigateway._integrations[pid] == {}
        assert _apigateway._stages[pid] == {}

    def test_route_create(self):
        api_pid, _ = _provision_resource(
            "AWS::ApiGatewayV2::Api", "A", {"Name": "a"}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Route", "R",
            {"ApiId": api_pid, "RouteKey": "GET /items"}, "S",
        )
        assert len(pid) == 8
        assert pid in _apigateway._routes[api_pid]
        assert _apigateway._routes[api_pid][pid]["routeKey"] == "GET /items"

    def test_integration_create(self):
        api_pid, _ = _provision_resource(
            "AWS::ApiGatewayV2::Api", "A", {"Name": "a"}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Integration", "I",
            {"ApiId": api_pid, "IntegrationType": "AWS_PROXY",
             "IntegrationUri": "arn:aws:lambda:us-east-1:123:function:f"},
            "S",
        )
        assert len(pid) == 8
        assert pid in _apigateway._integrations[api_pid]

    def test_stage_create(self):
        api_pid, _ = _provision_resource(
            "AWS::ApiGatewayV2::Api", "A", {"Name": "a"}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Stage", "St",
            {"ApiId": api_pid, "StageName": "prod"}, "S",
        )
        assert pid == "prod"
        assert "prod" in _apigateway._stages[api_pid]

    def test_deployment_create(self):
        api_pid, _ = _provision_resource(
            "AWS::ApiGatewayV2::Api", "A", {"Name": "a"}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Deployment", "D",
            {"ApiId": api_pid}, "S",
        )
        assert len(pid) == 8
        assert pid in _apigateway._deployments[api_pid]
        assert _apigateway._deployments[api_pid][pid]["deploymentStatus"] == "DEPLOYED"

    def test_authorizer_create(self):
        api_pid, _ = _provision_resource(
            "AWS::ApiGatewayV2::Api", "A", {"Name": "a"}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Authorizer", "Auth",
            {"ApiId": api_pid, "AuthorizerType": "JWT", "Name": "jwt-auth"},
            "S",
        )
        assert len(pid) == 8
        assert pid in _apigateway._authorizers[api_pid]
        assert _apigateway._authorizers[api_pid][pid]["authorizerType"] == "JWT"

    def test_api_delete_cleans_sub_resources(self):
        api_pid, _ = _provision_resource(
            "AWS::ApiGatewayV2::Api", "A", {"Name": "a"}, "S",
        )
        _provision_resource(
            "AWS::ApiGatewayV2::Route", "R",
            {"ApiId": api_pid, "RouteKey": "GET /"}, "S",
        )
        _delete_resource("AWS::ApiGatewayV2::Api", api_pid, {})
        assert api_pid not in _apigateway._apis
        assert api_pid not in _apigateway._routes

    def test_route_delete(self):
        api_pid, _ = _provision_resource(
            "AWS::ApiGatewayV2::Api", "A", {"Name": "a"}, "S",
        )
        route_pid, _ = _provision_resource(
            "AWS::ApiGatewayV2::Route", "R",
            {"ApiId": api_pid, "RouteKey": "POST /x"}, "S",
        )
        _delete_resource("AWS::ApiGatewayV2::Route", route_pid, {"ApiId": api_pid})
        assert route_pid not in _apigateway._routes[api_pid]

    def test_empty_props_api(self):
        pid, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Api", "E", {}, "S",
        )
        assert pid in _apigateway._apis
        assert "ApiEndpoint" in attrs


# ===================================================================
# Group 15: Firehose
# ===================================================================

class TestFirehose:
    def setup_method(self):
        _reset_services()

    def test_create(self):
        pid, attrs = _provision_resource(
            "AWS::KinesisFirehose::DeliveryStream", "DS",
            {"DeliveryStreamName": "click-stream",
             "ExtendedS3DestinationConfiguration": {"BucketARN": "arn:aws:s3:::bucket"}},
            "S",
        )
        assert pid == "click-stream"
        assert "Arn" in attrs
        assert "click-stream" in attrs["Arn"]
        stream = _firehose._streams["click-stream"]
        assert stream["status"] == "ACTIVE"
        assert len(stream["destinations"]) == 1

    def test_delete(self):
        pid, _ = _provision_resource(
            "AWS::KinesisFirehose::DeliveryStream", "D",
            {"DeliveryStreamName": "rm-stream"}, "S",
        )
        _delete_resource("AWS::KinesisFirehose::DeliveryStream", pid, {})
        assert "rm-stream" not in _firehose._streams

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::KinesisFirehose::DeliveryStream", "E", {}, "S",
        )
        assert pid in _firehose._streams
        assert "Arn" in attrs
        assert _firehose._streams[pid]["status"] == "ACTIVE"

    def test_auto_name(self):
        pid, _ = _provision_resource(
            "AWS::KinesisFirehose::DeliveryStream", "Auto", {}, "MyStack",
        )
        assert "MyStack" in pid or "Auto" in pid


# ===================================================================
# Group 16: Route 53
# ===================================================================

class TestRoute53:
    def setup_method(self):
        _reset_services()

    def test_hosted_zone_create(self):
        pid, attrs = _provision_resource(
            "AWS::Route53::HostedZone", "HZ",
            {"Name": "example.com"}, "S",
        )
        assert pid in _route53._zones
        assert "Id" in attrs
        assert attrs["Id"] == pid
        assert "NameServers" in attrs
        assert len(attrs["NameServers"]) == 4
        zone = _route53._zones[pid]
        assert zone["name"] == "example.com."
        assert pid in _route53._records
        assert len(_route53._records[pid]) > 0

    def test_health_check_create(self):
        pid, attrs = _provision_resource(
            "AWS::Route53::HealthCheck", "HC",
            {"HealthCheckConfig": {"Type": "HTTP", "FullyQualifiedDomainName": "example.com"}},
            "S",
        )
        assert pid in _route53._health_checks
        hc = _route53._health_checks[pid]
        assert hc["config"]["Type"] == "HTTP"

    def test_hosted_zone_delete(self):
        pid, _ = _provision_resource(
            "AWS::Route53::HostedZone", "H", {"Name": "del.com"}, "S",
        )
        _delete_resource("AWS::Route53::HostedZone", pid, {})
        assert pid not in _route53._zones
        assert pid not in _route53._records

    def test_health_check_delete(self):
        pid, _ = _provision_resource(
            "AWS::Route53::HealthCheck", "H", {}, "S",
        )
        _delete_resource("AWS::Route53::HealthCheck", pid, {})
        assert pid not in _route53._health_checks

    def test_empty_props_zone(self):
        pid, attrs = _provision_resource(
            "AWS::Route53::HostedZone", "E", {}, "S",
        )
        assert pid in _route53._zones
        assert "Id" in attrs and "NameServers" in attrs

    def test_trailing_dot_added(self):
        pid, _ = _provision_resource(
            "AWS::Route53::HostedZone", "Z", {"Name": "nodot.org"}, "S",
        )
        assert _route53._zones[pid]["name"] == "nodot.org."


# ===================================================================
# Group 17: Cognito
# ===================================================================

class TestCognito:
    def setup_method(self):
        _reset_services()

    def test_user_pool_create(self):
        pid, attrs = _provision_resource(
            "AWS::Cognito::UserPool", "UP",
            {"UserPoolName": "my-pool"}, "S",
        )
        assert pid in _cognito._user_pools
        pool = _cognito._user_pools[pid]
        assert pool["Name"] == "my-pool"
        assert "Arn" in attrs
        assert "ProviderName" in attrs
        assert pid in attrs["Arn"]
        assert pid in attrs["ProviderName"]

    def test_user_pool_client_create(self):
        pool_pid, _ = _provision_resource(
            "AWS::Cognito::UserPool", "UP",
            {"UserPoolName": "pool"}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::Cognito::UserPoolClient", "Client",
            {"UserPoolId": pool_pid, "ClientName": "web-app"}, "S",
        )
        assert len(pid) > 0
        pool = _cognito._user_pools[pool_pid]
        assert pid in pool["_clients"]
        assert pool["_clients"][pid]["ClientName"] == "web-app"

    def test_identity_pool_create(self):
        pid, attrs = _provision_resource(
            "AWS::Cognito::IdentityPool", "IP",
            {"IdentityPoolName": "my-id-pool",
             "AllowUnauthenticatedIdentities": True}, "S",
        )
        assert pid in _cognito._identity_pools
        ip = _cognito._identity_pools[pid]
        assert ip["IdentityPoolName"] == "my-id-pool"
        assert ip["AllowUnauthenticatedIdentities"] is True

    def test_user_pool_delete(self):
        pid, _ = _provision_resource(
            "AWS::Cognito::UserPool", "UP", {"UserPoolName": "rm"}, "S",
        )
        _delete_resource("AWS::Cognito::UserPool", pid, {})
        assert pid not in _cognito._user_pools

    def test_client_delete(self):
        pool_pid, _ = _provision_resource(
            "AWS::Cognito::UserPool", "UP", {"UserPoolName": "p"}, "S",
        )
        client_pid, _ = _provision_resource(
            "AWS::Cognito::UserPoolClient", "C",
            {"UserPoolId": pool_pid, "ClientName": "c"}, "S",
        )
        _delete_resource("AWS::Cognito::UserPoolClient", client_pid, {"UserPoolId": pool_pid})
        assert client_pid not in _cognito._user_pools[pool_pid]["_clients"]

    def test_identity_pool_delete(self):
        pid, _ = _provision_resource(
            "AWS::Cognito::IdentityPool", "IP",
            {"IdentityPoolName": "rm-ip"}, "S",
        )
        _delete_resource("AWS::Cognito::IdentityPool", pid, {})
        assert pid not in _cognito._identity_pools

    def test_empty_props_user_pool(self):
        pid, attrs = _provision_resource(
            "AWS::Cognito::UserPool", "E", {}, "S",
        )
        assert pid in _cognito._user_pools
        assert "Arn" in attrs and "ProviderName" in attrs

    def test_client_requires_pool(self):
        """UserPoolClient should raise if pool doesn't exist."""
        try:
            _provision_resource(
                "AWS::Cognito::UserPoolClient", "C",
                {"UserPoolId": "nonexistent"}, "S",
            )
            assert False, "Should have raised ValueError"
        except ValueError:
            pass


# ===================================================================
# Group 18: EC2
# ===================================================================

class TestEC2:
    def setup_method(self):
        _reset_services()

    def test_instance_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::Instance", "Inst",
            {"ImageId": "ami-12345678", "InstanceType": "t3.micro"}, "S",
        )
        assert pid.startswith("i-")
        assert pid in _ec2._instances
        inst = _ec2._instances[pid]
        assert inst["ImageId"] == "ami-12345678"
        assert inst["InstanceType"] == "t3.micro"
        assert inst["State"]["Name"] == "running"
        assert "PrivateIp" in attrs
        assert "PublicIp" in attrs
        assert "AvailabilityZone" in attrs

    def test_security_group_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::SecurityGroup", "SG",
            {"GroupName": "web-sg", "GroupDescription": "Web traffic"}, "S",
        )
        assert pid.startswith("sg-")
        assert "GroupId" in attrs
        assert attrs["GroupId"] == pid
        assert "VpcId" in attrs
        sg = _ec2._security_groups[pid]
        assert sg["GroupName"] == "web-sg"
        assert sg["Description"] == "Web traffic"

    def test_vpc_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::VPC", "V",
            {"CidrBlock": "172.16.0.0/16"}, "S",
        )
        assert pid.startswith("vpc-")
        assert "VpcId" in attrs and attrs["VpcId"] == pid
        assert "CidrBlock" in attrs and attrs["CidrBlock"] == "172.16.0.0/16"
        assert "DefaultSecurityGroup" in attrs
        default_sg = attrs["DefaultSecurityGroup"]
        assert default_sg in _ec2._security_groups
        assert _ec2._security_groups[default_sg]["VpcId"] == pid

    def test_subnet_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::Subnet", "Sub",
            {"VpcId": "vpc-test", "CidrBlock": "10.0.1.0/24",
             "AvailabilityZone": "us-east-1a"}, "S",
        )
        assert pid.startswith("subnet-")
        assert "SubnetId" in attrs and attrs["SubnetId"] == pid
        assert "VpcId" in attrs and attrs["VpcId"] == "vpc-test"
        assert "AvailabilityZone" in attrs and attrs["AvailabilityZone"] == "us-east-1a"

    def test_internet_gateway_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::InternetGateway", "IGW", {}, "S",
        )
        assert pid.startswith("igw-")
        assert pid in _ec2._internet_gateways

    def test_eip_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::EIP", "EIP", {"Domain": "vpc"}, "S",
        )
        assert pid.startswith("eipalloc-")
        assert "AllocationId" in attrs and attrs["AllocationId"] == pid
        assert "PublicIp" in attrs
        assert pid in _ec2._addresses

    def test_route_table_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::RouteTable", "RTB",
            {"VpcId": "vpc-test"}, "S",
        )
        assert pid.startswith("rtb-")
        assert pid in _ec2._route_tables
        assert _ec2._route_tables[pid]["VpcId"] == "vpc-test"

    def test_network_interface_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::NetworkInterface", "ENI",
            {"SubnetId": "subnet-test", "Description": "Primary ENI"}, "S",
        )
        assert pid.startswith("eni-")
        assert pid in _ec2._network_interfaces
        assert _ec2._network_interfaces[pid]["Description"] == "Primary ENI"

    def test_vpc_endpoint_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::VPCEndpoint", "VPCE",
            {"VpcId": "vpc-test", "ServiceName": "com.amazonaws.us-east-1.s3"}, "S",
        )
        assert pid.startswith("vpce-")
        assert pid in _ec2._vpc_endpoints
        assert _ec2._vpc_endpoints[pid]["ServiceName"] == "com.amazonaws.us-east-1.s3"

    def test_volume_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::Volume", "Vol",
            {"AvailabilityZone": "us-east-1a", "Size": 100, "VolumeType": "gp3"}, "S",
        )
        assert pid.startswith("vol-")
        assert pid in _ec2._volumes
        vol = _ec2._volumes[pid]
        assert vol["Size"] == 100
        assert vol["VolumeType"] == "gp3"
        assert vol["State"] == "available"

    def test_key_pair_create(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::KeyPair", "KP",
            {"KeyName": "my-key"}, "S",
        )
        assert pid == "my-key"
        assert "my-key" in _ec2._key_pairs
        assert _ec2._key_pairs["my-key"]["KeyPairId"].startswith("key-")

    def test_instance_delete(self):
        pid, _ = _provision_resource(
            "AWS::EC2::Instance", "I", {}, "S",
        )
        _delete_resource("AWS::EC2::Instance", pid, {})
        assert pid not in _ec2._instances

    def test_sg_delete(self):
        pid, _ = _provision_resource(
            "AWS::EC2::SecurityGroup", "SG", {"GroupName": "rm"}, "S",
        )
        _delete_resource("AWS::EC2::SecurityGroup", pid, {})
        assert pid not in _ec2._security_groups

    def test_vpc_delete(self):
        pid, _ = _provision_resource(
            "AWS::EC2::VPC", "V", {}, "S",
        )
        _delete_resource("AWS::EC2::VPC", pid, {})
        assert pid not in _ec2._vpcs

    def test_eip_delete(self):
        pid, _ = _provision_resource(
            "AWS::EC2::EIP", "E", {}, "S",
        )
        _delete_resource("AWS::EC2::EIP", pid, {})
        assert pid not in _ec2._addresses

    def test_empty_props_instance(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::Instance", "E", {}, "S",
        )
        assert pid in _ec2._instances
        assert "PrivateIp" in attrs and "PublicIp" in attrs

    def test_empty_props_sg(self):
        pid, attrs = _provision_resource(
            "AWS::EC2::SecurityGroup", "E", {}, "S",
        )
        assert pid in _ec2._security_groups
        assert "GroupId" in attrs


# ===================================================================
# Group 19: EMR
# ===================================================================

class TestEMR:
    def setup_method(self):
        _reset_services()

    def test_cluster_create(self):
        pid, attrs = _provision_resource(
            "AWS::EMR::Cluster", "EMR",
            {"Name": "analytics-cluster", "ReleaseLabel": "emr-6.10.0",
             "Instances": {"KeepJobFlowAliveWhenNoSteps": True}},
            "S",
        )
        assert pid.startswith("j-")
        assert "Arn" in attrs
        assert pid in attrs["Arn"]
        cluster = _emr._clusters[pid]
        assert cluster["Name"] == "analytics-cluster"
        assert cluster["Status"]["State"] == "WAITING"
        assert _emr._steps[pid] == []

    def test_cluster_terminated_state(self):
        pid, _ = _provision_resource(
            "AWS::EMR::Cluster", "EMR",
            {"Name": "temp", "Instances": {"KeepJobFlowAliveWhenNoSteps": False}},
            "S",
        )
        assert _emr._clusters[pid]["Status"]["State"] == "TERMINATED"

    def test_cluster_delete(self):
        pid, _ = _provision_resource(
            "AWS::EMR::Cluster", "E", {"Name": "rm"}, "S",
        )
        _delete_resource("AWS::EMR::Cluster", pid, {})
        assert pid not in _emr._clusters
        assert pid not in _emr._steps

    def test_empty_props(self):
        pid, attrs = _provision_resource(
            "AWS::EMR::Cluster", "E", {}, "S",
        )
        assert pid in _emr._clusters
        assert "Arn" in attrs


# ===================================================================
# Group 20: ALB / ELBv2
# ===================================================================

class TestALB:
    def setup_method(self):
        _reset_services()

    def test_load_balancer_create(self):
        pid, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::LoadBalancer", "LB",
            {"Name": "web-lb", "Subnets": ["subnet-1", "subnet-2"]}, "S",
        )
        assert pid.startswith("arn:aws:elasticloadbalancing:")
        assert "web-lb" in pid
        assert "DNSName" in attrs
        assert "LoadBalancerFullName" in attrs
        assert attrs["LoadBalancerFullName"].startswith("app/web-lb/")
        assert "Arn" in attrs and attrs["Arn"] == pid
        lb = _alb._lbs[pid]
        assert lb["State"] == "active"
        assert lb["Subnets"] == ["subnet-1", "subnet-2"]
        assert pid in _alb._lb_attrs

    def test_target_group_create(self):
        pid, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::TargetGroup", "TG",
            {"Name": "api-tg", "Protocol": "HTTP", "Port": 8080}, "S",
        )
        assert pid.startswith("arn:aws:elasticloadbalancing:")
        assert "api-tg" in pid
        assert "TargetGroupFullName" in attrs
        assert attrs["TargetGroupFullName"].startswith("targetgroup/api-tg/")
        assert "Arn" in attrs
        assert _alb._targets[pid] == []
        assert pid in _alb._tg_attrs

    def test_listener_create(self):
        lb_pid, _ = _provision_resource(
            "AWS::ElasticLoadBalancingV2::LoadBalancer", "LB",
            {"Name": "lb"}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::Listener", "L",
            {"LoadBalancerArn": lb_pid, "Port": 443, "Protocol": "HTTPS",
             "DefaultActions": [{"Type": "forward", "TargetGroupArn": "tg-arn"}]},
            "S",
        )
        assert pid.startswith("arn:aws:elasticloadbalancing:")
        assert "Arn" in attrs and attrs["Arn"] == pid
        assert pid in _alb._listeners
        listener = _alb._listeners[pid]
        assert listener["Port"] == 443
        assert listener["Protocol"] == "HTTPS"
        default_rules = [r for r in _alb._rules.values() if r.get("ListenerArn") == pid and r.get("IsDefault")]
        assert len(default_rules) == 1

    def test_listener_rule_create(self):
        lb_pid, _ = _provision_resource(
            "AWS::ElasticLoadBalancingV2::LoadBalancer", "LB",
            {"Name": "lb"}, "S",
        )
        l_pid, _ = _provision_resource(
            "AWS::ElasticLoadBalancingV2::Listener", "L",
            {"LoadBalancerArn": lb_pid, "Port": 80}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::ListenerRule", "LR",
            {"ListenerArn": l_pid, "Priority": "10",
             "Conditions": [{"Field": "path-pattern", "Values": ["/api/*"]}],
             "Actions": [{"Type": "forward"}]},
            "S",
        )
        assert pid.startswith("arn:aws:elasticloadbalancing:")
        assert pid in _alb._rules
        assert _alb._rules[pid]["Priority"] == "10"
        assert _alb._rules[pid]["IsDefault"] is False

    def test_lb_delete(self):
        pid, _ = _provision_resource(
            "AWS::ElasticLoadBalancingV2::LoadBalancer", "LB",
            {"Name": "rm-lb"}, "S",
        )
        _delete_resource("AWS::ElasticLoadBalancingV2::LoadBalancer", pid, {})
        assert pid not in _alb._lbs
        assert pid not in _alb._lb_attrs

    def test_tg_delete(self):
        pid, _ = _provision_resource(
            "AWS::ElasticLoadBalancingV2::TargetGroup", "TG",
            {"Name": "rm-tg"}, "S",
        )
        _delete_resource("AWS::ElasticLoadBalancingV2::TargetGroup", pid, {})
        assert pid not in _alb._tgs
        assert pid not in _alb._targets

    def test_listener_delete_cleans_rules(self):
        lb_pid, _ = _provision_resource(
            "AWS::ElasticLoadBalancingV2::LoadBalancer", "LB",
            {"Name": "lb"}, "S",
        )
        l_pid, _ = _provision_resource(
            "AWS::ElasticLoadBalancingV2::Listener", "L",
            {"LoadBalancerArn": lb_pid, "Port": 80}, "S",
        )
        rules_before = [k for k, v in _alb._rules.items() if v.get("ListenerArn") == l_pid]
        assert len(rules_before) > 0
        _delete_resource("AWS::ElasticLoadBalancingV2::Listener", l_pid, {})
        assert l_pid not in _alb._listeners
        rules_after = [k for k, v in _alb._rules.items() if v.get("ListenerArn") == l_pid]
        assert len(rules_after) == 0

    def test_empty_props_lb(self):
        pid, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::LoadBalancer", "E", {}, "S",
        )
        assert pid in _alb._lbs
        assert "DNSName" in attrs and "Arn" in attrs

    def test_empty_props_tg(self):
        pid, attrs = _provision_resource(
            "AWS::ElasticLoadBalancingV2::TargetGroup", "E", {}, "S",
        )
        assert pid in _alb._tgs
        assert "TargetGroupFullName" in attrs and "Arn" in attrs


# ===================================================================
# Group 21: EFS
# ===================================================================

class TestEFS:
    def setup_method(self):
        _reset_services()

    def test_filesystem_create(self):
        pid, attrs = _provision_resource(
            "AWS::EFS::FileSystem", "FS",
            {"PerformanceMode": "generalPurpose", "Encrypted": True}, "S",
        )
        assert pid.startswith("fs-")
        assert "Arn" in attrs
        assert "FileSystemId" in attrs and attrs["FileSystemId"] == pid
        fs = _efs._file_systems[pid]
        assert fs["LifeCycleState"] == "available"
        assert fs["Encrypted"] is True
        assert fs["NumberOfMountTargets"] == 0

    def test_mount_target_create(self):
        fs_pid, _ = _provision_resource(
            "AWS::EFS::FileSystem", "FS", {}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::EFS::MountTarget", "MT",
            {"FileSystemId": fs_pid, "SubnetId": "subnet-abc"}, "S",
        )
        assert pid.startswith("fsmt-")
        assert pid in _efs._mount_targets
        mt = _efs._mount_targets[pid]
        assert mt["FileSystemId"] == fs_pid
        assert mt["SubnetId"] == "subnet-abc"
        assert _efs._file_systems[fs_pid]["NumberOfMountTargets"] == 1

    def test_access_point_create(self):
        fs_pid, _ = _provision_resource(
            "AWS::EFS::FileSystem", "FS", {}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::EFS::AccessPoint", "AP",
            {"FileSystemId": fs_pid,
             "PosixUser": {"Uid": "1000", "Gid": "1000"},
             "RootDirectory": {"Path": "/data"}},
            "S",
        )
        assert pid.startswith("fsap-")
        assert "AccessPointId" in attrs and attrs["AccessPointId"] == pid
        assert "Arn" in attrs
        ap = _efs._access_points[pid]
        assert ap["FileSystemId"] == fs_pid
        assert ap["RootDirectory"]["Path"] == "/data"

    def test_mount_target_delete_decrements_count(self):
        fs_pid, _ = _provision_resource(
            "AWS::EFS::FileSystem", "FS", {}, "S",
        )
        mt_pid, _ = _provision_resource(
            "AWS::EFS::MountTarget", "MT",
            {"FileSystemId": fs_pid, "SubnetId": "s"}, "S",
        )
        assert _efs._file_systems[fs_pid]["NumberOfMountTargets"] == 1
        _delete_resource("AWS::EFS::MountTarget", mt_pid, {})
        assert mt_pid not in _efs._mount_targets
        assert _efs._file_systems[fs_pid]["NumberOfMountTargets"] == 0

    def test_filesystem_delete(self):
        pid, _ = _provision_resource(
            "AWS::EFS::FileSystem", "FS", {}, "S",
        )
        _delete_resource("AWS::EFS::FileSystem", pid, {})
        assert pid not in _efs._file_systems

    def test_access_point_delete(self):
        fs_pid, _ = _provision_resource(
            "AWS::EFS::FileSystem", "FS", {}, "S",
        )
        ap_pid, _ = _provision_resource(
            "AWS::EFS::AccessPoint", "AP",
            {"FileSystemId": fs_pid}, "S",
        )
        _delete_resource("AWS::EFS::AccessPoint", ap_pid, {})
        assert ap_pid not in _efs._access_points

    def test_empty_props_filesystem(self):
        pid, attrs = _provision_resource(
            "AWS::EFS::FileSystem", "E", {}, "S",
        )
        assert pid in _efs._file_systems
        assert "Arn" in attrs and "FileSystemId" in attrs

    def test_multiple_mount_targets(self):
        fs_pid, _ = _provision_resource(
            "AWS::EFS::FileSystem", "FS", {}, "S",
        )
        _provision_resource(
            "AWS::EFS::MountTarget", "MT1",
            {"FileSystemId": fs_pid, "SubnetId": "s1"}, "S",
        )
        _provision_resource(
            "AWS::EFS::MountTarget", "MT2",
            {"FileSystemId": fs_pid, "SubnetId": "s2"}, "S",
        )
        assert _efs._file_systems[fs_pid]["NumberOfMountTargets"] == 2


# ===================================================================
# Group 22: KMS
# ===================================================================

class TestKMS:
    def setup_method(self):
        _reset_services()

    def test_key_create(self):
        pid, attrs = _provision_resource(
            "AWS::KMS::Key", "K",
            {"Description": "Main encryption key", "KeyUsage": "ENCRYPT_DECRYPT"},
            "S",
        )
        assert len(pid) == 36 and "-" in pid
        assert "Arn" in attrs
        assert "KeyId" in attrs and attrs["KeyId"] == pid
        assert pid in attrs["Arn"]
        key = _kms._keys[pid]
        assert key["Description"] == "Main encryption key"
        assert key["KeyState"] == "Enabled"
        assert key["KeyUsage"] == "ENCRYPT_DECRYPT"
        assert len(key["_symmetric_key"]) == 32

    def test_alias_create(self):
        key_pid, _ = _provision_resource(
            "AWS::KMS::Key", "K", {}, "S",
        )
        pid, attrs = _provision_resource(
            "AWS::KMS::Alias", "A",
            {"AliasName": "alias/my-key", "TargetKeyId": key_pid}, "S",
        )
        assert pid == "alias/my-key"
        assert _kms._aliases["alias/my-key"] == key_pid

    def test_key_delete(self):
        pid, _ = _provision_resource(
            "AWS::KMS::Key", "K", {}, "S",
        )
        _delete_resource("AWS::KMS::Key", pid, {})
        assert pid not in _kms._keys

    def test_alias_delete(self):
        key_pid, _ = _provision_resource(
            "AWS::KMS::Key", "K", {}, "S",
        )
        alias_pid, _ = _provision_resource(
            "AWS::KMS::Alias", "A",
            {"AliasName": "alias/rm", "TargetKeyId": key_pid}, "S",
        )
        _delete_resource("AWS::KMS::Alias", alias_pid, {})
        assert "alias/rm" not in _kms._aliases

    def test_empty_props_key(self):
        pid, attrs = _provision_resource(
            "AWS::KMS::Key", "E", {}, "S",
        )
        assert pid in _kms._keys
        assert "Arn" in attrs and "KeyId" in attrs
        assert _kms._keys[pid]["KeySpec"] == "SYMMETRIC_DEFAULT"

    def test_alias_default_name(self):
        """Alias without explicit AliasName gets auto-generated name."""
        pid, _ = _provision_resource(
            "AWS::KMS::Alias", "A",
            {"TargetKeyId": "some-key-id"}, "S",
        )
        assert pid.startswith("alias/")
        assert pid in _kms._aliases


# ===================================================================
# Integration: end-to-end stack create / delete via engine
# ===================================================================


class TestCfnIntegration:
    """Process a small CloudFormation template through the engine end-to-end."""

    def setup_method(self):
        _reset_services()
        import ministack.services.cloudformation as _cfn
        _cfn.reset()
        # Set account context so ScopedStateStore works
        from ministack.core.account_context import account_context
        self._token = account_context.set("123456789012")

    def teardown_method(self):
        from ministack.core.account_context import account_context
        account_context.reset(self._token)

    def test_create_and_delete_stack(self):
        """Deploy a template with 3 new resource types, then delete the stack."""
        import asyncio
        from unittest.mock import patch
        from ministack.services.cloudformation import _stacks
        from ministack.services.cloudformation.stacks import (
            _deploy_stack_async,
            _delete_stack_async,
        )
        from ministack.core.responses import new_uuid

        stack_name = "integration-test-stack"
        stack_id = f"arn:aws:cloudformation:us-east-1:123456789012:stack/{stack_name}/{new_uuid()}"

        template = {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "MySecret": {
                    "Type": "AWS::SecretsManager::Secret",
                    "Properties": {
                        "Name": "integ-secret",
                        "SecretString": '{"user":"admin"}',
                    },
                },
                "MyStream": {
                    "Type": "AWS::Kinesis::Stream",
                    "Properties": {
                        "Name": "integ-stream",
                        "ShardCount": 1,
                    },
                },
                "MyAlarm": {
                    "Type": "AWS::CloudWatch::Alarm",
                    "Properties": {
                        "AlarmName": "integ-alarm",
                        "MetricName": "CPUUtilization",
                        "Namespace": "AWS/EC2",
                        "Statistic": "Average",
                        "Period": 300,
                        "EvaluationPeriods": 1,
                        "Threshold": 80,
                        "ComparisonOperator": "GreaterThanThreshold",
                    },
                },
            },
        }

        # Seed the stack entry (normally done by handlers.py)
        _stacks[stack_name] = {
            "StackName": stack_name,
            "StackId": stack_id,
            "StackStatus": "CREATE_IN_PROGRESS",
            "_resources": {},
        }

        # Patch asyncio.sleep to avoid 1.5s delays in deploy/delete
        async def _no_sleep(_):
            pass

        with patch("asyncio.sleep", _no_sleep):
            # --- Deploy ---
            asyncio.run(
                _deploy_stack_async(stack_name, stack_id, template, {}, False, [])
            )

        stack = _stacks[stack_name]
        assert stack["StackStatus"] == "CREATE_COMPLETE"

        # Verify resources exist in service module stores
        assert "integ-secret" in _secretsmanager._secrets
        assert "integ-stream" in _kinesis._streams
        assert "integ-alarm" in _cloudwatch._alarms

        # Verify provisioned resources are tracked in the stack
        resources = stack["_resources"]
        assert "MySecret" in resources
        assert "MyStream" in resources
        assert "MyAlarm" in resources

        # Verify physical IDs and attributes
        secret_res = resources["MySecret"]
        assert "arn:aws:secretsmanager" in secret_res["PhysicalResourceId"]
        assert "Arn" in secret_res["Attributes"]

        stream_res = resources["MyStream"]
        assert stream_res["PhysicalResourceId"] == "integ-stream"
        assert "Arn" in stream_res["Attributes"]

        alarm_res = resources["MyAlarm"]
        assert alarm_res["PhysicalResourceId"] == "integ-alarm"
        assert "Arn" in alarm_res["Attributes"]

        with patch("asyncio.sleep", _no_sleep):
            # --- Delete ---
            asyncio.run(
                _delete_stack_async(stack_name, stack_id)
            )

        assert _stacks[stack_name]["StackStatus"] == "DELETE_COMPLETE"

        # Verify resources removed from service module stores
        assert "integ-secret" not in _secretsmanager._secrets
        assert "integ-stream" not in _kinesis._streams
        assert "integ-alarm" not in _cloudwatch._alarms
