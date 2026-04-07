"""
Unit tests for ministack.core.router.detect_service.

Covers all 34 registered services with known headers/targets,
fallback to "s3", credential scope detection, and Action-based detection.
"""

import pytest

from ministack.core.router import detect_service, SERVICE_PATTERNS


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _detect(*, method="GET", path="/", headers=None, query_params=None):
    return detect_service(method, path, headers or {}, query_params or {})


def _with_target(target):
    return {"x-amz-target": target}


def _with_auth_scope(service_scope, region="us-east-1"):
    return {
        "authorization": (
            f"AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20250101/{region}/{service_scope}/aws4_request, "
            "SignedHeaders=host;x-amz-date, Signature=abcdef1234567890"
        )
    }


def _with_action(action):
    return {"Action": action}


# ---------------------------------------------------------------------------
# X-Amz-Target based detection (JSON services)
# ---------------------------------------------------------------------------

class TestTargetPrefixDetection:
    """Each service with target_prefixes in SERVICE_PATTERNS is detected correctly."""

    @pytest.mark.parametrize("target,expected", [
        ("DynamoDB_20120810.PutItem", "dynamodb"),
        ("DynamoDB_20120810.GetItem", "dynamodb"),
        ("AmazonSQS.SendMessage", "sqs"),
        ("AmazonSNS.Publish", "sns"),
        ("secretsmanager.GetSecretValue", "secretsmanager"),
        ("Logs_20140328.PutLogEvents", "logs"),
        ("AmazonSSM.GetParameter", "ssm"),
        ("AmazonEventBridge.PutRule", "events"),
        ("AWSEvents.PutEvents", "events"),
        ("Kinesis_20131202.PutRecord", "kinesis"),
        ("AWSStepFunctions.StartExecution", "states"),
        ("AmazonEC2ContainerServiceV20141113.RunTask", "ecs"),
        ("AWSGlue.GetDatabase", "glue"),
        ("AmazonAthena.StartQueryExecution", "athena"),
        ("Firehose_20150804.PutRecord", "firehose"),
        ("AWSCognitoIdentityProviderService.InitiateAuth", "cognito-idp"),
        ("AWSCognitoIdentityService.GetId", "cognito-identity"),
        ("ElasticMapReduce.RunJobFlow", "elasticmapreduce"),
        ("AmazonEC2ContainerRegistry_V20150921.DescribeRepositories", "ecr"),
        ("CertificateManager.RequestCertificate", "acm"),
        ("AWSWAF_20190729.ListWebACLs", "wafv2"),
        ("TrentService.Encrypt", "kms"),
        ("GraniteServiceVersion20100801.PutMetricData", "monitoring"),
        ("AWSSecurityTokenService.GetCallerIdentity", "sts"),
    ])
    def test_target_prefix(self, target, expected):
        assert _detect(headers=_with_target(target)) == expected


# ---------------------------------------------------------------------------
# Credential scope detection (Authorization header)
# ---------------------------------------------------------------------------

class TestCredentialScopeDetection:
    """Services detected via credential scope in the Authorization header."""

    @pytest.mark.parametrize("scope,expected", [
        ("s3", "s3"),
        ("sqs", "sqs"),
        ("sns", "sns"),
        ("dynamodb", "dynamodb"),
        ("lambda", "lambda"),
        ("iam", "iam"),
        ("sts", "sts"),
        ("secretsmanager", "secretsmanager"),
        ("monitoring", "monitoring"),
        ("logs", "logs"),
        ("ssm", "ssm"),
        ("events", "events"),
        ("kinesis", "kinesis"),
        ("ses", "ses"),
        ("states", "states"),
        ("ecs", "ecs"),
        ("rds", "rds"),
        ("elasticache", "elasticache"),
        ("glue", "glue"),
        ("athena", "athena"),
        ("execute-api", "apigateway"),
        ("route53", "route53"),
        ("cognito-idp", "cognito-idp"),
        ("cognito-identity", "cognito-identity"),
        ("ec2", "ec2"),
        ("elasticmapreduce", "elasticmapreduce"),
        ("elasticloadbalancing", "elasticloadbalancing"),
        ("elasticfilesystem", "elasticfilesystem"),
        ("ecr", "ecr"),
        ("acm", "acm"),
        ("wafv2", "wafv2"),
        ("cloudformation", "cloudformation"),
        ("kms", "kms"),
        ("kinesis-firehose", "firehose"),
    ])
    def test_credential_scope(self, scope, expected):
        assert _detect(headers=_with_auth_scope(scope)) == expected


# ---------------------------------------------------------------------------
# Action-based query parameter detection
# ---------------------------------------------------------------------------

class TestActionBasedDetection:
    """Services detected via the Action query parameter."""

    @pytest.mark.parametrize("action,expected", [
        # SQS
        ("SendMessage", "sqs"),
        ("CreateQueue", "sqs"),
        ("ReceiveMessage", "sqs"),
        # SNS
        ("Publish", "sns"),
        ("CreateTopic", "sns"),
        ("Subscribe", "sns"),
        # IAM
        ("CreateRole", "iam"),
        ("ListPolicies", "iam"),
        ("AttachRolePolicy", "iam"),
        # STS
        ("GetCallerIdentity", "sts"),
        ("AssumeRole", "sts"),
        # CloudWatch
        ("PutMetricData", "monitoring"),
        ("DescribeAlarms", "monitoring"),
        # SES
        ("SendEmail", "ses"),
        ("ListIdentities", "ses"),
        # RDS
        ("CreateDBInstance", "rds"),
        ("DescribeDBInstances", "rds"),
        # ElastiCache
        ("CreateCacheCluster", "elasticache"),
        ("DescribeCacheClusters", "elasticache"),
        # EC2
        ("RunInstances", "ec2"),
        ("DescribeInstances", "ec2"),
        ("CreateSecurityGroup", "ec2"),
        ("DescribeVpcs", "ec2"),
        # ELBv2
        ("CreateLoadBalancer", "elasticloadbalancing"),
        ("CreateTargetGroup", "elasticloadbalancing"),
        # CloudFormation
        ("CreateStack", "cloudformation"),
        ("DescribeStacks", "cloudformation"),
    ])
    def test_action_detection(self, action, expected):
        assert _detect(query_params=_with_action(action)) == expected

    def test_action_as_list(self):
        """Action param can be a list (as from query string parsing)."""
        assert _detect(query_params={"Action": ["SendMessage"]}) == "sqs"


# ---------------------------------------------------------------------------
# Path-based detection
# ---------------------------------------------------------------------------

class TestPathBasedDetection:
    """Services detected via URL path patterns."""

    @pytest.mark.parametrize("path,expected", [
        ("/2013-04-01/hostedzone", "route53"),
        ("/2013-04-01/healthcheck", "route53"),
        ("/v2/apis", "apigateway"),
        ("/v2/apis/abc123/routes", "apigateway"),
        ("/restapis", "apigateway"),
        ("/apikeys", "apigateway"),
        ("/usageplans", "apigateway"),
        ("/domainnames", "apigateway"),
        ("/2015-03-31/functions", "lambda"),
        ("/2015-03-31/functions/my-func/invocations", "lambda"),
        ("/oauth2/token", "cognito-idp"),
        ("/clusters", "ecs"),
        ("/taskdefinitions", "ecs"),
        ("/tasks", "ecs"),
        ("/services", "ecs"),
        ("/stoptask", "ecs"),
    ])
    def test_path_detection(self, path, expected):
        assert _detect(path=path) == expected


# ---------------------------------------------------------------------------
# Host-based detection
# ---------------------------------------------------------------------------

class TestHostBasedDetection:
    """Services detected via the Host header."""

    @pytest.mark.parametrize("host,expected", [
        ("sqs.us-east-1.amazonaws.com", "sqs"),
        ("sns.us-east-1.amazonaws.com", "sns"),
        ("dynamodb.us-east-1.amazonaws.com", "dynamodb"),
        ("lambda.us-east-1.amazonaws.com", "lambda"),
        ("iam.amazonaws.com", "iam"),
        ("sts.amazonaws.com", "sts"),
        ("secretsmanager.us-east-1.amazonaws.com", "secretsmanager"),
        ("monitoring.us-east-1.amazonaws.com", "monitoring"),
        ("logs.us-east-1.amazonaws.com", "logs"),
        ("ssm.us-east-1.amazonaws.com", "ssm"),
        ("events.us-east-1.amazonaws.com", "events"),
        ("kinesis.us-east-1.amazonaws.com", "kinesis"),
        ("email.us-east-1.amazonaws.com", "ses"),
        ("states.us-east-1.amazonaws.com", "states"),
        ("ecs.us-east-1.amazonaws.com", "ecs"),
        ("rds.us-east-1.amazonaws.com", "rds"),
        ("elasticache.us-east-1.amazonaws.com", "elasticache"),
        ("glue.us-east-1.amazonaws.com", "glue"),
        ("athena.us-east-1.amazonaws.com", "athena"),
        ("firehose.us-east-1.amazonaws.com", "firehose"),
        ("apigateway.us-east-1.amazonaws.com", "apigateway"),
        ("route53.amazonaws.com", "route53"),
        ("cognito-idp.us-east-1.amazonaws.com", "cognito-idp"),
        ("cognito-identity.us-east-1.amazonaws.com", "cognito-identity"),
        ("ec2.us-east-1.amazonaws.com", "ec2"),
        ("elasticmapreduce.us-east-1.amazonaws.com", "elasticmapreduce"),
        ("elasticloadbalancing.us-east-1.amazonaws.com", "elasticloadbalancing"),
        ("elasticfilesystem.us-east-1.amazonaws.com", "elasticfilesystem"),
        ("api.ecr.us-east-1.amazonaws.com", "ecr"),
        ("acm.us-east-1.amazonaws.com", "acm"),
        ("wafv2.us-east-1.amazonaws.com", "wafv2"),
        ("cloudformation.us-east-1.amazonaws.com", "cloudformation"),
        ("kms.us-east-1.amazonaws.com", "kms"),
        ("s3.us-east-1.amazonaws.com", "s3"),
        ("mybucket.s3.us-east-1.amazonaws.com", "s3"),
    ])
    def test_host_detection(self, host, expected):
        assert _detect(headers={"host": host}) == expected


# ---------------------------------------------------------------------------
# Fallback behavior
# ---------------------------------------------------------------------------

class TestFallbackBehavior:
    """When no service indicators match, detect_service returns 's3'."""

    def test_empty_inputs(self):
        assert _detect() == "s3"

    def test_unknown_host(self):
        assert _detect(headers={"host": "unknown.example.com"}) == "s3"

    def test_unknown_target(self):
        assert _detect(headers={"x-amz-target": "UnknownService.DoSomething"}) == "s3"

    def test_unknown_action(self):
        assert _detect(query_params={"Action": "NonExistentAction"}) == "s3"

    def test_empty_headers(self):
        assert _detect(headers={}) == "s3"

    def test_empty_strings(self):
        assert _detect(method="", path="", headers={}, query_params={}) == "s3"
