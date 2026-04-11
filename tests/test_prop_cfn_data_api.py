"""
Property-based round-trip tests for CloudFormation data & API service provisioners.

These tests use Hypothesis to verify field-level correctness of MiniStack's
data and API service provisioners (WAFv2, Glue, Athena, API Gateway V2, Firehose).
Each test generates valid inputs, calls the provisioner's create function via
_provision_resource, reads back from the service module's in-memory state dict,
and asserts consistency.

Feature: cfn-provisioner-tests-data-api
"""

from hypothesis import given, settings, strategies as st, HealthCheck

from ministack.services.cloudformation.provisioners import (
    _provision_resource,
    _delete_resource,
)
from ministack.core.account_context import account_context

import ministack.services.glue as _glue
import ministack.services.athena as _athena
import ministack.services.apigateway as _apigateway
import ministack.services.firehose as _firehose
import ministack.services.waf as _waf


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

SAFE_NAME = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,15}", fullmatch=True)
STACK_NAME = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,10}", fullmatch=True)
LOGICAL_ID = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,10}", fullmatch=True)
GLUE_TRIGGER_TYPE = st.sampled_from(["ON_DEMAND", "SCHEDULED", "CONDITIONAL"])
APIGW_PROTOCOL = st.sampled_from(["HTTP", "WEBSOCKET"])
APIGW_INTEGRATION_TYPE = st.sampled_from(["AWS_PROXY", "HTTP_PROXY", "MOCK"])
WAF_DEFAULT_ACTION = st.sampled_from([{"Allow": {}}, {"Block": {}}])
QUERY_STRING = st.from_regex(r"SELECT [a-z]{1,10} FROM [a-z]{1,10}", fullmatch=True)
ROUTE_KEY = st.one_of(
    st.builds(
        lambda method, path: f"{method} /{path}",
        st.sampled_from(["GET", "POST", "PUT", "DELETE", "PATCH"]),
        st.from_regex(r"[a-z]{1,10}", fullmatch=True),
    ),
    st.just("$default"),
)


# ---------------------------------------------------------------------------
# Reset helper
# ---------------------------------------------------------------------------

_ALL_RESET_FNS = [
    _glue.reset, _athena.reset, _apigateway.reset, _firehose.reset, _waf.reset,
]


def _reset_all():
    """Reset all 5 data & API service modules."""
    for fn in _ALL_RESET_FNS:
        try:
            fn()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# WAFv2 tests
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
    default_action=WAF_DEFAULT_ACTION,
)
def test_wafv2_webacl_round_trip(stack_name, logical_id, name, default_action):
    """Feature: cfn-provisioner-tests-data-api, Property 1: WAFv2 WebACL Round-Trip
    For any valid WebACL name and default action (Allow/Block), creating a WAFv2
    WebACL via the provisioner and reading it back from _waf._web_acls should yield
    a record with matching Name, DefaultAction, and Rules.
    Validates: Requirements 1.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        rules = []
        physical_id, attrs = _provision_resource(
            "AWS::WAFv2::WebACL", logical_id,
            {"Name": name, "DefaultAction": default_action, "Rules": rules, "Scope": "REGIONAL"},
            stack_name,
        )
        uid = attrs["Id"]
        stored = _waf._web_acls.get(uid)
        assert stored is not None, f"WebACL {uid!r} not found in _waf._web_acls"
        assert stored["Name"] == name
        assert stored["DefaultAction"] == default_action
        assert stored["Rules"] == rules
    finally:
        _reset_all()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Glue tests
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
)
def test_glue_database_round_trip(stack_name, logical_id, name):
    """Feature: cfn-provisioner-tests-data-api, Property 2: Glue Database Round-Trip
    For any valid database name, creating a Glue database via the provisioner and
    reading it back from _glue._databases should yield a record with a matching Name.
    Validates: Requirements 2.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Glue::Database", logical_id,
            {"DatabaseInput": {"Name": name}},
            stack_name,
        )
        stored = _glue._databases.get(name)
        assert stored is not None, f"Database {name!r} not found in _glue._databases"
        assert stored["Name"] == name
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    table_name=SAFE_NAME,
    db_name=SAFE_NAME,
)
def test_glue_table_round_trip(stack_name, logical_id, table_name, db_name):
    """Feature: cfn-provisioner-tests-data-api, Property 3: Glue Table Round-Trip
    For any valid table name and parent database, creating a Glue table via the
    provisioner and reading it back from _glue._tables should yield a record with
    matching Name and DatabaseName.
    Validates: Requirements 3.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Create parent database first
        _provision_resource(
            "AWS::Glue::Database", "ParentDB",
            {"DatabaseInput": {"Name": db_name}},
            stack_name,
        )
        # Create table under that database
        physical_id, attrs = _provision_resource(
            "AWS::Glue::Table", logical_id,
            {"DatabaseName": db_name, "TableInput": {"Name": table_name}},
            stack_name,
        )
        key = f"{db_name}/{table_name}"
        stored = _glue._tables.get(key)
        assert stored is not None, f"Table {key!r} not found in _glue._tables"
        assert stored["Name"] == table_name
        assert stored["DatabaseName"] == db_name
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
)
def test_glue_crawler_round_trip(stack_name, logical_id, name):
    """Feature: cfn-provisioner-tests-data-api, Property 4: Glue Crawler Round-Trip
    For any valid crawler name, creating a Glue crawler via the provisioner and
    reading it back from _glue._crawlers should yield a record with a matching Name.
    Validates: Requirements 4.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Glue::Crawler", logical_id,
            {"Name": name},
            stack_name,
        )
        stored = _glue._crawlers.get(name)
        assert stored is not None, f"Crawler {name!r} not found in _glue._crawlers"
        assert stored["Name"] == name
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
    role=SAFE_NAME,
)
def test_glue_job_round_trip(stack_name, logical_id, name, role):
    """Feature: cfn-provisioner-tests-data-api, Property 5: Glue Job Round-Trip
    For any valid job name and role, creating a Glue job via the provisioner and
    reading it back from _glue._jobs should yield a record with matching Name and Role.
    Validates: Requirements 5.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Glue::Job", logical_id,
            {"Name": name, "Role": role},
            stack_name,
        )
        stored = _glue._jobs.get(name)
        assert stored is not None, f"Job {name!r} not found in _glue._jobs"
        assert stored["Name"] == name
        assert stored["Role"] == role
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
)
def test_glue_connection_round_trip(stack_name, logical_id, name):
    """Feature: cfn-provisioner-tests-data-api, Property 6: Glue Connection Round-Trip
    For any valid connection name, creating a Glue connection via the provisioner and
    reading it back from _glue._connections should yield a record with a matching Name.
    Validates: Requirements 6.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Glue::Connection", logical_id,
            {"ConnectionInput": {"Name": name}},
            stack_name,
        )
        stored = _glue._connections.get(name)
        assert stored is not None, f"Connection {name!r} not found in _glue._connections"
        assert stored["Name"] == name
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
    trigger_type=GLUE_TRIGGER_TYPE,
)
def test_glue_trigger_round_trip(stack_name, logical_id, name, trigger_type):
    """Feature: cfn-provisioner-tests-data-api, Property 7: Glue Trigger Round-Trip
    For any valid trigger name and type (ON_DEMAND, SCHEDULED, CONDITIONAL), creating
    a Glue trigger via the provisioner and reading it back from _glue._triggers should
    yield a record with matching Name and Type.
    Validates: Requirements 7.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Glue::Trigger", logical_id,
            {"Name": name, "Type": trigger_type},
            stack_name,
        )
        stored = _glue._triggers.get(name)
        assert stored is not None, f"Trigger {name!r} not found in _glue._triggers"
        assert stored["Name"] == name
        assert stored["Type"] == trigger_type
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
)
def test_glue_workflow_round_trip(stack_name, logical_id, name):
    """Feature: cfn-provisioner-tests-data-api, Property 8: Glue Workflow Round-Trip
    For any valid workflow name, creating a Glue workflow via the provisioner and
    reading it back from _glue._workflows should yield a record with a matching Name.
    Validates: Requirements 8.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Glue::Workflow", logical_id,
            {"Name": name},
            stack_name,
        )
        stored = _glue._workflows.get(name)
        assert stored is not None, f"Workflow {name!r} not found in _glue._workflows"
        assert stored["Name"] == name
    finally:
        _reset_all()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# Athena tests
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
)
def test_athena_workgroup_round_trip(stack_name, logical_id, name):
    """Feature: cfn-provisioner-tests-data-api, Property 9: Athena WorkGroup Round-Trip
    For any valid workgroup name, creating an Athena workgroup via the provisioner and
    reading it back from _athena._workgroups should yield a record with a matching Name
    and State equal to "ENABLED".
    Validates: Requirements 9.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Athena::WorkGroup", logical_id,
            {"Name": name},
            stack_name,
        )
        stored = _athena._workgroups.get(name)
        assert stored is not None, f"WorkGroup {name!r} not found in _athena._workgroups"
        assert stored["Name"] == name
        assert stored["State"] == "ENABLED"
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
    database=SAFE_NAME,
    query_string=QUERY_STRING,
)
def test_athena_named_query_round_trip(stack_name, logical_id, name, database, query_string):
    """Feature: cfn-provisioner-tests-data-api, Property 10: Athena NamedQuery Round-Trip
    For any valid named query inputs (name, database, query string), creating an Athena
    named query via the provisioner and reading it back from _athena._named_queries
    should yield a record with matching Name, Database, and QueryString.
    Validates: Requirements 10.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::Athena::NamedQuery", logical_id,
            {"Name": name, "Database": database, "QueryString": query_string},
            stack_name,
        )
        query_id = attrs["NamedQueryId"]
        stored = _athena._named_queries.get(query_id)
        assert stored is not None, f"NamedQuery {query_id!r} not found in _athena._named_queries"
        assert stored["Name"] == name
        assert stored["Database"] == database
        assert stored["QueryString"] == query_string
    finally:
        _reset_all()
        account_context.reset(token)


# ---------------------------------------------------------------------------
# API Gateway V2 tests
# ---------------------------------------------------------------------------


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
    protocol_type=APIGW_PROTOCOL,
)
def test_apigw_api_round_trip(stack_name, logical_id, name, protocol_type):
    """Feature: cfn-provisioner-tests-data-api, Property 11: API Gateway V2 Api Round-Trip
    For any valid API name and protocol type (HTTP/WEBSOCKET), creating an API Gateway
    V2 API via the provisioner and reading it back from _apigateway._apis should yield
    a record with matching name and protocolType.
    Validates: Requirements 11.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Api", logical_id,
            {"Name": name, "ProtocolType": protocol_type},
            stack_name,
        )
        api_id = attrs["ApiId"]
        stored = _apigateway._apis.get(api_id)
        assert stored is not None, f"Api {api_id!r} not found in _apigateway._apis"
        assert stored["name"] == name
        assert stored["protocolType"] == protocol_type
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    route_key=ROUTE_KEY,
)
def test_apigw_route_round_trip(stack_name, logical_id, route_key):
    """Feature: cfn-provisioner-tests-data-api, Property 12: API Gateway V2 Route Round-Trip
    For any valid route key and parent API, creating an API Gateway V2 route via the
    provisioner and reading it back from _apigateway._routes[api_id] should yield a
    record with a matching routeKey.
    Validates: Requirements 12.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Create parent Api first
        _, api_attrs = _provision_resource(
            "AWS::ApiGatewayV2::Api", "ParentApi",
            {"Name": "parentapi", "ProtocolType": "HTTP"},
            stack_name,
        )
        api_id = api_attrs["ApiId"]
        physical_id, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Route", logical_id,
            {"ApiId": api_id, "RouteKey": route_key},
            stack_name,
        )
        stored = _apigateway._routes.get(api_id, {}).get(physical_id)
        assert stored is not None, f"Route {physical_id!r} not found in _apigateway._routes[{api_id!r}]"
        assert stored["routeKey"] == route_key
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    integration_type=APIGW_INTEGRATION_TYPE,
)
def test_apigw_integration_round_trip(stack_name, logical_id, integration_type):
    """Feature: cfn-provisioner-tests-data-api, Property 13: API Gateway V2 Integration Round-Trip
    For any valid integration type and parent API, creating an API Gateway V2 integration
    via the provisioner and reading it back from _apigateway._integrations[api_id] should
    yield a record with a matching integrationType.
    Validates: Requirements 13.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Create parent Api first
        _, api_attrs = _provision_resource(
            "AWS::ApiGatewayV2::Api", "ParentApi",
            {"Name": "parentapi", "ProtocolType": "HTTP"},
            stack_name,
        )
        api_id = api_attrs["ApiId"]
        physical_id, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Integration", logical_id,
            {"ApiId": api_id, "IntegrationType": integration_type},
            stack_name,
        )
        stored = _apigateway._integrations.get(api_id, {}).get(physical_id)
        assert stored is not None, f"Integration {physical_id!r} not found in _apigateway._integrations[{api_id!r}]"
        assert stored["integrationType"] == integration_type
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    stage_name=SAFE_NAME,
)
def test_apigw_stage_round_trip(stack_name, logical_id, stage_name):
    """Feature: cfn-provisioner-tests-data-api, Property 14: API Gateway V2 Stage Round-Trip
    For any valid stage name and parent API, creating an API Gateway V2 stage via the
    provisioner and reading it back from _apigateway._stages[api_id] should yield a
    record with a matching stageName.
    Validates: Requirements 14.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Create parent Api first
        _, api_attrs = _provision_resource(
            "AWS::ApiGatewayV2::Api", "ParentApi",
            {"Name": "parentapi", "ProtocolType": "HTTP"},
            stack_name,
        )
        api_id = api_attrs["ApiId"]
        physical_id, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Stage", logical_id,
            {"ApiId": api_id, "StageName": stage_name},
            stack_name,
        )
        stored = _apigateway._stages.get(api_id, {}).get(physical_id)
        assert stored is not None, f"Stage {physical_id!r} not found in _apigateway._stages[{api_id!r}]"
        assert stored["stageName"] == stage_name
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
)
def test_apigw_deployment_round_trip(stack_name, logical_id):
    """Feature: cfn-provisioner-tests-data-api, Property 15: API Gateway V2 Deployment Round-Trip
    For any parent API, creating an API Gateway V2 deployment via the provisioner and
    reading it back from _apigateway._deployments[api_id] should yield a record with
    a matching deploymentId.
    Validates: Requirements 15.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Create parent Api first
        _, api_attrs = _provision_resource(
            "AWS::ApiGatewayV2::Api", "ParentApi",
            {"Name": "parentapi", "ProtocolType": "HTTP"},
            stack_name,
        )
        api_id = api_attrs["ApiId"]
        physical_id, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Deployment", logical_id,
            {"ApiId": api_id},
            stack_name,
        )
        stored = _apigateway._deployments.get(api_id, {}).get(physical_id)
        assert stored is not None, f"Deployment {physical_id!r} not found in _apigateway._deployments[{api_id!r}]"
        assert stored["deploymentId"] == physical_id
    finally:
        _reset_all()
        account_context.reset(token)


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
)
def test_apigw_authorizer_round_trip(stack_name, logical_id, name):
    """Feature: cfn-provisioner-tests-data-api, Property 16: API Gateway V2 Authorizer Round-Trip
    For any valid authorizer name and parent API, creating an API Gateway V2 authorizer
    via the provisioner and reading it back from _apigateway._authorizers[api_id] should
    yield a record with a matching name.
    Validates: Requirements 16.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        # Create parent Api first
        _, api_attrs = _provision_resource(
            "AWS::ApiGatewayV2::Api", "ParentApi",
            {"Name": "parentapi", "ProtocolType": "HTTP"},
            stack_name,
        )
        api_id = api_attrs["ApiId"]
        physical_id, attrs = _provision_resource(
            "AWS::ApiGatewayV2::Authorizer", logical_id,
            {"ApiId": api_id, "Name": name},
            stack_name,
        )
        stored = _apigateway._authorizers.get(api_id, {}).get(physical_id)
        assert stored is not None, f"Authorizer {physical_id!r} not found in _apigateway._authorizers[{api_id!r}]"
        assert stored["name"] == name
    finally:
        _reset_all()
        account_context.reset(token)


# ── Firehose ──────────────────────────────────────────────────────────────────


@settings(max_examples=100, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    stack_name=STACK_NAME,
    logical_id=LOGICAL_ID,
    name=SAFE_NAME,
)
def test_firehose_delivery_stream_round_trip(stack_name, logical_id, name):
    """Feature: cfn-provisioner-tests-data-api, Property 17: Firehose DeliveryStream Round-Trip
    For any valid delivery stream name, creating a Kinesis Firehose delivery stream
    via the provisioner and reading it back from _firehose._streams should yield a
    record with a matching name and an ARN containing the stream name.
    Validates: Requirements 17.1
    """
    token = account_context.set("123456789012")
    try:
        _reset_all()
        physical_id, attrs = _provision_resource(
            "AWS::KinesisFirehose::DeliveryStream", logical_id,
            {"DeliveryStreamName": name},
            stack_name,
        )
        stored = _firehose._streams.get(name)
        assert stored is not None, f"DeliveryStream {name!r} not found in _firehose._streams"
        assert stored["name"] == name
        assert name in stored["arn"], f"Stream name {name!r} not found in ARN {stored['arn']!r}"
        assert name in attrs["Arn"], f"Stream name {name!r} not found in returned Arn attr {attrs['Arn']!r}"
    finally:
        _reset_all()
        account_context.reset(token)
