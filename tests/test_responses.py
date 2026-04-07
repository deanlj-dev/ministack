"""
Unit tests for ministack.core.responses module.

Covers xml_response, json_response, error_response_xml, error_response_json,
now_iso, and iso_to_rfc7231.
"""

import json
import re
import xml.etree.ElementTree as ET

from ministack.core.responses import (
    error_response_json,
    error_response_xml,
    iso_to_rfc7231,
    json_response,
    now_iso,
    xml_response,
)


# ---------------------------------------------------------------------------
# xml_response
# ---------------------------------------------------------------------------

class TestXmlResponse:
    NS = "http://queue.amazonaws.com/doc/2012-11-05/"

    def test_produces_valid_xml(self):
        status, headers, body = xml_response(
            "CreateQueueResponse", self.NS,
            {"QueueUrl": "http://localhost:4566/queue/test"},
        )
        assert status == 200
        assert headers["Content-Type"] == "application/xml"
        root = ET.fromstring(body)
        # Tag includes namespace
        assert root.tag == f"{{{self.NS}}}CreateQueueResponse"

    def test_contains_children_elements(self):
        ns = "http://example.com"
        _, _, body = xml_response("Root", ns, {"Name": "test-queue", "Count": "42"})
        root = ET.fromstring(body)
        assert root.find(f"{{{ns}}}Name").text == "test-queue"
        assert root.find(f"{{{ns}}}Count").text == "42"

    def test_contains_response_metadata(self):
        ns = "http://example.com"
        _, _, body = xml_response("Root", ns, {})
        root = ET.fromstring(body)
        metadata = root.find(f"{{{ns}}}ResponseMetadata")
        assert metadata is not None
        assert metadata.find(f"{{{ns}}}RequestId") is not None

    def test_custom_status_code(self):
        status, _, _ = xml_response("Root", "http://example.com", {}, status=201)
        assert status == 201

    def test_nested_dict(self):
        ns = "http://example.com"
        _, _, body = xml_response("Root", ns, {"Parent": {"Child": "value"}})
        root = ET.fromstring(body)
        assert root.find(f"{{{ns}}}Parent/{{{ns}}}Child").text == "value"

    def test_list_children(self):
        ns = "http://example.com"
        _, _, body = xml_response("Root", ns, {"Item": ["a", "b", "c"]})
        root = ET.fromstring(body)
        items = root.findall(f"{{{ns}}}Item")
        assert [i.text for i in items] == ["a", "b", "c"]


# ---------------------------------------------------------------------------
# json_response
# ---------------------------------------------------------------------------

class TestJsonResponse:
    def test_produces_valid_json(self):
        data = {"QueueUrl": "http://localhost:4566/queue/test", "Count": 5}
        status, headers, body = json_response(data)
        assert status == 200
        assert "json" in headers["Content-Type"]
        parsed = json.loads(body)
        assert parsed == data

    def test_custom_status_code(self):
        status, _, _ = json_response({"ok": True}, status=201)
        assert status == 201

    def test_unicode_content(self):
        data = {"message": "héllo wörld"}
        _, _, body = json_response(data)
        parsed = json.loads(body)
        assert parsed["message"] == data["message"]


# ---------------------------------------------------------------------------
# error_response_xml
# ---------------------------------------------------------------------------

class TestErrorResponseXml:
    NS = "http://s3.amazonaws.com/doc/2006-03-01/"

    def test_contains_code_and_message(self):
        status, headers, body = error_response_xml("InvalidParameterValue", "Bad param", 400)
        assert status == 400
        root = ET.fromstring(body)
        error = root.find(f"{{{self.NS}}}Error")
        assert error.find(f"{{{self.NS}}}Code").text == "InvalidParameterValue"
        assert error.find(f"{{{self.NS}}}Message").text == "Bad param"

    def test_sender_type_for_4xx(self):
        _, _, body = error_response_xml("NotFound", "Not found", 404)
        root = ET.fromstring(body)
        assert root.find(f"{{{self.NS}}}Error/{{{self.NS}}}Type").text == "Sender"

    def test_receiver_type_for_5xx(self):
        _, _, body = error_response_xml("InternalError", "Oops", 500)
        root = ET.fromstring(body)
        assert root.find(f"{{{self.NS}}}Error/{{{self.NS}}}Type").text == "Receiver"

    def test_has_request_id(self):
        _, _, body = error_response_xml("Code", "Msg", 400)
        root = ET.fromstring(body)
        assert root.find(f"{{{self.NS}}}RequestId") is not None


# ---------------------------------------------------------------------------
# error_response_json
# ---------------------------------------------------------------------------

class TestErrorResponseJson:
    def test_contains_type_and_message(self):
        status, headers, body = error_response_json("ResourceNotFoundException", "Not found")
        assert status == 400
        parsed = json.loads(body)
        assert parsed["__type"] == "ResourceNotFoundException"
        assert parsed["message"] == "Not found"

    def test_custom_status_code(self):
        status, _, _ = error_response_json("Throttling", "Slow down", status=429)
        assert status == 429


# ---------------------------------------------------------------------------
# now_iso
# ---------------------------------------------------------------------------

class TestNowIso:
    def test_iso_format_with_milliseconds(self):
        result = now_iso()
        pattern = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$"
        assert re.match(pattern, result), f"'{result}' doesn't match ISO 8601 with ms"


# ---------------------------------------------------------------------------
# iso_to_rfc7231
# ---------------------------------------------------------------------------

class TestIsoToRfc7231:
    def test_converts_iso_to_rfc7231(self):
        result = iso_to_rfc7231("2025-01-15T10:30:00.000Z")
        assert result == "Wed, 15 Jan 2025 10:30:00 GMT"

    def test_rfc7231_format_pattern(self):
        result = iso_to_rfc7231("2024-06-01T00:00:00.000Z")
        pattern = r"^[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$"
        assert re.match(pattern, result), f"'{result}' doesn't match RFC 7231"

    def test_invalid_input_returns_original(self):
        assert iso_to_rfc7231("not-a-date") == "not-a-date"
