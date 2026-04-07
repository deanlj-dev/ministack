"""
Property-based tests for ministack.core.responses module.

Properties:
  4. JSON Response Round-Trip
  5. XML Response Well-Formedness and Element Containment
  6. Error Response Containment
  7. ISO-to-RFC7231 Format Conversion
"""

import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from hypothesis import given, settings, strategies as st

from ministack.core.responses import (
    error_response_json,
    error_response_xml,
    iso_to_rfc7231,
    json_response,
    xml_response,
)


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

# JSON-serializable dicts with simple values
SIMPLE_DICT = st.dictionaries(
    keys=st.from_regex(r"[A-Za-z][A-Za-z0-9]{0,19}", fullmatch=True),
    values=st.one_of(
        st.text(min_size=0, max_size=50),
        st.integers(min_value=-1_000_000, max_value=1_000_000),
        st.floats(allow_nan=False, allow_infinity=False),
        st.booleans(),
        st.none(),
    ),
    min_size=0,
    max_size=10,
)

# XML-safe tag names (letters only, no digits at start)
XML_TAG = st.from_regex(r"[A-Za-z][A-Za-z0-9]{0,19}", fullmatch=True)

# XML-safe string values (no control chars, no bare & or <)
XML_SAFE_VALUE = st.from_regex(r"[A-Za-z0-9 ]{0,30}", fullmatch=True)

# Children dict for xml_response (string values only for simplicity)
XML_CHILDREN = st.dictionaries(
    keys=XML_TAG,
    values=XML_SAFE_VALUE,
    min_size=0,
    max_size=8,
)

# Error codes and messages
ERROR_CODE = st.from_regex(r"[A-Za-z][A-Za-z0-9]{2,30}", fullmatch=True)
ERROR_MESSAGE = st.from_regex(r"[A-Za-z0-9 .,!?]{1,60}", fullmatch=True)

# ISO 8601 datetimes
ISO_DATETIMES = st.datetimes(
    min_value=datetime(2000, 1, 1),
    max_value=datetime(2099, 12, 31),
    timezones=st.just(timezone.utc),
)

RFC7231_PATTERN = re.compile(r"^[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$")


# ---------------------------------------------------------------------------
# Property 4: JSON Response Round-Trip
# Feature: testing-coverage-gaps, Property 4: JSON Response Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, deadline=None)
@given(data=SIMPLE_DICT)
# Feature: testing-coverage-gaps, Property 4: JSON Response Round-Trip
def test_json_response_round_trip(data):
    """For any JSON-serializable dict, json_response → parse body → equals input."""
    # **Validates: Requirements 2.2, 2.5**
    status, headers, body = json_response(data)
    parsed = json.loads(body)
    assert parsed == data


# ---------------------------------------------------------------------------
# Property 5: XML Response Well-Formedness and Element Containment
# Feature: testing-coverage-gaps, Property 5: XML Response Well-Formedness and Element Containment
# ---------------------------------------------------------------------------

@settings(max_examples=100, deadline=None)
@given(root_tag=XML_TAG, children=XML_CHILDREN)
# Feature: testing-coverage-gaps, Property 5: XML Response Well-Formedness and Element Containment
def test_xml_response_well_formedness(root_tag, children):
    """For any root tag and children dict, xml_response output is parseable XML containing the children keys."""
    # **Validates: Requirements 2.1, 2.6**
    ns = "http://test.example.com"
    status, headers, body = xml_response(root_tag, ns, children)
    # Must be parseable
    root = ET.fromstring(body)
    # All children keys must appear as elements
    for key in children:
        elem = root.find(f"{{{ns}}}{key}")
        assert elem is not None, f"Missing element '{key}' in XML output"


# ---------------------------------------------------------------------------
# Property 6: Error Response Containment
# Feature: testing-coverage-gaps, Property 6: Error Response Containment
# ---------------------------------------------------------------------------

@settings(max_examples=100, deadline=None)
@given(code=ERROR_CODE, message=ERROR_MESSAGE)
# Feature: testing-coverage-gaps, Property 6: Error Response Containment
def test_error_response_containment(code, message):
    """For any error code and message, error responses contain the code and message."""
    # **Validates: Requirements 2.3, 2.4**
    # JSON error
    _, _, json_body = error_response_json(code, message)
    parsed = json.loads(json_body)
    assert parsed["__type"] == code
    assert parsed["message"] == message

    # XML error
    _, _, xml_body = error_response_xml(code, message, 400)
    root = ET.fromstring(xml_body)
    ns = "http://s3.amazonaws.com/doc/2006-03-01/"
    error_elem = root.find(f"{{{ns}}}Error")
    assert error_elem.find(f"{{{ns}}}Code").text == code
    assert error_elem.find(f"{{{ns}}}Message").text == message


# ---------------------------------------------------------------------------
# Property 7: ISO-to-RFC7231 Format Conversion
# Feature: testing-coverage-gaps, Property 7: ISO-to-RFC7231 Format Conversion
# ---------------------------------------------------------------------------

@settings(max_examples=100, deadline=None)
@given(dt=ISO_DATETIMES)
# Feature: testing-coverage-gaps, Property 7: ISO-to-RFC7231 Format Conversion
def test_iso_to_rfc7231_format(dt):
    """For any valid ISO 8601 datetime, iso_to_rfc7231 produces a string matching RFC 7231 pattern."""
    # **Validates: Requirements 2.8**
    iso_str = dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    result = iso_to_rfc7231(iso_str)
    assert RFC7231_PATTERN.match(result), f"'{result}' doesn't match RFC 7231 for input '{iso_str}'"
