"""
Property-based tests for ministack.core.persistence module.

Property 8: Persistence Save/Load Round-Trip
"""

import tempfile

from hypothesis import given, settings, strategies as st

import ministack.core.persistence as persistence


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------

SIMPLE_DICT = st.dictionaries(
    keys=st.from_regex(r"[A-Za-z][A-Za-z0-9_]{0,19}", fullmatch=True),
    values=st.one_of(
        st.text(min_size=0, max_size=50),
        st.integers(min_value=-1_000_000, max_value=1_000_000),
        st.floats(allow_nan=False, allow_infinity=False),
        st.booleans(),
        st.none(),
        st.lists(st.integers(min_value=-100, max_value=100), max_size=5),
    ),
    min_size=0,
    max_size=10,
)


# ---------------------------------------------------------------------------
# Property 8: Persistence Save/Load Round-Trip
# Feature: testing-coverage-gaps, Property 8: Persistence Save/Load Round-Trip
# ---------------------------------------------------------------------------

@settings(max_examples=100, deadline=None)
@given(data=SIMPLE_DICT)
# Feature: testing-coverage-gaps, Property 8: Persistence Save/Load Round-Trip
def test_persistence_round_trip(data):
    """For any JSON-serializable dict, save_state then load_state returns an equal dict."""
    # **Validates: Requirements 3.2, 3.3**
    with tempfile.TemporaryDirectory() as tmpdir:
        orig_dir, orig_flag = persistence.STATE_DIR, persistence.PERSIST_STATE
        persistence.STATE_DIR = tmpdir
        persistence.PERSIST_STATE = True
        try:
            persistence.save_state("prop_test", data)
            loaded = persistence.load_state("prop_test")
            assert loaded == data, f"Round-trip failed: saved {data!r}, loaded {loaded!r}"
        finally:
            persistence.STATE_DIR = orig_dir
            persistence.PERSIST_STATE = orig_flag
