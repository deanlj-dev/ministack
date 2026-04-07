"""
Unit tests for ministack.core.persistence module.

Covers save_state, load_state, PERSIST_STATE toggle, missing files,
and corrupted JSON handling.
"""

import json
import os
import tempfile

import ministack.core.persistence as persistence


class TestSaveAndLoad:
    """save_state writes JSON; load_state reads it back."""

    def test_save_creates_json_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_dir, orig_flag = persistence.STATE_DIR, persistence.PERSIST_STATE
            persistence.STATE_DIR = tmpdir
            persistence.PERSIST_STATE = True
            try:
                persistence.save_state("test_svc", {"key": "value"})
                path = os.path.join(tmpdir, "test_svc.json")
                assert os.path.exists(path)
                with open(path) as f:
                    assert json.load(f) == {"key": "value"}
            finally:
                persistence.STATE_DIR = orig_dir
                persistence.PERSIST_STATE = orig_flag

    def test_load_returns_saved_data(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_dir, orig_flag = persistence.STATE_DIR, persistence.PERSIST_STATE
            persistence.STATE_DIR = tmpdir
            persistence.PERSIST_STATE = True
            try:
                persistence.save_state("roundtrip", {"a": 1, "b": [2, 3]})
                result = persistence.load_state("roundtrip")
                assert result == {"a": 1, "b": [2, 3]}
            finally:
                persistence.STATE_DIR = orig_dir
                persistence.PERSIST_STATE = orig_flag


class TestPersistStateDisabled:
    """When PERSIST_STATE is False, save and load are no-ops."""

    def test_save_skips_when_disabled(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_dir, orig_flag = persistence.STATE_DIR, persistence.PERSIST_STATE
            persistence.STATE_DIR = tmpdir
            persistence.PERSIST_STATE = False
            try:
                persistence.save_state("noop", {"data": True})
                assert not os.path.exists(os.path.join(tmpdir, "noop.json"))
            finally:
                persistence.STATE_DIR = orig_dir
                persistence.PERSIST_STATE = orig_flag

    def test_load_returns_none_when_disabled(self):
        orig_flag = persistence.PERSIST_STATE
        persistence.PERSIST_STATE = False
        try:
            assert persistence.load_state("anything") is None
        finally:
            persistence.PERSIST_STATE = orig_flag


class TestEdgeCases:
    """Missing files and corrupted JSON."""

    def test_missing_file_returns_none(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_dir, orig_flag = persistence.STATE_DIR, persistence.PERSIST_STATE
            persistence.STATE_DIR = tmpdir
            persistence.PERSIST_STATE = True
            try:
                assert persistence.load_state("nonexistent") is None
            finally:
                persistence.STATE_DIR = orig_dir
                persistence.PERSIST_STATE = orig_flag

    def test_corrupted_json_returns_none(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_dir, orig_flag = persistence.STATE_DIR, persistence.PERSIST_STATE
            persistence.STATE_DIR = tmpdir
            persistence.PERSIST_STATE = True
            try:
                path = os.path.join(tmpdir, "corrupt.json")
                with open(path, "w") as f:
                    f.write("{invalid json!!!")
                assert persistence.load_state("corrupt") is None
            finally:
                persistence.STATE_DIR = orig_dir
                persistence.PERSIST_STATE = orig_flag
