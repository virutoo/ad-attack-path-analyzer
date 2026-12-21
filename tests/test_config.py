"""Tests for configuration handling."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ad_attack_path_analyzer.config import Settings


def test_defaults() -> None:
    s = Settings()
    assert s.host == "127.0.0.1"
    assert s.port == 8000
    assert s.max_upload_bytes > 0


def test_cors_origin_list_parses() -> None:
    s = Settings(cors_origins="http://a:1, http://b:2")
    assert s.cors_origin_list == ["http://a:1", "http://b:2"]


def test_cors_wildcard() -> None:
    s = Settings(cors_origins="*")
    assert s.cors_origin_list == ["*"]


def test_nonpositive_upload_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(max_upload_bytes=0)
