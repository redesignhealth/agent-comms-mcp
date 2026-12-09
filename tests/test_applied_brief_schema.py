"""BLU-133: the vendored ``applied_brief`` payload schema and its pin.

The file is a byte-for-byte copy of Arcadia's schema. These tests hold the file and its pin
to digests written down here, so the copy can only change on purpose.
"""

from __future__ import annotations

import hashlib
import json
import tomllib
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[1]
_SCHEMA_FILE = _ROOT / "providers" / "applied_brief_payload.schema.json"
_PIN_FILE = _ROOT / "providers" / "applied_brief_payload.schema.pin.json"

_SCHEMA_SHA256 = "72f35fc693a4ad3798de9554b728d9b380886739290285b8203b9642697b5ad2"
_SCHEMA_BLOB_SHA = "3fb0bbfe1c5b8d5cfd321ddbd8f3ccb44e500df8"
_PIN_FIELDS = {"repo", "path", "commit", "blob_sha", "sha256", "schema_version", "note"}


def _pin() -> dict[str, Any]:
    return json.loads(_PIN_FILE.read_text(encoding="utf-8"))


class TestSchemaCopy:
    def test_file_has_the_written_down_digests(self) -> None:
        data = _SCHEMA_FILE.read_bytes()
        assert hashlib.sha256(data).hexdigest() == _SCHEMA_SHA256
        assert hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() == _SCHEMA_BLOB_SHA

    def test_pin_matches_the_file(self) -> None:
        pin = _pin()
        assert set(pin) == _PIN_FIELDS
        assert pin["sha256"] == _SCHEMA_SHA256
        assert pin["blob_sha"] == _SCHEMA_BLOB_SHA
        assert pin["repo"] == "redesignhealth/arcadia"
        assert len(pin["commit"]) == 40
        schema = json.loads(_SCHEMA_FILE.read_bytes())
        assert schema["x-schema-version"] == pin["schema_version"] == 1

    def test_every_object_refuses_unknown_fields(self) -> None:
        def walk(node: Any, path: str) -> None:
            if isinstance(node, dict):
                if node.get("type") == "object":
                    assert node.get("additionalProperties") is False, path
                for key, child in node.items():
                    walk(child, f"{path}/{key}")
            elif isinstance(node, list):
                for i, child in enumerate(node):
                    walk(child, f"{path}/{i}")

        walk(json.loads(_SCHEMA_FILE.read_bytes()), "#")

    def test_is_declared_as_package_data(self) -> None:
        config = tomllib.loads((_ROOT / "pyproject.toml").read_text())
        patterns = config["tool"]["setuptools"]["package-data"]["providers"]
        assert "applied_brief_payload.schema*.json" in patterns
