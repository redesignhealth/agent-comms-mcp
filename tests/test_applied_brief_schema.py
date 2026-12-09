"""BLU-133: the vendored ``applied_brief`` payload schema and its pin.

The file is a byte-for-byte copy of Arcadia's schema. These tests hold the file and its pin
to digests written down here, so the copy can only change on purpose.
"""

from __future__ import annotations

import copy
import hashlib
import json
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from fastmcp import Client
from jsonschema import Draft202012Validator

from providers import proposal_schemas
from tests.test_proposal_schema_tool import _ENV_PATCH, _OIDC_PATCH, _import_main, _token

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


class TestGuide:
    def _schema(self) -> dict[str, Any]:
        return json.loads(_SCHEMA_FILE.read_bytes())

    def test_names_every_top_level_key_and_row_key(self) -> None:
        schema = self._schema()
        names = set(schema["properties"]) | set(schema["properties"]["rows"]["properties"])
        names.discard("rows")
        for name in sorted(names):
            assert name in proposal_schemas.APPLIED_BRIEF_GUIDE, name

    def test_names_every_citation_kind(self) -> None:
        kinds = [
            self._schema()["$defs"][ref["$ref"].rsplit("/", 1)[1]]["properties"]["kind"]["const"]
            for ref in self._schema()["$defs"]["Citation"]["oneOf"]
        ]
        assert len(kinds) == 6
        for kind in kinds:
            assert kind in proposal_schemas.APPLIED_BRIEF_GUIDE, kind

    def test_states_the_rules_agents_must_follow(self) -> None:
        guide = proposal_schemas.APPLIED_BRIEF_GUIDE
        for phrase in (
            'exactly "draft"',
            "never a person's name",
            "withdraw it and submit again",
            "confirm with the site",
            "leave the key out",
            "never null",
            "64 KiB",
        ):
            assert phrase in guide, phrase


def _built() -> dict[str, Any]:
    out = proposal_schemas.schema_for_kind("applied_brief")
    assert out is not None
    return out


def _payload() -> dict[str, Any]:
    return copy.deepcopy(_built()["examples"]["draft"]["payload"])


def _errors(payload: dict[str, Any]) -> list[str]:
    validator = Draft202012Validator(_built()["schema"])
    return [e.message for e in validator.iter_errors(payload)]


@pytest.fixture
def main() -> Any:
    return _import_main()


class TestTool:
    async def test_returns_the_schema_guide_and_example(self, main: Any) -> None:
        with (
            _OIDC_PATCH,
            _ENV_PATCH,
            patch("main.get_access_token", return_value=_token()),
            patch("providers.proposals.get_access_token", return_value=_token()),
        ):
            async with Client(main.mcp) as client:
                out = (await client.call_tool("proposals_schema", {"kind": "applied_brief"})).data
        assert out["kind"] == "applied_brief"
        assert out["schema_version"] == 1 == out["schema"]["x-schema-version"]
        assert out["schema_sha256"] == proposal_schemas.canonical_sha256(out["schema"])
        assert out["schema_source"]["commit"] == _pin()["commit"]
        assert out["guide"] == proposal_schemas.APPLIED_BRIEF_GUIDE
        assert set(out["examples"]) == {"draft"}


class TestExample:
    def test_example_is_valid(self) -> None:
        Draft202012Validator.check_schema(_built()["schema"])
        assert _errors(_payload()) == []

    def test_example_action_shape(self) -> None:
        action = _built()["examples"]["draft"]
        payload = action["payload"]
        assert set(action) == {"action_type", "target_id", "payload"}
        assert action["action_type"] == "draft"
        concept_and_market = payload["target_key"].removeprefix("pair:")
        assert action["target_id"] == f"applied-brief:{payload['site_slug']}:{concept_and_market}"

    def test_example_is_far_below_the_action_cap(self) -> None:
        assert len(json.dumps(_built()["examples"]["draft"])) < 8 * 1024


class TestRules:
    def test_an_unknown_row_key_is_refused(self) -> None:
        payload = _payload()
        payload["rows"]["name"] = payload["rows"]["readiness"]
        assert _errors(payload)

    def test_a_null_outside_research_date_is_refused(self) -> None:
        payload = _payload()
        payload["outside_research_as_of"] = None
        assert _errors(payload)

    def test_the_outside_research_date_may_be_left_out(self) -> None:
        payload = _payload()
        del payload["outside_research_as_of"]
        assert _errors(payload) == []

    def test_a_quote_field_is_refused(self) -> None:
        payload = _payload()
        payload["facts"][0]["citations"][0]["quote"] = "words"
        assert _errors(payload)

    def test_a_fact_needs_a_citation(self) -> None:
        payload = _payload()
        payload["facts"][0]["citations"] = []
        assert _errors(payload)

    def test_an_external_citation_needs_a_known_tier(self) -> None:
        payload = _payload()
        payload["rows"]["site_data"]["citations"][1]["tier"] = "blog"
        assert _errors(payload)

    def test_a_question_rank_must_be_at_least_one(self) -> None:
        payload = _payload()
        payload["open_questions"][0]["rank"] = 0
        assert _errors(payload)


class TestToolDescriptions:
    async def test_submit_and_schema_tools_describe_the_kind(self, main: Any) -> None:
        with (
            _OIDC_PATCH,
            _ENV_PATCH,
            patch("main.get_access_token", return_value=_token()),
            patch("providers.proposals.get_access_token", return_value=_token()),
        ):
            async with Client(main.mcp) as client:
                tools = {t.name: t.description or "" for t in await client.list_tools()}
        for name in ("proposals_submit", "proposals_schema"):
            assert 'kind="applied_brief"' in tools[name], name
        assert '"action_type": "draft"' in tools["proposals_submit"]
        assert "applied-brief:<site-slug>:<concept-slug>:<MARKET>" in tools["proposals_submit"]
