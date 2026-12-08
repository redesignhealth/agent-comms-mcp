"""TECH-9214: ``proposals_schema`` -- what an agent must follow to submit a
``catalog_candidate``, and the schema copy staying in step with approvals'."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import jsonschema
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from providers import proposal_schemas
from scopes import PROPOSAL_SUBMIT_SCOPE, TOOL_SCOPES
from tests.test_proposal_tools import _ENV_PATCH, _OIDC_PATCH, _import_main

_BOT = "catalog-agent"
# Same vector as agent-comms-approvals' tests: the canonical-JSON hash Arcadia's
# schema endpoint reports for this schema (not the raw file hash).
CANONICAL_VECTOR = "6bd63cda65b2a6ccf3ad94ebaa54c978cf9f6299bb49dae0432dcc1e46cb0d76"
CANONICAL_V6 = "aa016d577cd09954c4907dd99a4357d1d8bf2a0aa23aa6730b21bf3a1cd80a66"
CANONICAL_V7_NO_CARD_FIELDS = "79b3640b0167d6b8c49abc81448e65abbc41f9d6902b380cb707eac79f621930"
CANONICAL_V5 = "146c74326aeb2fb9b911efd7edd582fbd02a870b8b8b5106527a66737f18c357"
CANONICAL_V4 = "265a8c93240d97024bcc2483ecf5557e45962b136eb227af93aee06fbaea5c93"
CANONICAL_V3 = "23f4eca43c9ae555b490787bf2d84511788f3e2595bb0623cc17a2d28169af81"
CANONICAL_V2 = "5029b9f3e1ca690dee61a36d9a0063564326aeaaeb82bc7aa7f33d46b61e028d"
_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def main() -> Any:
    return _import_main()


def _token(sub: str = _BOT, scopes: list[str] | None = None) -> MagicMock:
    token = MagicMock()
    token.claims = {
        "iss": "agent-jwt",
        "sub": sub,
        "scopes": [PROPOSAL_SUBMIT_SCOPE] if scopes is None else scopes,
        "owner_sub": "owner@example.com",
    }
    token.scopes = []
    token.client_id = sub
    return token


async def _call(main: Any, kind: Any, token: MagicMock | None = None) -> Any:
    with (
        _OIDC_PATCH,
        _ENV_PATCH,
        patch("main.get_access_token", return_value=token or _token()),
        patch("providers.proposals.get_access_token", return_value=token or _token()),
    ):
        async with Client(main.mcp) as client:
            return (await client.call_tool("proposals_schema", {"kind": kind})).data


# Arcadia's `first_page_rules` (arcadia_api/schemas/first_page_rules.py), restated so the
# published example cannot drift past what Arcadia refuses.
_PERCENT = re.compile(r"\d\s*(?:%|(?:percent|per cent)\b)", re.IGNORECASE)
_CURRENCY = re.compile(
    r"[$\u20ac\u00a3\u00a5]|\d\s*(?:USD|EUR|GBP|CAD)\b|\b(?:USD|EUR|GBP|CAD)\s*\d", re.IGNORECASE
)
_LISTS = {  # list name: (most items, most words per item)
    "problem": (3, 20),
    "signals": (2, 16),
    "peers_saw": (3, 16),
    "hospital_needs": (3, 14),
    "adoption_path": (4, 20),
}


def _first_page_problems(page: dict[str, Any]) -> list[str]:
    problems: list[str] = []

    def words(path: str, text: str, limit: int) -> None:
        if len(text.split()) > limit:
            problems.append(f"{path}: over {limit} words")

    def strings(node: Any, path: str) -> Any:
        if isinstance(node, str):
            yield path, node
        elif isinstance(node, dict):
            for k, v in node.items():
                yield from strings(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                yield from strings(v, f"{path}[{i}]")

    for path, text in strings(page, "first_page"):
        if not text.strip():
            problems.append(f"{path}: blank")
        if _PERCENT.search(text) or _CURRENCY.search(text):
            problems.append(f"{path}: carries a figure")
    words("summary", page["summary"], 28)
    words("typical_sponsor", page["typical_sponsor"], 5)
    faces = page["faces"]
    if not 1 <= len(faces) <= 2 or len(set(faces)) != len(faces):
        problems.append("faces: one or two, none repeated")
    if not set(faces) <= {"Clinicians", "Patients", "Operations"}:
        problems.append("faces: unknown value")
    for key, (most, per_item) in _LISTS.items():
        items = page.get(key, [])
        if len(items) > most:
            problems.append(f"{key}: over {most} items")
        for i, text in enumerate(items):
            words(f"{key}[{i}]", text, per_item)
    approaches = page["approaches"]
    if not 2 <= len(approaches) <= 3:
        problems.append("approaches: 2 or 3")
    for a in approaches:
        words("approaches.label", a["label"], 4)
        words("approaches.text", a["text"], 24)
    blocks = page["building_blocks"]
    if len(blocks) > 4:
        problems.append("building_blocks: over 4 items")
    for b in blocks:
        if b["kind"] not in ("application", "platform"):
            problems.append("building_blocks.kind: unknown")
        words("building_blocks.name", b["name"], 4)
    examples = page.get("examples", [])
    if len(examples) > 3:
        problems.append("examples: over 3 items")
    for ex in examples:
        words("examples.what_changed", ex["what_changed"], 24)
        tags = ex.get("meta", [])
        if len(tags) > 3:
            problems.append("examples.meta: over 3 tags")
        for tag in tags:
            words("examples.meta", tag, 4)
    if examples:
        if not page.get("peers_saw"):
            problems.append("peers_saw: required with examples")
    else:
        for key in ("build_factors", "adoption_path"):
            if not page.get(key):
                problems.append(f"{key}: required with no examples")
        if page["ratings"]["path_to_adoption"]["level"] == "high":
            problems.append("examples: path_to_adoption cannot be high with no examples")
    factors = page.get("build_factors", [])
    if len(factors) > 3:
        problems.append("build_factors: over 3 items")
    for f in factors:
        words("build_factors.sentence", f["sentence"], 24)
        words("build_factors.status", f["status"], 3)
    levels = {
        "impact": {"low", "medium", "high", "transformative"},
        "difficulty_to_build": {"low", "medium", "high"},
        "path_to_adoption": {"low", "medium", "high"},
        "execution_risk": {"low", "medium", "high"},
    }
    for key, allowed in levels.items():
        rating = page["ratings"][key]
        if rating["level"] not in allowed:
            problems.append(f"ratings.{key}.level: not allowed")
        words(f"ratings.{key}.why", rating["why"], 22)
    return problems


class TestTool:
    async def test_is_mounted_read_only_and_gated_like_other_bot_tools(self, main: Any) -> None:
        tools = {t.name: t for t in await main.mcp.list_tools()}
        assert "proposals_schema" in tools
        assert TOOL_SCOPES["proposals_schema"] == PROPOSAL_SUBMIT_SCOPE

    async def test_catalog_candidate_shape(self, main: Any) -> None:
        out = await _call(main, "catalog_candidate")
        assert set(out) == {
            "kind",
            "schema_version",
            "schema_sha256",
            "schema_source",
            "schema",
            "guide",
            "examples",
        }
        assert out["kind"] == "catalog_candidate"
        assert out["schema_version"] == 7 == out["schema"]["x-schema-version"]
        assert out["schema_sha256"] == CANONICAL_VECTOR
        assert out["schema_sha256"] == proposal_schemas.canonical_sha256(out["schema"])
        assert {
            "ConceptPayload",
            "ConceptMarketPayload",
            "DeletePayload",
            "CapabilityMapPayload",
        } <= set(out["schema"]["$defs"])
        assert set(out["examples"]) == {
            "create",
            "upsert",
            "create_pair_with_concept",
            "create_pair_with_brief_v5",
            "create_pair_with_first_page_v6",
            "delete",
            "upsert_capability_map",
        }
        for text in ("concept:<slug>", "pair:<concept-slug>:<MARKET>", "base_version", "reason"):
            assert text in out["guide"]

    async def test_examples_are_shaped_like_the_schema(self, main: Any) -> None:
        out = await _call(main, "catalog_candidate")
        create, upsert, delete = (out["examples"][k] for k in ("create", "upsert", "delete"))
        assert (create["action_type"], upsert["action_type"], delete["action_type"]) == (
            "create",
            "upsert",
            "delete",
        )
        assert create["target_id"].startswith("concept:")
        assert upsert["target_id"].startswith("pair:")
        assert isinstance(upsert["base_version"], int)
        assert "payload" not in delete and delete["reason"]
        concept = out["schema"]["$defs"]["ConceptPayload"]
        assert set(create["payload"]) <= set(concept["properties"])
        assert set(concept["required"]) <= set(create["payload"])
        pair = out["schema"]["$defs"]["ConceptMarketPayload"]
        assert set(pair["required"]) <= set(upsert["payload"])
        new = out["examples"]["create_pair_with_concept"]
        assert new["action_type"] == "create" and "base_version" not in new
        assert set(new["payload"]) <= set(pair["properties"])
        concept_def = out["schema"]["$defs"]["ConceptIn"]
        assert set(new["payload"]["concept"]) <= set(concept_def["properties"])
        assert new["payload"]["concept"]["slug"] == new["payload"]["concept_slug"]
        assert new["payload"]["schema_version"] == 3
        # Domain codes from Arcadia migration 0064_catalog_w15_domains (not made-up ones).
        w15 = {"remote-monitoring-home-health-wearables"}
        assert new["payload"]["concept"]["domain_code"] in w15
        assert create["payload"]["domain_code"] in w15
        for text in ("payload.concept", "CONCEPT_CREATION_PENDING", "first row"):
            assert text in out["guide"]
        version = out["schema"]["$defs"]["VersionIn"]
        assert set(upsert["payload"]["version"]) <= set(version["properties"])
        assert set(version["required"]) <= set(upsert["payload"]["version"])

    async def test_capability_map_example_is_shaped_like_the_schema(self, main: Any) -> None:
        out = await _call(main, "catalog_candidate")
        example = out["examples"]["upsert_capability_map"]
        assert example["action_type"] == "upsert"
        assert example["target_id"] == "capability_map:" + example["payload"]["concept_slug"]
        cap_map = out["schema"]["$defs"]["CapabilityMapPayload"]
        assert set(cap_map["required"]) <= set(example["payload"])
        assert set(example["payload"]) <= set(cap_map["properties"])
        assert (
            example["payload"]["schema_version"] in cap_map["properties"]["schema_version"]["enum"]
        )
        item = out["schema"]["$defs"]["CapabilityMapItemIn"]
        for entry in example["payload"]["items"]:
            assert set(entry) <= set(item["properties"])
            assert set(item["required"]) <= set(entry)
        for text in ("capability_map:<concept-slug>", "catalog_capabilities", "UNKNOWN_CAPABILITY"):
            assert text in out["guide"]

    async def test_brief_example_uses_the_version_5_fields_and_validates(self, main: Any) -> None:
        out = await _call(main, "catalog_candidate")
        payload = out["examples"]["create_pair_with_brief_v5"]["payload"]
        defs = out["schema"]["$defs"]
        assert payload["schema_version"] == 5
        assert {"research_skill_version"} <= set(payload)
        assert {"taxonomy_area_code", "workflow_label"} <= set(payload["concept"])
        # Pinned to a small subset of the area codes seeded by Arcadia migration
        # 0093_catalog_taxonomy (an area code is the kebab-case of its name) and of the domain
        # codes seeded by 0064_catalog_w15_domains; an unknown area code is refused with
        # unknown_taxonomy_area.
        area_codes = {"prior-authorization", "denials-and-appeals"}
        assert payload["concept"]["taxonomy_area_code"] in area_codes
        assert payload["concept"]["domain_code"] in {"revenue-cycle-management"}
        assert "unknown_taxonomy_area" in out["guide"]
        assert "catalog_taxonomy" in out["guide"]
        version = payload["version"]
        assert {
            "problem",
            "solution_approach",
            "likely_sponsor_role",
            "next_step",
            "impact_formula",
            "impact_inputs",
            "outcomes",
            "data_and_systems_needed",
            "signals",
        } <= set(version)
        assert version["citations"][0]["supports"] == [{"target_type": "outcome", "index": 0}]
        assert len(version["outcomes"]) > 0
        jsonschema.validate(payload, {**out["schema"], "$ref": "#/$defs/ConceptMarketPayload"})
        for name in ("OutcomeIn", "SignalIn", "DataSystemIn", "ImpactInputIn"):
            assert name in defs
        for text in ("taxonomy_area_code", "outcome", "schema_version 2, 3 or 4"):
            assert text in out["guide"]

    async def test_first_page_example_is_version_6_and_within_arcadias_limits(
        self, main: Any
    ) -> None:
        out = await _call(main, "catalog_candidate")
        payload = out["examples"]["create_pair_with_first_page_v6"]["payload"]
        defs = out["schema"]["$defs"]
        assert payload["schema_version"] == 6
        page = payload["version"]["first_page"]
        assert set(defs["FirstPageIn"]["required"]) <= set(page)
        assert set(page) <= set(defs["FirstPageIn"]["properties"])
        assert set(page["ratings"]) == set(defs["FirstPageRatingsIn"]["properties"])
        assert page["examples"][0]["organisation"] == "Example General Hospital"
        jsonschema.validate(payload, {**out["schema"], "$ref": "#/$defs/ConceptMarketPayload"})
        assert _first_page_problems(page) == []
        for text in (
            "first_page",
            "schema_version 6",
            "short_title",
            "impact_line",
            "path_to_adoption cannot be high",
            "SHAPE",
        ):
            assert text in out["guide"]

    async def test_the_guide_states_every_limit_the_example_is_checked_against(
        self, main: Any
    ) -> None:
        out = await _call(main, "catalog_candidate")
        guide = " ".join(out["guide"].split())
        for text in (
            "summary at most 28 words",
            "typical_sponsor at most 5 words",
            "problem at most 3 items of 20 words",
            "signals at most 2 items of 16 words",
            "peers_saw at most 3 items of 16 words",
            "hospital_needs at most 3 items of 14 words",
            "adoption_path at most 4 items of 20 words",
            "approaches 2 or 3",
            "Clinicians, Patients, Operations",
            "application or platform",
            "transformative",
            "USD, EUR, GBP, CAD",
        ):
            assert text in guide

    def test_the_limit_checker_catches_what_arcadia_refuses(self) -> None:
        page = proposal_schemas._first_page_example()
        assert _first_page_problems(page) == []
        for change, key in (
            ({"summary": "word " * 29}, "summary"),
            ({"summary": "Saves 20% of staff time."}, "summary"),
            ({"typical_sponsor": "Costs $5"}, "typical_sponsor"),
            ({"problem": ["a", "b", "c", "d"]}, "problem"),
            ({"faces": ["Clinicians", "Clinicians"]}, "faces"),
            ({"examples": [], "peers_saw": []}, "examples"),
        ):
            problems = _first_page_problems({**copy.deepcopy(page), **change})
            assert any(key in problem for problem in problems), change
        high = copy.deepcopy(page)
        high.update(examples=[], peers_saw=[], build_factors=[], adoption_path=[])
        assert any("path_to_adoption" in p for p in _first_page_problems(high))

    async def test_a_version_5_payload_still_validates(self, main: Any) -> None:
        out = await _call(main, "catalog_candidate")
        payload = out["examples"]["create_pair_with_brief_v5"]["payload"]
        assert payload["schema_version"] == 5
        assert "first_page" not in payload["version"]
        jsonschema.validate(payload, {**out["schema"], "$ref": "#/$defs/ConceptMarketPayload"})

    @pytest.mark.parametrize(
        "name", ["create", "upsert", "create_pair_with_concept", "upsert_capability_map"]
    )
    async def test_older_examples_still_validate(self, main: Any, name: str) -> None:
        out = await _call(main, "catalog_candidate")
        action = out["examples"][name]
        target = action["target_id"].split(":")[0]
        definition = {
            "concept": "ConceptPayload",
            "pair": "ConceptMarketPayload",
            "capability_map": "CapabilityMapPayload",
        }[target]
        jsonschema.validate(action["payload"], {**out["schema"], "$ref": f"#/$defs/{definition}"})

    @pytest.mark.parametrize("kind", ["gmail_send", "nope", "Catalog_Candidate"])
    async def test_unknown_kind_lists_the_kinds_with_a_schema(self, main: Any, kind: str) -> None:
        with pytest.raises(ToolError, match=r"invalid_request.*catalog_candidate"):
            await _call(main, kind)

    async def test_empty_kind_is_invalid(self, main: Any) -> None:
        with pytest.raises(ToolError, match="invalid_request"):
            await _call(main, "")

    async def test_interactive_callers_are_refused(self, main: Any) -> None:
        token = _token()
        token.claims = {"iss": "okta", "sub": "human@example.com"}
        with pytest.raises(ToolError):
            await _call(main, "catalog_candidate", token)

    async def test_submit_description_points_at_it(self, main: Any) -> None:
        tools = {t.name: t for t in await main.mcp.list_tools()}
        assert "proposals_schema" in (tools["proposals_submit"].description or "")


class TestSchemaCopy:
    def test_file_matches_its_pin(self) -> None:
        pin = json.loads((_ROOT / "providers" / proposal_schemas.PIN_RESOURCE).read_text())
        data = proposal_schemas.schema_bytes()
        assert hashlib.sha256(data).hexdigest() == pin["sha256"]
        blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
        assert blob == pin["blob_sha"]
        assert json.loads(data)["x-schema-version"] == pin["schema_version"]

    def test_canonical_hash_is_not_the_raw_file_hash(self) -> None:
        pin = json.loads((Path("providers") / proposal_schemas.PIN_RESOURCE).read_text())
        assert pin["sha256"] != CANONICAL_VECTOR
        assert (
            proposal_schemas.canonical_sha256(json.loads(proposal_schemas.schema_bytes()))
            == CANONICAL_VECTOR
        )

    def test_is_declared_as_package_data(self) -> None:
        import tomllib

        config = tomllib.loads((_ROOT / "pyproject.toml").read_text())
        patterns = config["tool"]["setuptools"]["package-data"]["providers"]
        assert "catalog_candidate_payload.schema*.json" in patterns

    @pytest.mark.skipif(
        not os.environ.get("AGENT_COMMS_APPROVALS_DIR"),
        reason="set AGENT_COMMS_APPROVALS_DIR to a checkout of agent-comms-approvals",
    )
    def test_equals_the_approvals_copy(self) -> None:
        root = Path(os.environ["AGENT_COMMS_APPROVALS_DIR"]) / "rh_comms_plugins"
        theirs = (root / "catalog_candidate_payload.schema.json").read_bytes()
        assert theirs == proposal_schemas.schema_bytes()
        pin = json.loads((root / "catalog_candidate_payload.schema.pin.json").read_text())
        ours = json.loads((_ROOT / "providers" / proposal_schemas.PIN_RESOURCE).read_text())
        assert pin == ours

    def test_pin_is_v7_and_keeps_v2_to_v6_compatible(self) -> None:
        pin = json.loads((_ROOT / "providers" / proposal_schemas.PIN_RESOURCE).read_text())
        assert (pin["schema_version"], pin["vocabulary_version"]) == (7, 4)
        assert pin["compatible_arcadia_sha256"] == {
            "2": CANONICAL_V2,
            "3": CANONICAL_V3,
            "4": CANONICAL_V4,
            "5": CANONICAL_V5,
            "6": CANONICAL_V6,
            "7-no-card-fields": CANONICAL_V7_NO_CARD_FIELDS,
        }
