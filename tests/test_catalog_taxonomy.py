"""BLU-116: ``catalog_taxonomy`` reads Arcadia's managed taxonomy list."""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from providers import catalog
from scopes import PROPOSAL_SUBMIT_SCOPE, TOOL_SCOPES
from tests.test_catalog_get import KEY, URL, Arcadia, _fresh, _token  # noqa: F401
from tests.test_proposal_tools import _ENV_PATCH, _OIDC_PATCH, _import_main

DIGEST = "b" * 64
DOMAINS = [
    {
        "code": "ops",
        "label": "Operations",
        "position": 1,
        "areas": [
            {"code": "beds", "label": "Bed capacity", "position": 1},
            {"code": "or", "label": "OR utilization", "position": 2},
        ],
    },
    {"code": "enabling", "label": "Enabling", "position": 2, "areas": []},
]
GOOD = {"sha256": DIGEST, "domains": DOMAINS}

AREA3 = {"code": "prior-authorization", "label": "Prior authorization", "position": 1}
TREE = [
    {
        "code": "ops",
        "label": "Operations",
        "position": 1,
        "functional_areas": [
            {
                "code": "access",
                "label": "Patient access",
                "position": 1,
                "areas": [
                    {**AREA3, "definition": "Getting approval before care."},
                    {"code": "intake", "label": "Intake", "position": 2, "definition": None},
                ],
            },
            {"code": "empty", "label": "Empty", "position": 2, "areas": []},
        ],
    },
    {"code": "enabling", "label": "Enabling", "position": 2, "functional_areas": []},
]
GOOD3 = {"sha256": DIGEST, "domains": TREE}


@pytest.fixture
def main() -> Any:
    return _import_main()


def _reply(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json=GOOD)


async def _taxonomy(main: Any, arcadia: Arcadia, token: Any = None) -> Any:
    token = token or _token()
    with (
        _OIDC_PATCH,
        _ENV_PATCH,
        patch.object(catalog, "build_client", arcadia.client),
        patch("main.get_access_token", return_value=token),
        patch("providers.proposals.get_access_token", return_value=token),
    ):
        async with Client(main.mcp) as client:
            return (await client.call_tool("catalog_taxonomy", {})).data


class TestTaxonomy:
    async def test_mounted_read_only_with_the_bot_scope(self, main: Any) -> None:
        tools = {t.name: t for t in await main.mcp.list_tools()}
        assert "catalog_taxonomy" in tools
        assert TOOL_SCOPES["catalog_taxonomy"] == PROPOSAL_SUBMIT_SCOPE
        description = tools["catalog_taxonomy"].description or ""
        assert "taxonomy_area_code" in description and "unknown_taxonomy_area" in description

    async def test_returns_the_hash_domains_and_areas(self, main: Any) -> None:
        arcadia = Arcadia(row=_reply)
        assert await _taxonomy(main, arcadia) == GOOD
        read = arcadia.requests[-1]
        assert str(read.url) == f"{URL}/catalog/v1/taxonomy"
        assert read.headers["authorization"] == "Bearer svc-1"

    async def test_three_levels_are_returned_with_definitions(self, main: Any) -> None:
        arcadia = Arcadia(row=lambda r: httpx.Response(200, json=GOOD3))
        assert await _taxonomy(main, arcadia) == GOOD3

    async def test_description_explains_the_three_levels(self, main: Any) -> None:
        tools = {t.name: t for t in await main.mcp.list_tools()}
        description = tools["catalog_taxonomy"].description or ""
        assert "functional_areas" in description and "definition" in description
        assert "orientation only" in description

    async def test_extra_fields_are_dropped(self, main: Any) -> None:
        def row(request: httpx.Request) -> httpx.Response:
            domain = {**DOMAINS[0], "audience": "x", "areas": [{**DOMAINS[0]["areas"][0], "x": 1}]}
            return httpx.Response(200, json={**GOOD, "secret": "x", "domains": [domain]})

        out = await _taxonomy(main, Arcadia(row=row))
        assert out == {
            "sha256": DIGEST,
            "domains": [{**DOMAINS[0], "areas": [DOMAINS[0]["areas"][0]]}],
        }

    async def test_a_401_re_exchanges_once_and_retries(self, main: Any) -> None:
        calls = {"n": 0}

        def row(request: httpx.Request) -> httpx.Response:
            calls["n"] += 1
            return httpx.Response(401) if calls["n"] == 1 else _reply(request)

        arcadia = Arcadia(row=row)
        assert (await _taxonomy(main, arcadia))["sha256"] == DIGEST
        assert arcadia.exchanges == 2

    async def test_404_says_not_available_yet(self, main: Any) -> None:
        with pytest.raises(ToolError, match="could not be found"):
            await _taxonomy(main, Arcadia(row=lambda r: httpx.Response(404)))

    @pytest.mark.parametrize(
        "row",
        [
            lambda r: httpx.Response(503),
            lambda r: httpx.Response(200, text="not json"),
            lambda r: httpx.Response(200, json=[]),
            lambda r: httpx.Response(200, json={"sha256": "short", "domains": []}),
            lambda r: httpx.Response(200, json={"sha256": DIGEST}),
            lambda r: httpx.Response(200, json={"sha256": DIGEST, "domains": [{"code": "x"}]}),
            lambda r: httpx.Response(
                200,
                json={"sha256": DIGEST, "domains": [{**DOMAINS[1], "areas": [{"code": "a"}]}]},
            ),
        ],
    )
    async def test_unusable_replies_are_unavailable(self, main: Any, row: Any) -> None:
        with pytest.raises(ToolError, match="taxonomy list is unavailable"):
            await _taxonomy(main, Arcadia(row=row))

    async def test_refused_exchange_is_unavailable(self, main: Any) -> None:
        with pytest.raises(ToolError, match="taxonomy list is unavailable"):
            await _taxonomy(main, Arcadia(row=_reply, exchange_status=401))

    async def test_an_oversized_reply_is_unavailable(self, main: Any) -> None:
        big = httpx.Response(200, content=b" " * (catalog.MAX_CONTENT_BYTES + 1))
        with pytest.raises(ToolError, match="taxonomy list is unavailable"):
            await _taxonomy(main, Arcadia(row=lambda r: big))

    async def test_not_configured(self, main: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv(catalog.KEY_ENV)
        arcadia = Arcadia(row=_reply)
        with pytest.raises(ToolError, match="not configured"):
            await _taxonomy(main, arcadia)
        assert arcadia.requests == []

    async def test_shares_the_per_bot_rate_limit(
        self, main: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(catalog.RATE_ENV, "1")
        arcadia = Arcadia(row=_reply)
        await _taxonomy(main, arcadia)
        with pytest.raises(ToolError, match="rate_limited"):
            await _taxonomy(main, arcadia)

    async def test_interactive_callers_are_refused(self, main: Any) -> None:
        token = _token()
        token.claims = {"iss": "okta", "sub": "human@example.com"}
        with pytest.raises(ToolError):
            await _taxonomy(main, Arcadia(row=_reply), token)


class TestProjectTaxonomy:
    @pytest.mark.parametrize(
        "domain",
        [
            {k: v for k, v in DOMAINS[0].items() if k != "areas"},
            {**DOMAINS[0], "areas": "beds"},
            {**DOMAINS[0], "areas": ["beds"]},
            {**DOMAINS[0], "areas": [{**DOMAINS[0]["areas"][0], "position": "1"}]},
            {**DOMAINS[0], "areas": [{**DOMAINS[0]["areas"][0], "position": True}]},
            {**DOMAINS[0], "areas": [{**DOMAINS[0]["areas"][0], "label": ""}]},
            {**DOMAINS[0], "areas": [{**DOMAINS[0]["areas"][0], "code": ""}]},
            {**DOMAINS[0], "code": ""},
            "ops",
            None,
        ],
    )
    def test_malformed_domains_and_areas(self, domain: Any) -> None:
        assert catalog.project_taxonomy({"sha256": DIGEST, "domains": [domain]}) is None

    def test_an_empty_label_is_not_the_expected_shape(self) -> None:
        bad = {"sha256": DIGEST, "domains": [{**DOMAINS[1], "label": ""}]}
        assert catalog.project_taxonomy(bad) is None

    def test_a_non_integer_position_is_not_the_expected_shape(self) -> None:
        for position in (True, "1", 1.5, None):
            bad = {"sha256": DIGEST, "domains": [{**DOMAINS[1], "position": position}]}
            assert catalog.project_taxonomy(bad) is None

    def test_too_many_domains(self) -> None:
        many = {"sha256": DIGEST, "domains": [DOMAINS[1]] * (catalog.MAX_TAXONOMY_DOMAINS + 1)}
        assert catalog.project_taxonomy(many) is None

    def test_too_many_areas_across_domains(self) -> None:
        area = DOMAINS[0]["areas"][0]
        domain = {**DOMAINS[0], "areas": [area] * (catalog.MAX_TAXONOMY_AREAS // 2 + 1)}
        assert catalog.project_taxonomy({"sha256": DIGEST, "domains": [domain, domain]}) is None


class TestProjectTaxonomyThreeLevels:
    def test_old_shape_is_returned_exactly_as_before(self) -> None:
        assert catalog.project_taxonomy(GOOD) == GOOD

    def test_new_shape_is_returned_with_definitions(self) -> None:
        assert catalog.project_taxonomy(GOOD3) == GOOD3

    def test_extra_fields_dropped_at_every_level(self) -> None:
        domain = {**TREE[0], "x": 1}
        domain["functional_areas"] = [
            {
                **TREE[0]["functional_areas"][0],
                "x": 1,
                "areas": [{**TREE[0]["functional_areas"][0]["areas"][0], "x": 1}],
            }
        ]
        out = catalog.project_taxonomy({"sha256": DIGEST, "domains": [domain], "y": 1})
        assert out is not None
        shaped = out["domains"][0]["functional_areas"][0]
        assert set(out["domains"][0]) == {"code", "label", "position", "functional_areas"}
        assert set(shaped) == {"code", "label", "position", "areas"}
        assert set(shaped["areas"][0]) == {"code", "label", "position", "definition"}

    def test_a_missing_definition_is_null(self) -> None:
        area = {"code": "a", "label": "A", "position": 1}
        fa = {"code": "f", "label": "F", "position": 1, "areas": [area]}
        data = {"sha256": DIGEST, "domains": [{**TREE[1], "functional_areas": [fa]}]}
        out = catalog.project_taxonomy(data)
        assert out is not None
        assert out["domains"][0]["functional_areas"][0]["areas"][0]["definition"] is None

    def test_an_over_long_definition_is_cut(self) -> None:
        area = {**AREA3, "definition": "x" * (catalog.MAX_TAXONOMY_DEFINITION + 50)}
        fa = {"code": "f", "label": "F", "position": 1, "areas": [area]}
        out = catalog.project_taxonomy(
            {"sha256": DIGEST, "domains": [{**TREE[1], "functional_areas": [fa]}]}
        )
        assert out is not None
        got = out["domains"][0]["functional_areas"][0]["areas"][0]["definition"]
        assert got == "x" * catalog.MAX_TAXONOMY_DEFINITION

    @pytest.mark.parametrize("definition", [1, True, ["x"], {"a": 1}])
    def test_a_non_string_definition_is_malformed(self, definition: Any) -> None:
        area = {**AREA3, "definition": definition}
        fa = {"code": "f", "label": "F", "position": 1, "areas": [area]}
        data = {"sha256": DIGEST, "domains": [{**TREE[1], "functional_areas": [fa]}]}
        assert catalog.project_taxonomy(data) is None

    @pytest.mark.parametrize(
        "functional_areas",
        [
            "access",
            ["access"],
            [None],
            [{"code": "f", "label": "F", "position": 1}],  # no areas
            [{"code": "f", "label": "F", "position": 1, "areas": "x"}],
            [{"code": "f", "label": "F", "position": 1, "areas": ["x"]}],
            [{"code": "", "label": "F", "position": 1, "areas": []}],
            [{"code": "f", "label": "", "position": 1, "areas": []}],
            [{"code": "f", "label": "F", "position": "1", "areas": []}],
            [{"code": "f", "label": "F", "position": True, "areas": []}],
            [{"code": "f", "label": "F", "position": 1, "areas": [{"code": "a"}]}],
        ],
    )
    def test_malformed_functional_areas(self, functional_areas: Any) -> None:
        domain = {**TREE[1], "functional_areas": functional_areas}
        assert catalog.project_taxonomy({"sha256": DIGEST, "domains": [domain]}) is None

    def test_a_domain_with_neither_level_is_malformed(self) -> None:
        bare = {"code": "x", "label": "X", "position": 1}
        assert catalog.project_taxonomy({"sha256": DIGEST, "domains": [bare]}) is None

    def test_too_many_functional_areas_across_domains(self) -> None:
        fa = {"code": "f", "label": "F", "position": 1, "areas": []}
        domain = {
            **TREE[1],
            "functional_areas": [fa] * (catalog.MAX_TAXONOMY_FUNCTIONAL_AREAS // 2),
        }
        assert catalog.project_taxonomy({"sha256": DIGEST, "domains": [domain, domain]}) == {
            "sha256": DIGEST,
            "domains": [
                {**TREE[1], "functional_areas": [fa] * (catalog.MAX_TAXONOMY_FUNCTIONAL_AREAS // 2)}
            ]
            * 2,
        }
        over = {
            **TREE[1],
            "functional_areas": [fa] * (catalog.MAX_TAXONOMY_FUNCTIONAL_AREAS // 2 + 1),
        }
        assert catalog.project_taxonomy({"sha256": DIGEST, "domains": [over, over]}) is None

    def test_too_many_areas_across_the_whole_reply(self) -> None:
        half = catalog.MAX_TAXONOMY_AREAS // 2
        fa = {"code": "f", "label": "F", "position": 1, "areas": [AREA3] * half}
        three = {**TREE[1], "functional_areas": [fa]}
        assert catalog.project_taxonomy({"sha256": DIGEST, "domains": [three, three]}) is not None
        assert (
            catalog.project_taxonomy({"sha256": DIGEST, "domains": [three, three, three]}) is None
        )

    def test_the_area_cap_counts_both_shapes_together(self) -> None:
        half = catalog.MAX_TAXONOMY_AREAS // 2
        old = {**DOMAINS[0], "areas": [DOMAINS[0]["areas"][0]] * (half + 1)}
        fa = {"code": "f", "label": "F", "position": 1, "areas": [AREA3] * half}
        new = {**TREE[1], "functional_areas": [fa]}
        assert catalog.project_taxonomy({"sha256": DIGEST, "domains": [old, new]}) is None
