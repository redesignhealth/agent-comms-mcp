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
