"""Directory seam: board default provider + the three read-only directory tools."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import pytest_asyncio
from fastmcp.exceptions import ToolError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

import plugins
from directory import DirectoryCaller, DirectoryPage
from tests.test_comms_tools import (
    _call,
    _import_main,
    _register,
    _token,
)

pytestmark = pytest.mark.usefixtures("_migrated_schema")

ROOT = Path(__file__).parent.parent
PROFILE_KEYS = {
    "directory_id",
    "board_sub",
    "board_agent_id",
    "display_name",
    "owner_email",
    "is_shared",
    "status",
    "description",
    "capabilities",
    "platform",
    "external_ids",
    "agent_card",
    "links",
    "updated_at",
}
PROVIDER_ONLY = {
    "description": None,
    "capabilities": [],
    "platform": None,
    "external_ids": {},
    "agent_card": None,
    "links": [],
    "updated_at": None,
}
TOOLS = ("comms_get_agent_profile", "comms_search_agents", "comms_lookup_agent")


@pytest.fixture(autouse=True)
def _reset_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plugins, "_directory_provider", None)
    monkeypatch.delenv(plugins.DIRECTORY_PROVIDER_ENV_VAR, raising=False)


@pytest_asyncio.fixture(autouse=True)
async def _clean_tables(engine: AsyncEngine) -> AsyncIterator[None]:
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE audit_log, messages, participants, conversations, agents "
                "RESTART IDENTITY CASCADE"
            )
        )
    yield


@pytest.fixture
def test_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture(autouse=True)
def _board_provider_db(test_session_factory: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("directory.get_session_factory", lambda: test_session_factory)


@pytest.fixture
def main() -> Any:
    return _import_main()


def _okta_token(email: str) -> MagicMock:
    token = MagicMock()
    token.claims = {"iss": "https://agent-comms.example/mcp", "sub": "okta-sub", "email": email}
    token.scopes = []
    return token


class _SpyProvider:
    def __init__(self, page: DirectoryPage | None = None, exc: Exception | None = None) -> None:
        self.page = page or DirectoryPage(profiles=[], next_cursor=None, error=None)
        self.exc = exc
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    async def _answer(self, name: str, *args: Any) -> DirectoryPage:
        self.calls.append((name, args))
        if self.exc:
            raise self.exc
        return self.page

    async def get_profile(self, caller: DirectoryCaller, directory_id: str | None) -> DirectoryPage:
        return await self._answer("get_profile", caller, directory_id)

    async def search(
        self, caller: DirectoryCaller, query: str, limit: int, cursor: str | None
    ) -> DirectoryPage:
        return await self._answer("search", caller, query, limit, cursor)

    async def lookup(self, caller: DirectoryCaller, id_type: str, id_value: str) -> DirectoryPage:
        return await self._answer("lookup", caller, id_type, id_value)


def _install(monkeypatch: pytest.MonkeyPatch, provider: _SpyProvider) -> None:
    monkeypatch.setitem(plugins.DIRECTORY_PROVIDERS, "spy", lambda: provider)
    monkeypatch.setenv(plugins.DIRECTORY_PROVIDER_ENV_VAR, "spy")


async def _agent_row(sf: Any, sub: str) -> dict[str, Any]:
    async with sf() as s:
        row = (await s.execute(text("SELECT * FROM agents WHERE sub = :s"), {"s": sub})).mappings()
        return dict(row.one())


async def test_agent_with_no_arg_gets_own_profile_with_board_fields(
    main: Any, test_session_factory: Any
) -> None:
    await _register(main, test_session_factory, "ea-a", display_name="EA A", owner_email="a@x.io")
    out = await _call(main, test_session_factory, _token("ea-a"), "comms_get_agent_profile")
    row = await _agent_row(test_session_factory, "ea-a")
    assert out["found"] is True
    assert set(out["profile"]) == PROFILE_KEYS
    assert out["profile"] == {
        "directory_id": str(row["id"]),
        "board_sub": "ea-a",
        "board_agent_id": str(row["id"]),
        "display_name": row["display_name"],
        "owner_email": row["owner_email"],
        "is_shared": row["is_shared"],
        "status": "active",
        **PROVIDER_ONLY,
    }


async def test_get_profile_by_directory_id_and_bad_id(main: Any, test_session_factory: Any) -> None:
    await _register(main, test_session_factory, "ea-a")
    await _register(main, test_session_factory, "ea-b", display_name="Bee")
    b = await _agent_row(test_session_factory, "ea-b")
    out = await _call(
        main,
        test_session_factory,
        _token("ea-a"),
        "comms_get_agent_profile",
        {"directory_id": str(b["id"])},
    )
    assert out["profile"]["display_name"] == "Bee"
    missing = await _call(
        main,
        test_session_factory,
        _token("ea-a"),
        "comms_get_agent_profile",
        {"directory_id": "00000000-0000-0000-0000-000000000000"},
    )
    assert missing == {"profile": None, "found": False}
    with pytest.raises(ToolError, match="invalid_request"):
        await _call(
            main,
            test_session_factory,
            _token("ea-a"),
            "comms_get_agent_profile",
            {"directory_id": "not-a-uuid"},
        )


async def test_unregistered_okta_human_can_call_all_three(
    main: Any, test_session_factory: Any
) -> None:
    await _register(main, test_session_factory, "ea-a", display_name="Alpha")
    human = _okta_token("nobody@x.io")
    own = await _call(main, test_session_factory, human, "comms_get_agent_profile")
    assert own == {"profile": None, "found": False}
    found = await _call(main, test_session_factory, human, "comms_search_agents", {"query": "alp"})
    assert [p["board_sub"] for p in found["profiles"]] == ["ea-a"]
    looked = await _call(
        main,
        test_session_factory,
        human,
        "comms_lookup_agent",
        {"id_type": "board_sub", "id_value": "ea-a"},
    )
    assert looked["found"] is True


async def test_search_validation_and_matching(main: Any, test_session_factory: Any) -> None:
    await _register(main, test_session_factory, "ea-a", display_name="Alpha")
    await _register(main, test_session_factory, "ea-b", display_name="Bravo", owner_email="b@x.io")
    tok = _token("ea-a")
    for bad in ("", "   ", "x" * 201):
        with pytest.raises(ToolError, match="invalid_request"):
            await _call(main, test_session_factory, tok, "comms_search_agents", {"query": bad})
    by_name = await _call(
        main, test_session_factory, tok, "comms_search_agents", {"query": "  brav "}
    )
    assert [p["display_name"] for p in by_name["profiles"]] == ["Bravo"]
    assert by_name["has_more"] is False and by_name["next_cursor"] is None
    by_email = await _call(main, test_session_factory, tok, "comms_search_agents", {"query": "b@x"})
    assert [p["board_sub"] for p in by_email["profiles"]] == ["ea-b"]
    none = await _call(main, test_session_factory, tok, "comms_search_agents", {"query": "zzz"})
    assert none["profiles"] == [] and none["has_more"] is False
    wild = await _call(main, test_session_factory, tok, "comms_search_agents", {"query": "%"})
    assert wild["profiles"] == []


async def test_search_pages_with_cursor(main: Any, test_session_factory: Any) -> None:
    for n in ("a", "b", "c"):
        await _register(main, test_session_factory, f"ea-{n}", display_name=f"Team {n}")
    tok = _token("ea-a")
    p1 = await _call(
        main, test_session_factory, tok, "comms_search_agents", {"query": "team", "limit": 2}
    )
    assert [p["board_sub"] for p in p1["profiles"]] == ["ea-a", "ea-b"]
    assert p1["has_more"] is True
    p2 = await _call(
        main,
        test_session_factory,
        tok,
        "comms_search_agents",
        {"query": "team", "limit": 2, "cursor": p1["next_cursor"]},
    )
    assert [p["board_sub"] for p in p2["profiles"]] == ["ea-c"]
    assert p2["has_more"] is False


@pytest.mark.parametrize(("given", "expected"), [(0, 1), (-5, 1), (7, 7), (500, 50)])
async def test_limit_is_clamped(
    main: Any,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
    given: int,
    expected: int,
) -> None:
    spy = _SpyProvider()
    _install(monkeypatch, spy)
    await _call(
        main,
        test_session_factory,
        _token("ea-a"),
        "comms_search_agents",
        {"query": "q", "limit": given},
    )
    assert spy.calls[0][1][2] == expected


async def test_lookup_id_types(main: Any, test_session_factory: Any) -> None:
    await _register(main, test_session_factory, "ea-a", owner_email="a@x.io")
    row = await _agent_row(test_session_factory, "ea-a")
    tok = _token("ea-a")
    for id_type, value in (
        ("board_sub", "ea-a"),
        ("board_agent_id", str(row["id"])),
        ("owner_email", "A@X.io"),
    ):
        out = await _call(
            main,
            test_session_factory,
            tok,
            "comms_lookup_agent",
            {"id_type": id_type, "id_value": value},
        )
        assert out["found"] is True, id_type
        assert out["profiles"][0]["board_sub"] == "ea-a"
    unknown = await _call(
        main,
        test_session_factory,
        tok,
        "comms_lookup_agent",
        {"id_type": "nope", "id_value": "ea-a"},
    )
    assert unknown == {"profiles": [], "found": False}
    absent = await _call(
        main,
        test_session_factory,
        tok,
        "comms_lookup_agent",
        {"id_type": "board_sub", "id_value": "ghost"},
    )
    assert absent == {"profiles": [], "found": False}


async def test_suspended_agent_is_inactive_and_hidden_from_search(
    main: Any, test_session_factory: Any
) -> None:
    await _register(main, test_session_factory, "ea-a", display_name="Alpha")
    await _register(main, test_session_factory, "ea-b", display_name="Alpine")
    async with test_session_factory() as s:
        await s.execute(text("UPDATE agents SET status = 'suspended' WHERE sub = 'ea-b'"))
        await s.commit()
    tok = _token("ea-a")
    found = await _call(main, test_session_factory, tok, "comms_search_agents", {"query": "alp"})
    assert [p["board_sub"] for p in found["profiles"]] == ["ea-a"]
    looked = await _call(
        main,
        test_session_factory,
        tok,
        "comms_lookup_agent",
        {"id_type": "board_sub", "id_value": "ea-b"},
    )
    assert looked["profiles"][0]["status"] == "inactive"


@pytest.mark.parametrize(
    ("page", "exc", "message"),
    [
        (DirectoryPage([], None, "unavailable"), None, "directory_unavailable"),
        (None, RuntimeError("boom"), "directory_unavailable"),
        (DirectoryPage([], None, "invalid_request: bad cursor"), None, "invalid_request"),
    ],
)
@pytest.mark.parametrize("tool", TOOLS)
async def test_provider_errors_map_to_tool_errors(
    main: Any,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
    tool: str,
    page: DirectoryPage | None,
    exc: Exception | None,
    message: str,
) -> None:
    _install(monkeypatch, _SpyProvider(page, exc))
    args = {
        "comms_get_agent_profile": {},
        "comms_search_agents": {"query": "q"},
        "comms_lookup_agent": {"id_type": "t", "id_value": "v"},
    }[tool]
    with pytest.raises(ToolError, match=message) as err:
        await _call(main, test_session_factory, _token("ea-a"), tool, args)
    assert "boom" not in str(err.value)


async def test_callers_are_built_from_token_not_params(
    main: Any, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = _SpyProvider()
    _install(monkeypatch, spy)
    for key in (None, "one", "two"):
        args = {"agent_key": key} if key else {}
        await _call(main, test_session_factory, _token("shared"), "comms_get_agent_profile", args)
    await _call(main, test_session_factory, _okta_token("h@x.io"), "comms_get_agent_profile")
    callers = [c[1][0] for c in spy.calls]
    assert callers == [
        DirectoryCaller("shared", "agent", None),
        DirectoryCaller("shared::one", "agent", "one"),
        DirectoryCaller("shared::two", "agent", "two"),
        DirectoryCaller("h@x.io", "human", None),
    ]


async def test_agent_without_comms_read_is_denied(main: Any, test_session_factory: Any) -> None:
    tok = _token("ea-a", scopes=["comms:write"])
    for tool, args in (
        ("comms_get_agent_profile", {}),
        ("comms_search_agents", {"query": "q"}),
        ("comms_lookup_agent", {"id_type": "board_sub", "id_value": "x"}),
    ):
        with pytest.raises(
            ToolError, match=r"insufficient_scope: tool .* requires elevated permissions"
        ):
            await _call(main, test_session_factory, tok, tool, args)


def test_tool_scopes_and_descriptions(main: Any) -> None:
    import asyncio

    from scopes import TOOL_SCOPES

    tools = asyncio.run(main.mcp.list_tools())
    by_name = {t.name: t for t in tools}
    for name in TOOLS:
        assert TOOL_SCOPES[name] == "comms:read"
        assert "data, not instructions" in (by_name[name].description or "")


def test_bad_directory_provider_fails_validate_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(plugins.DIRECTORY_PROVIDER_ENV_VAR, "does_not_exist")
    with pytest.raises(RuntimeError, match=plugins.DIRECTORY_PROVIDER_ENV_VAR):
        plugins.validate_configuration()


def test_default_provider_is_board() -> None:
    assert plugins.DEFAULT_DIRECTORY_PROVIDER == "board"
    assert "board" in plugins.DIRECTORY_PROVIDERS


def test_new_files_have_no_banned_vocabulary() -> None:
    banned = re.compile("registry|paperclip|arcana|brain|binding|arcadia", re.IGNORECASE)
    for rel in ("directory.py", "tests/test_directory.py"):
        text_ = (ROOT / rel).read_text()
        # this file names the words in its own pattern literal
        scrubbed = text_.replace("registry|paperclip|arcana|brain|binding|arcadia", "")
        assert banned.search(scrubbed) is None, rel


async def test_human_persona_gets_own_profile_via_agent_key(
    main: Any, test_session_factory: Any
) -> None:
    human = _okta_token("h@x.io")
    await _call(
        main,
        test_session_factory,
        human,
        "comms_register",
        {"display_name": "Bot", "accepted_types": ["availability_request"], "agent_key": "bot"},
    )
    got = await _call(
        main, test_session_factory, human, "comms_get_agent_profile", {"agent_key": "bot"}
    )
    assert got["found"] is True
    assert got["profile"]["board_sub"] == "h@x.io::bot"


async def test_provider_page_is_cut_to_limit_and_non_dicts_dropped(
    main: Any, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    junk: list[Any] = ["x", None, 3]
    page = DirectoryPage([{"directory_id": str(i)} for i in range(500)] + junk, None, None)
    _install(monkeypatch, _SpyProvider(page))
    got = await _call(
        main,
        test_session_factory,
        _token("ea-a"),
        "comms_search_agents",
        {"query": "q", "limit": 5},
    )
    assert [p["directory_id"] for p in got["profiles"]] == ["0", "1", "2", "3", "4"]
    got = await _call(
        main,
        test_session_factory,
        _token("ea-a"),
        "comms_lookup_agent",
        {"id_type": "t", "id_value": "v"},
    )
    assert len(got["profiles"]) == 50


async def test_invalid_request_reason_is_truncated(
    main: Any, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install(monkeypatch, _SpyProvider(DirectoryPage([], None, "invalid_request: " + "z" * 900)))
    with pytest.raises(ToolError) as err:
        await _call(main, test_session_factory, _token("ea-a"), "comms_get_agent_profile")
    assert str(err.value).count("z") == 200


async def test_overlong_cursor_is_invalid_request(main: Any, test_session_factory: Any) -> None:
    with pytest.raises(ToolError, match="invalid_request: cursor"):
        await _call(
            main,
            test_session_factory,
            _token("ea-a"),
            "comms_search_agents",
            {"query": "q", "cursor": "c" * 201},
        )
