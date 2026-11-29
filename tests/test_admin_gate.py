"""INTERACTIVE_ADMIN_EMAILS: which interactive (Okta) callers count as admin."""

# ruff: noqa: F811

from __future__ import annotations

import re
from typing import Any
from unittest.mock import MagicMock

import httpx
import pytest
from fastmcp.exceptions import ToolError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from scopes import is_admin_caller
from tests.test_approval_endpoint import (  # noqa: F401
    _agent_jwt_token,
    _clean_tables,
    _FakeAuthProvider,
    _interactive_token,
    client,
    main,
    test_session_factory,
)
from tests.test_comms_tools import _call, _register, _token

pytestmark = pytest.mark.usefixtures("_migrated_schema")

ENV = "INTERACTIVE_ADMIN_EMAILS"
DENIED = re.escape("access_denied: not authorized for this resource")


def _okta(claims: dict[str, Any] | None = None) -> MagicMock:
    token = MagicMock()
    token.claims = {
        "iss": "https://agent-comms.example/mcp",
        "sub": "okta-user-1",
        **(claims or {}),
    }
    token.scopes = []
    token.client_id = "okta-user-1"
    return token


_UUID = "00000000-0000-0000-0000-000000000001"
_ADMIN_TOOL_ARGS: dict[str, dict[str, Any]] = {
    "comms_admin_register": {
        "sub": "new-sub",
        "owner_sub": "o",
        "owner_email": "o@example.com",
        "display_name": "n",
    },
    "comms_admin_wake_delivery_pause": {},
    "comms_admin_wake_delivery_resume": {},
    "comms_admin_wake_delivery_status": {},
    "comms_admin_wake_event_requeue": {"event_id": _UUID},
    "comms_admin_wake_events_list": {},
    "comms_admin_wake_target_remove": {"agent_id": _UUID},
    "comms_admin_wake_target_set": {
        "agent_id": _UUID,
        "url": "https://example.com/hook",
        "secret": "whsec_x",
        "system": "s",
    },
    "comms_deregister_agent": {"agent_id": _UUID},
    "comms_request_owner_reassignment": {"agent_id": _UUID, "new_owner_email": "n@example.com"},
    "comms_set_agent_shared": {"agent_id": _UUID, "is_shared": True},
}


class TestIsAdminCaller:
    def test_none_token_is_not_admin(self) -> None:
        assert is_admin_caller(None) is False

    def test_env_unset_interactive_is_admin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv(ENV, raising=False)
        assert is_admin_caller(_okta({"email": "anyone@example.com"})) is True

    def test_env_set_other_email_is_denied(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        assert is_admin_caller(_okta({"email": "anyone@example.com"})) is False

    def test_listed_email_any_case_and_spaces_is_admin(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(ENV, " other@example.com , Boss@Example.com ,, ")
        assert is_admin_caller(_okta({"email": "bOSS@example.COM"})) is True

    def test_preferred_username_match_without_email_is_denied(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        token = _okta({"preferred_username": "boss@example.com"})
        assert is_admin_caller(token) is False
        token = _okta({"preferred_username": "boss@example.com", "email": "x@example.com"})
        assert is_admin_caller(token) is False

    def test_unverified_email_is_denied(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        token = _okta({"email": "boss@example.com", "email_verified": False})
        assert is_admin_caller(token) is False

    def test_verified_email_is_admin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        token = _okta({"email": "boss@example.com", "email_verified": True})
        assert is_admin_caller(token) is True

    @pytest.mark.parametrize("value", ["", "   ", " , ,"])
    def test_blank_env_denies_everyone(self, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        monkeypatch.setenv(ENV, value)
        assert is_admin_caller(_okta({"email": "boss@example.com"})) is False

    def test_agent_admin_scope_ignores_env(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        assert is_admin_caller(_token("bot-1", scopes=["comms:admin"])) is True
        assert is_admin_caller(_token("bot-2", scopes=["comms:write"])) is False

    @pytest.mark.parametrize("value", ["false", "False", 0, "true", 1, None])
    def test_non_boolean_true_email_verified_is_denied(
        self, monkeypatch: pytest.MonkeyPatch, value: object
    ) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        token = _okta({"email": "boss@example.com", "email_verified": value})
        assert is_admin_caller(token) is False

    def test_non_ascii_lookalike_email_is_denied(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(ENV, "kate@example.com")
        assert is_admin_caller(_okta({"email": "\u212aate@example.com"})) is False
        assert is_admin_caller(_okta({"email": "kate@example.com"})) is True

    def test_non_ascii_allowlist_entry_is_ignored(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv(ENV, "\u212aate@example.com")
        assert is_admin_caller(_okta({"email": "kate@example.com"})) is False


class TestAdminToolsWithAllowlist:
    async def test_non_listed_okta_denied_on_admin_tools_listed_allowed(
        self,
        main: Any,
        test_session_factory: async_sessionmaker[AsyncSession],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        registered = await _register(main, test_session_factory, "victim-agent-mcp")
        agent_id = registered["agent_id"]
        outsider = _okta({"email": "outsider@example.com"})
        for tool, args in (
            ("comms_set_agent_shared", {"agent_id": agent_id, "is_shared": True}),
            ("comms_admin_wake_target_remove", {"agent_id": agent_id}),
            ("comms_deregister_agent", {"agent_id": agent_id}),
        ):
            with pytest.raises(ToolError, match=DENIED):
                await _call(main, test_session_factory, outsider, tool, args)

        result = await _call(
            main,
            test_session_factory,
            _okta({"email": "Boss@example.com"}),
            "comms_deregister_agent",
            {"agent_id": agent_id},
        )
        assert result["status"] == "suspended"

    async def test_non_listed_okta_still_uses_ordinary_tools(
        self,
        main: Any,
        test_session_factory: async_sessionmaker[AsyncSession],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        result = await _call(
            main,
            test_session_factory,
            _okta({"email": "outsider@example.com"}),
            "comms_register",
            {"display_name": "outsider-agent", "accepted_types": ["availability_request"]},
        )
        assert result["agent_id"]

    @pytest.mark.parametrize("tool", sorted(_ADMIN_TOOL_ARGS))
    async def test_non_listed_okta_denied_on_every_admin_tool(
        self,
        tool: str,
        main: Any,
        test_session_factory: async_sessionmaker[AsyncSession],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        with pytest.raises(ToolError, match=DENIED):
            await _call(
                main,
                test_session_factory,
                _okta({"email": "outsider@example.com"}),
                tool,
                _ADMIN_TOOL_ARGS[tool],
            )


class TestReconcileEndpointWithAllowlist:
    async def test_non_listed_okta_gets_403(
        self,
        client: tuple[httpx.AsyncClient, _FakeAuthProvider],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        http_client, provider = client
        provider.tokens["t"] = _interactive_token("outsider@example.com")
        resp = await http_client.post(
            "/admin/agents/reconcile-ownership", headers={"Authorization": "Bearer t"}
        )
        assert resp.status_code == 403
        assert resp.json() == {"error": "forbidden"}

    async def test_agent_admin_scope_passes_gate_regardless_of_env(
        self,
        client: tuple[httpx.AsyncClient, _FakeAuthProvider],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv(ENV, "boss@example.com")
        http_client, provider = client
        provider.tokens["a"] = _agent_jwt_token("bot", scopes=["comms:admin"])
        resp = await http_client.post(
            "/admin/agents/reconcile-ownership", headers={"Authorization": "Bearer a"}
        )
        assert resp.status_code == 200
