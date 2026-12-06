"""TECH-11295: ``POST /proposals/{hold_id}/decide-delegated`` -- a service identity
(Paperclip's server) records a person's approve/reject on a delegable kind.

Real Postgres, same fake-auth idiom as ``tests/test_proposal_endpoint.py``.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import AsyncIterator
from typing import Any
from unittest.mock import patch

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from starlette.applications import Starlette
from starlette.routing import Route

import plugins
import service
from models import AuditLog, ProposalHold
from plugins import (
    FINGERPRINT_DIGEST,
    ProposalApplyOutcome,
    ProposalFingerprint,
)
from scopes import PROPOSAL_DECIDE_DELEGATED_SCOPE
from tests.proposal_judge_fakes import FakeProposalJudge
from tests.test_proposal_endpoint import (
    _ENV_PATCH,
    _OIDC_PATCH,
    _agent_jwt_token,
    _FakeAuthProvider,
    _import_main,
    _interactive_token,
)

pytestmark = pytest.mark.usefixtures("_migrated_schema")

_OWNER = "owner-a@example.com"
_OTHER = "owner-b@example.com"
_BOT = "bot-1"
_RELAY = "paperclip-service"
_RELAY_TOKEN = "relay-token"
_LINEAR = "linear_progress_update"
_ARCANA = "arcana_source_add"
_Client = tuple[httpx.AsyncClient, _FakeAuthProvider]


@pytest_asyncio.fixture(autouse=True)
async def _clean_tables(engine: AsyncEngine) -> AsyncIterator[None]:
    async with engine.begin() as conn:
        await conn.execute(
            text("TRUNCATE TABLE proposal_holds, audit_log, agents RESTART IDENTITY CASCADE")
        )
    yield


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROPOSAL_DECIDE_DELEGATED_ALLOWED_SUBS", _RELAY)
    monkeypatch.delenv("PROPOSAL_DECIDE_DELEGATED_KINDS", raising=False)


@pytest.fixture
def judge(monkeypatch: pytest.MonkeyPatch) -> FakeProposalJudge:
    fake = FakeProposalJudge(
        fingerprint_result=ProposalFingerprint(status=FINGERPRINT_DIGEST, digest="fp"),
        apply_result=ProposalApplyOutcome(
            applied=True, result={"ok": True}, caller_error=None, log_detail=None
        ),
    )
    monkeypatch.setattr(plugins, "get_proposal_judge", lambda: fake)
    return fake


@pytest.fixture
def factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest_asyncio.fixture
async def client(
    factory: async_sessionmaker[AsyncSession], judge: FakeProposalJudge
) -> AsyncIterator[_Client]:
    main = _import_main()
    provider = _FakeAuthProvider()
    provider.tokens[_RELAY_TOKEN] = _agent_jwt_token(
        _RELAY, scopes=[PROPOSAL_DECIDE_DELEGATED_SCOPE]
    )
    app = Starlette(
        routes=[
            Route(
                "/proposals/{hold_id}/decide-delegated",
                main.decide_proposal_delegated_route,
                methods=["POST"],
            ),
            Route("/proposals/{hold_id}/decide", main.decide_proposal_route, methods=["POST"]),
            Route("/proposals/service-read", main.service_read_proposals_route, methods=["POST"]),
        ]
    )
    with (
        _OIDC_PATCH,
        _ENV_PATCH,
        patch.object(main, "_auth_provider", provider),
        patch.object(main, "_okta_provider", provider.server),
        patch("main.get_session_factory", return_value=factory),
    ):
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as http_client:
            yield http_client, provider


async def _seed(
    session: AsyncSession,
    *,
    kind: str = _LINEAR,
    target_id: str = "TECH-1",
    owner: str = _OWNER,
    judge: FakeProposalJudge,
    extra: dict[str, Any] | None = None,
) -> str:
    result = await service.create_proposal(
        session,
        kind=kind,
        proposed_by_bot_id=_BOT,
        owner_sub=owner,
        action={
            "action_type": "comment",
            "target_id": target_id,
            "comment": "hello",
            **(extra or {}),
        },
        rationale="because",
        confidence="medium",
        importance="medium",
        impact="medium",
        judge=judge,
        target_fingerprint="fp",
    )
    return str(result["proposal_id"])


async def _hold(session: AsyncSession, pid: str) -> ProposalHold:
    session.expire_all()
    return (
        await session.execute(select(ProposalHold).where(ProposalHold.id == uuid.UUID(pid)))
    ).scalar_one()


async def _digest(session: AsyncSession, pid: str) -> str:
    hold = await _hold(session, pid)
    return service.proposal_content_digest(hold.kind, hold.action, hold.rationale)


async def _audits(session: AsyncSession, prefix: str) -> list[AuditLog]:
    session.expire_all()
    rows = (await session.execute(select(AuditLog))).scalars().all()
    return [r for r in rows if r.action.startswith(prefix)]


async def _delegate(
    http_client: httpx.AsyncClient,
    pid: str,
    digest: str,
    *,
    decision: str = "approve",
    email: str = _OWNER,
    token: str = _RELAY_TOKEN,
    **extra: Any,
) -> httpx.Response:
    return await http_client.post(
        f"/proposals/{pid}/decide-delegated",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "decision": decision,
            "on_behalf_of_email": email,
            "expected_content_digest": digest,
            **extra,
        },
    )


class TestDigest:
    def test_definition_is_stable_canonical_json_sha256(self) -> None:
        canonical = json.dumps(
            {"kind": "k", "action": {"b": 1, "a": "é"}, "rationale": "r"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        expected = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        assert service.proposal_content_digest("k", {"a": "é", "b": 1}, "r") == expected

    def test_changes_with_any_shown_field(self) -> None:
        base = service.proposal_content_digest("k", {"a": 1}, "r")
        assert service.proposal_content_digest("k2", {"a": 1}, "r") != base
        assert service.proposal_content_digest("k", {"a": 2}, "r") != base
        assert service.proposal_content_digest("k", {"a": 1}, "r2") != base

    async def test_exposed_on_bot_read_paths(
        self, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, judge=judge)
        digest = await _digest(session, pid)
        got = await service.get_proposal_for_bot(
            session, hold_id=uuid.UUID(pid), requesting_bot_sub=_BOT
        )
        assert got["content_digest"] == digest
        listed = await service.list_proposals_for_bot(
            session, requesting_bot_sub=_BOT, statuses=["pending"]
        )
        assert [p["content_digest"] for p in listed["proposals"]] == [digest]

    async def test_list_digest_matches_get_when_content_is_elided(
        self, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        big = "x" * (service.DOCUMENT_PROPOSAL_CONTENT_ELISION_BYTES + 10)
        pid = await _seed(session, kind=_ARCANA, judge=judge, extra={"content": big})
        listed = await service.list_proposals_for_bot(
            session, requesting_bot_sub=_BOT, statuses=["pending"]
        )
        row = listed["proposals"][0]
        assert "content" not in row["action"]
        assert row["elided_action_fields"] is not None
        assert row["content_digest"] == await _digest(session, pid)


class TestSuccess:
    async def test_linear_approve_applies(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, judge=judge)
        resp = await _delegate(client[0], pid, await _digest(session, pid), decision="approve")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "applied"
        assert body["decision_source"] == "human_delegated"
        assert body["decided_by_actor_id"] == _OWNER
        assert len(judge.apply_calls) == 1
        hold = await _hold(session, pid)
        assert (hold.decision_source, hold.decided_by_actor_id) == ("human_delegated", _OWNER)
        rows = await _audits(session, "proposal.decide_delegated")
        assert len(rows) == 1
        assert rows[0].actor_sub == _OWNER
        assert rows[0].detail["relayed_by_sub"] == _RELAY

    async def test_linear_reject(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, judge=judge)
        resp = await _delegate(
            client[0],
            pid,
            await _digest(session, pid),
            decision="reject",
            decision_reason_code="not_now",
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "rejected"
        assert judge.apply_calls == []
        hold = await _hold(session, pid)
        assert (hold.decision_source, hold.decided_by_actor_id) == ("human_delegated", _OWNER)
        reject = await _audits(session, "proposal.reject")
        assert reject[0].detail["relayed_by_sub"] == _RELAY

    @pytest.mark.parametrize("decision", ["approve", "reject"])
    async def test_arcana_own_brain(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge, decision: str
    ) -> None:
        pid = await _seed(session, kind=_ARCANA, target_id="doc-1", judge=judge)
        resp = await _delegate(
            client[0],
            pid,
            await _digest(session, pid),
            decision=decision,
            decision_note="no thanks",
            email=_OWNER.upper(),
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == ("applied" if decision == "approve" else "rejected")
        assert resp.json()["decided_by_actor_id"] == _OWNER

    async def test_bot_sees_delegated_source_but_not_person(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, judge=judge)
        await _delegate(client[0], pid, await _digest(session, pid))
        got = await service.get_proposal_for_bot(
            session, hold_id=uuid.UUID(pid), requesting_bot_sub=_BOT
        )
        assert got["decision_source"] == "human_delegated"
        assert "decided_by_actor_id" not in got


class TestRefusals:
    async def test_non_delegable_kind(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, kind="linear_restructure_suggestion", judge=judge)
        resp = await _delegate(client[0], pid, await _digest(session, pid))
        assert resp.status_code == 400
        assert resp.json() == {"error": "kind_not_delegable"}
        assert (await _hold(session, pid)).status == "pending"
        assert judge.apply_calls == []
        assert await _audits(session, "denied.proposal_decide_delegated_kind_not_delegable")

    async def test_kind_allowlist_is_configurable(
        self,
        client: _Client,
        session: AsyncSession,
        judge: FakeProposalJudge,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("PROPOSAL_DECIDE_DELEGATED_KINDS", _ARCANA)
        pid = await _seed(session, judge=judge)
        resp = await _delegate(client[0], pid, await _digest(session, pid))
        assert resp.status_code == 400
        monkeypatch.setenv("PROPOSAL_DECIDE_DELEGATED_KINDS", "")
        pid2 = await _seed(session, kind=_ARCANA, target_id="doc-2", judge=judge)
        assert (await _delegate(client[0], pid2, await _digest(session, pid2))).status_code == 400

    async def test_cross_brain_arcana(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, kind=_ARCANA, target_id="doc-1", judge=judge)
        hold = await _hold(session, pid)
        hold.cross_brain = {"target_sub": "other-agent", "required_owner_subs": [_OWNER, _OTHER]}
        await session.commit()
        resp = await _delegate(client[0], pid, await _digest(session, pid))
        assert resp.status_code == 400
        assert resp.json() == {"error": "kind_not_delegable"}
        hold = await _hold(session, pid)
        assert hold.status == "pending"
        assert not hold.approvals
        assert judge.apply_calls == []

    async def test_wrong_owner_is_uniform_404(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, judge=judge)
        digest = await _digest(session, pid)
        wrong = await _delegate(client[0], pid, digest, email=_OTHER)
        unknown = await _delegate(client[0], str(uuid.uuid4()), digest)
        assert wrong.status_code == unknown.status_code == 404
        assert wrong.json() == unknown.json() == {"error": "not_found"}
        assert (await _hold(session, pid)).status == "pending"
        assert await _audits(session, "denied.proposal_hold_not_owner")

    async def test_wrong_owner_on_non_delegable_kind_does_not_leak_kind(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, kind="gmail_send", judge=judge, extra={})
        resp = await _delegate(client[0], pid, "sha256:" + "0" * 64, email=_OTHER)
        assert resp.status_code == 404

    async def test_digest_mismatch_is_409_and_no_state_change(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, judge=judge)
        stale = await _digest(session, pid)
        # An in-place resubmission edits the pending proposal after it was rendered.
        hold = await _hold(session, pid)
        hold.action = {**hold.action, "comment": "edited after render"}
        await session.commit()
        resp = await _delegate(client[0], pid, stale)
        assert resp.status_code == 409
        assert resp.json() == {"error": "content_changed"}
        hold = await _hold(session, pid)
        assert hold.status == "pending"
        assert hold.decision_source is None
        assert judge.apply_calls == []
        assert await _audits(session, "denied.proposal_decide_delegated_content_changed")
        assert await _audits(session, "proposal.decide_delegated") == []

    @pytest.mark.parametrize("digest", ["", "abc", "sha256:XYZ", None, 5])
    async def test_malformed_digest_is_422(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge, digest: Any
    ) -> None:
        pid = await _seed(session, judge=judge)
        resp = await _delegate(client[0], pid, digest)
        assert resp.status_code == 422
        assert resp.json() == {"error": "invalid_expected_content_digest"}

    async def test_reject_requires_note_or_code(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, judge=judge)
        resp = await _delegate(client[0], pid, await _digest(session, pid), decision="reject")
        assert resp.status_code == 400
        assert resp.json()["error"] == "decision_note_required"


class TestAuth:
    async def test_no_token_401(self, client: _Client) -> None:
        resp = await client[0].post(
            f"/proposals/{uuid.uuid4()}/decide-delegated", json={"decision": "approve"}
        )
        assert resp.status_code == 401

    async def test_agent_token_with_comms_admin_refused_and_audited(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        http_client, provider = client
        provider.tokens["agent"] = _agent_jwt_token(
            _BOT, scopes=["comms:admin", "comms:proposals:write"], owner_sub=_OWNER
        )
        pid = await _seed(session, judge=judge)
        resp = await _delegate(http_client, pid, await _digest(session, pid), token="agent")
        assert resp.status_code == 403
        assert (await _hold(session, pid)).status == "pending"
        rows = await _audits(session, "denied.proposal_decide_delegated_missing_scope")
        assert [r.actor_sub for r in rows] == [_BOT]

    async def test_unlisted_service_sub_refused_and_audited(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        http_client, provider = client
        provider.tokens["other"] = _agent_jwt_token(
            "other-service", scopes=[PROPOSAL_DECIDE_DELEGATED_SCOPE]
        )
        pid = await _seed(session, judge=judge)
        resp = await _delegate(http_client, pid, await _digest(session, pid), token="other")
        assert resp.status_code == 403
        assert (await _hold(session, pid)).status == "pending"
        assert await _audits(session, "denied.proposal_decide_delegated_sub_not_allowed")

    async def test_empty_allowlist_refuses_everyone(
        self,
        client: _Client,
        session: AsyncSession,
        judge: FakeProposalJudge,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.delenv("PROPOSAL_DECIDE_DELEGATED_ALLOWED_SUBS")
        pid = await _seed(session, judge=judge)
        resp = await _delegate(client[0], pid, await _digest(session, pid))
        assert resp.status_code == 403

    async def test_interactive_token_refused_and_audited(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        http_client, provider = client
        provider.tokens["human"] = _interactive_token(_OWNER)
        pid = await _seed(session, judge=judge)
        resp = await _delegate(http_client, pid, await _digest(session, pid), token="human")
        assert resp.status_code == 403
        assert (await _hold(session, pid)).status == "pending"
        assert await _audits(session, "denied.proposal_decide_delegated_not_agent_token")


class TestIdempotencyAndHumanPath:
    async def test_already_applied_returns_outcome_without_reapplying(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, judge=judge)
        digest = await _digest(session, pid)
        first = await _delegate(client[0], pid, digest)
        second = await _delegate(client[0], pid, digest)
        assert first.status_code == second.status_code == 200
        assert second.json()["status"] == "applied"
        assert len(judge.apply_calls) == 1
        assert len(await _audits(session, "proposal.decide_delegated")) == 1

    async def test_already_rejected_is_409_like_decide(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, judge=judge)
        digest = await _digest(session, pid)
        await _delegate(client[0], pid, digest, decision="reject", decision_reason_code="policy")
        again = await _delegate(client[0], pid, digest)
        assert again.status_code == 409
        assert again.json() == {"error": "already_decided", "status": "rejected"}
        assert judge.apply_calls == []

    async def test_ordinary_decide_unchanged(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        http_client, provider = client
        provider.tokens["human"] = _interactive_token(_OWNER)
        pid = await _seed(session, judge=judge)
        resp = await http_client.post(
            f"/proposals/{pid}/decide",
            headers={"Authorization": "Bearer human"},
            json={"decision": "approve"},
        )
        assert resp.status_code == 200
        assert resp.json()["decision_source"] == "human"
        assert resp.json()["decided_by_actor_id"] == _OWNER
        assert await _audits(session, "proposal.decide_delegated") == []
        # The service credential cannot use the human route.
        pid2 = await _seed(session, target_id="TECH-2", judge=judge)
        refused = await http_client.post(
            f"/proposals/{pid2}/decide",
            headers={"Authorization": f"Bearer {_RELAY_TOKEN}"},
            json={"decision": "approve"},
        )
        assert refused.status_code == 403


async def _read(http_client: httpx.AsyncClient, ids: list[Any], token: str = _RELAY_TOKEN) -> Any:
    return await http_client.post(
        "/proposals/service-read",
        headers={"Authorization": f"Bearer {token}"},
        json={"ids": ids},
    )


class TestServiceRead:
    async def test_reads_several_ids_with_redaction(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pending = await _seed(session, judge=judge)
        decided = await _seed(session, target_id="TECH-2", judge=judge)
        await _delegate(client[0], decided, await _digest(session, decided))
        gmail = await _seed(session, kind="gmail_send", target_id="TECH-3", judge=judge)
        arcana = await _seed(
            session,
            kind=_ARCANA,
            target_id="doc-9",
            judge=judge,
            extra={"filename": "a.md", "content": "\n\nFirst line\nsecret second line"},
        )
        resp = await _read(client[0], [pending, decided, gmail, arcana, str(uuid.uuid4()), "junk"])
        assert resp.status_code == 200
        p_pending, p_decided, p_gmail, p_arcana, p_unknown, p_junk = resp.json()["proposals"]
        assert p_pending["status"] == "pending"
        assert p_pending["delegable"] is True
        assert p_pending["content_digest"] == await _digest(session, pending)
        assert p_pending["action"] == {
            "action_type": "comment",
            "target_id": "TECH-1",
            "comment": "hello",
        }
        assert p_decided["status"] == "applied"
        assert p_decided["decision_source"] == "human_delegated"
        assert "decided_by_actor_id" not in p_decided
        assert "decision_note" not in p_decided
        assert p_gmail == {
            "proposal_id": gmail,
            "kind": "gmail_send",
            "status": "pending",
            "delegable": False,
        }
        assert p_arcana["action"] == {"filename": "a.md", "content": "First line"}
        for missing in (p_unknown, p_junk):
            assert missing["found"] is False
            assert missing["error"] == "not_found"
            assert "proposal_id" not in missing
        assert _OWNER not in resp.text

    async def test_cross_brain_is_not_delegable_and_has_no_content(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        pid = await _seed(session, kind=_ARCANA, target_id="doc-1", judge=judge)
        hold = await _hold(session, pid)
        hold.cross_brain = {"target_sub": "x", "required_owner_subs": [_OWNER, _OTHER]}
        await session.commit()
        entry = (await _read(client[0], [pid])).json()["proposals"][0]
        assert entry == {
            "proposal_id": pid,
            "kind": _ARCANA,
            "status": "pending",
            "delegable": False,
            "cross_brain": True,
        }

    async def test_cap_enforced(self, client: _Client) -> None:
        ok = await _read(
            client[0], [str(uuid.uuid4()) for _ in range(service.MAX_SERVICE_READ_IDS)]
        )
        assert ok.status_code == 200
        too_many = await _read(
            client[0], [str(uuid.uuid4()) for _ in range(service.MAX_SERVICE_READ_IDS + 1)]
        )
        assert too_many.status_code == 422
        assert too_many.json()["error"] == "too_many_ids"
        assert (await _read(client[0], [])).status_code == 422
        assert (await _read(client[0], [5])).status_code == 422

    async def test_agent_token_and_unlisted_sub_refused_and_audited(
        self, client: _Client, session: AsyncSession, judge: FakeProposalJudge
    ) -> None:
        http_client, provider = client
        provider.tokens["agent"] = _agent_jwt_token(_BOT, scopes=["comms:admin"], owner_sub=_OWNER)
        provider.tokens["other"] = _agent_jwt_token(
            "other-service", scopes=[PROPOSAL_DECIDE_DELEGATED_SCOPE]
        )
        pid = await _seed(session, judge=judge)
        assert (await _read(http_client, [pid], token="agent")).status_code == 403
        assert (await _read(http_client, [pid], token="other")).status_code == 403
        assert (await _read(http_client, [pid], token="nope")).status_code == 401
        assert await _audits(session, "denied.proposal_service_read_missing_scope")
        assert await _audits(session, "denied.proposal_service_read_sub_not_allowed")
