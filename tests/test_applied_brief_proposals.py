"""BLU-133: board side of the ``applied_brief`` proposal kind.

* Never auto-approved, whatever the judge plugin returns; never decided by the owner.
* An open row is never edited in place by a resubmission.
* ``action`` is capped at 64 KiB, not the 16 KiB default.
* Resolved externally; Arcadia's refusal is relayed; served on the external queue.

The board checks no structure for this kind here, so the action below is a stand-in.
"""

from __future__ import annotations

import copy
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
from exceptions import (
    ExternalResolutionError,
    ProposalDecisionValidationError,
    ProposalImmutableError,
)
from models import ProposalHold
from plugins import ProposalVerdict
from tests.proposal_judge_fakes import FakeProposalJudge
from tests.test_proposal_endpoint import (
    _ENV_PATCH,
    _OIDC_PATCH,
    _agent_jwt_token,
    _FakeAuthProvider,
    _import_main,
)

pytestmark = pytest.mark.usefixtures("_migrated_schema")

_OWNER = "owner-a@example.com"
_BOT = "site-agent-1"
_RESOLVER = "arcadia-service"
_FORWARDER = "agent-comms-approvals"
_KIND = "applied_brief"
_ACTION: dict[str, Any] = {
    "target_id": "applied-brief:example-health-system:discharge-coordination:DE",
    "action_type": "draft",
    "payload": {"summary": "This site already has a discharge tool."},
}


@pytest_asyncio.fixture(autouse=True)
async def _clean_tables(engine: AsyncEngine) -> AsyncIterator[None]:
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "TRUNCATE TABLE proposal_holds, proposal_bot_log_seq, audit_log, agents "
                "RESTART IDENTITY CASCADE"
            )
        )
    yield


async def _submit(
    session: AsyncSession,
    *,
    kind: str = _KIND,
    action: dict[str, Any] | None = None,
    judge: FakeProposalJudge | None = None,
    bot: str = _BOT,
) -> dict[str, Any]:
    return await service.create_proposal(
        session,
        kind=kind,
        proposed_by_bot_id=bot,
        owner_sub=_OWNER,
        action=action if action is not None else copy.deepcopy(_ACTION),
        rationale="an applied brief for the site",
        confidence="medium",
        importance="medium",
        impact="medium",
        judge=judge if judge is not None else FakeProposalJudge(),
        target_fingerprint="ignored",
    )


async def _rows(session: AsyncSession) -> list[ProposalHold]:
    session.expire_all()
    return list(
        (await session.execute(select(ProposalHold).order_by(ProposalHold.created_at)))
        .scalars()
        .all()
    )


class TestNeverAutoApproved:
    async def test_approving_verdict_on_first_submission_stays_pending(
        self, session: AsyncSession
    ) -> None:
        judge = FakeProposalJudge(judge_result=ProposalVerdict(approved=True, decision_note=None))
        result = await _submit(session, judge=judge)
        assert result["status"] == "pending"
        assert judge.apply_calls == []
        rows = await _rows(session)
        assert [r.status for r in rows] == ["pending"]
        assert rows[0].decided_at is None

    async def test_approving_verdict_on_identical_retry_stays_pending(
        self, session: AsyncSession
    ) -> None:
        first = await _submit(session)
        judge = FakeProposalJudge(
            judge_result=ProposalVerdict(approved=True, decision_note=None, rule="any_rule")
        )
        second = await _submit(session, judge=judge)
        assert second["proposal_id"] == first["proposal_id"]
        assert second["status"] == "pending"
        assert judge.apply_calls == []

    @pytest.mark.parametrize("decision", ["approve", "reject"])
    async def test_owner_decide_is_refused_and_nothing_changes(
        self, session: AsyncSession, decision: str
    ) -> None:
        created = await _submit(session)
        judge = FakeProposalJudge()
        with pytest.raises(ProposalDecisionValidationError):
            await service.decide_proposal(
                session,
                approver_sub=_OWNER,
                hold_id=uuid.UUID(created["proposal_id"]),
                decision=decision,
                decision_note="no" if decision == "reject" else None,
                judge=judge,
            )
        assert [r.status for r in await _rows(session)] == ["pending"]
        assert judge.apply_calls == []

    async def test_left_out_of_the_owner_queue(self, session: AsyncSession) -> None:
        await _submit(session)
        other = await _submit(
            session,
            kind="linear_progress_update",
            action={"action_type": "label_ticket", "target_id": "TECH-1"},
        )
        pending = await service.list_pending_proposal_holds(session, owner_sub=_OWNER)
        assert [p["proposal_id"] for p in pending["proposals"]] == [other["proposal_id"]]


class TestImmutable:
    async def test_identical_resubmission_returns_the_same_row(self, session: AsyncSession) -> None:
        first = await _submit(session)
        second = await _submit(session)
        assert second["proposal_id"] == first["proposal_id"]
        assert len(await _rows(session)) == 1

    async def test_changed_resubmission_is_refused(self, session: AsyncSession) -> None:
        await _submit(session)
        changed = copy.deepcopy(_ACTION)
        changed["payload"]["summary"] = "A different summary."
        with pytest.raises(ProposalImmutableError):
            await _submit(session, action=changed)
        assert (await _rows(session))[0].action == _ACTION

    async def test_another_site_is_a_separate_proposal(self, session: AsyncSession) -> None:
        other = copy.deepcopy(_ACTION)
        other["target_id"] = "applied-brief:other-health-system:discharge-coordination:DE"
        first = await _submit(session)
        second = await _submit(session, action=other)
        assert second["proposal_id"] != first["proposal_id"]
        assert [r.status for r in await _rows(session)] == ["pending", "pending"]


@pytest.fixture
def session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest_asyncio.fixture
async def client(
    session_factory: async_sessionmaker[AsyncSession], monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[httpx.AsyncClient]:
    main = _import_main()
    monkeypatch.setattr(plugins, "get_proposal_judge", lambda: FakeProposalJudge())
    fake_provider = _FakeAuthProvider()
    app = Starlette(routes=[Route("/proposals", main.submit_proposal, methods=["POST"])])
    with (
        _OIDC_PATCH,
        _ENV_PATCH,
        patch.object(main, "_auth_provider", fake_provider),
        patch.object(main, "_okta_provider", fake_provider.server),
        patch("main.get_session_factory", return_value=session_factory),
    ):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http_client:
            fake_provider.tokens["bot"] = _agent_jwt_token(
                _BOT, scopes=["comms:proposals:write"], owner_sub=_OWNER
            )
            yield http_client


async def _post(client: httpx.AsyncClient, padding: int) -> httpx.Response:
    action = copy.deepcopy(_ACTION)
    action["payload"]["summary"] = "x" * padding
    body = {
        "kind": _KIND,
        "action": action,
        "rationale": "an applied brief for the site",
        "confidence": "medium",
        "importance": "medium",
        "impact": "medium",
    }
    return await client.post("/proposals", json=body, headers={"Authorization": "Bearer bot"})


class TestActionCapOnSubmit:
    async def test_between_16_and_64_kib_is_accepted(
        self, client: httpx.AsyncClient, session: AsyncSession
    ) -> None:
        resp = await _post(client, 32 * 1024)
        assert resp.status_code == 200
        assert [r.kind for r in await _rows(session)] == [_KIND]

    async def test_over_64_kib_is_422_and_stores_nothing(
        self, client: httpx.AsyncClient, session: AsyncSession
    ) -> None:
        resp = await _post(client, 64 * 1024)
        assert resp.status_code == 422
        assert "exceeds 65536 bytes" in resp.json()["detail"]
        assert await _rows(session) == []


class TestExternalResolution:
    async def _resolve(
        self, session: AsyncSession, pid: str, outcome: str, note: str | None
    ) -> dict[str, Any]:
        return await service.resolve_external_proposal(
            session,
            resolver_sub=_RESOLVER,
            hold_id=uuid.UUID(pid),
            outcome=outcome,
            note=note,
            external_ref="brief-17",
        )

    async def test_applied_with_an_empty_note(self, session: AsyncSession) -> None:
        pid = str((await _submit(session))["proposal_id"])
        result = await self._resolve(session, pid, "applied", None)
        assert result["status"] == "applied"
        hold = (await _rows(session))[0]
        assert (hold.status, hold.decision_source) == ("applied", "external")
        assert hold.external_ref == "brief-17"

    async def test_rejected_needs_a_note_and_keeps_it(self, session: AsyncSession) -> None:
        pid = str((await _submit(session))["proposal_id"])
        with pytest.raises(ExternalResolutionError):
            await self._resolve(session, pid, "rejected", None)
        await self._resolve(session, pid, "rejected", "not_a_priority: later")
        hold = (await _rows(session))[0]
        assert (hold.status, hold.decision_note) == ("rejected", "not_a_priority: later")

    async def test_already_decided_is_final(self, session: AsyncSession) -> None:
        pid = str((await _submit(session))["proposal_id"])
        await self._resolve(session, pid, "applied", None)
        with pytest.raises(ExternalResolutionError) as caught:
            await self._resolve(session, pid, "rejected", "Superseded: a newer request")
        assert caught.value.code == "already_decided"
        assert (await _rows(session))[0].status == "applied"

    async def test_the_agent_sees_the_outcome_not_who_decided(self, session: AsyncSession) -> None:
        pid = str((await _submit(session))["proposal_id"])
        await self._resolve(session, pid, "rejected", "Superseded: a newer request")
        seen = await service.get_proposal_for_bot(
            session, hold_id=uuid.UUID(pid), requesting_bot_sub=_BOT
        )
        assert seen["status"] == "rejected"
        assert seen["decision_note"] == "Superseded: a newer request"
        assert _RESOLVER not in repr(seen)


class TestExternalQueueAndRefusal:
    async def test_pending_briefs_are_on_the_external_queue(self, session: AsyncSession) -> None:
        pid = str((await _submit(session))["proposal_id"])
        listed = await service.list_external_resolution_queue(
            session, requesting_sub=_FORWARDER, kind=_KIND
        )
        assert [p["hold_id"] for p in listed["proposals"]] == [pid]
        catalog = await service.list_external_resolution_queue(
            session, requesting_sub=_FORWARDER, kind="catalog_candidate"
        )
        assert catalog["proposals"] == []

    async def test_a_refusal_closes_it_and_the_agent_reads_the_reason(
        self, session: AsyncSession
    ) -> None:
        pid = str((await _submit(session))["proposal_id"])
        errors = [{"path": "payload.rows", "rule": "CITATION_NOT_RESOLVED", "message": "x"}]
        await service.record_forward_refusal(
            session,
            forwarder_sub=_FORWARDER,
            hold_id=uuid.UUID(pid),
            note="Arcadia refused this proposal (HTTP 422, INVALID_PAYLOAD).",
            code="INVALID_PAYLOAD",
            errors=errors,
        )
        seen = await service.get_proposal_for_bot(
            session, hold_id=uuid.UUID(pid), requesting_bot_sub=_BOT
        )
        assert seen["status"] == "rejected"
        assert seen["external_refusal"] == {"code": "INVALID_PAYLOAD", "errors": errors}
