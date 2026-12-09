"""BLU-133: board side of the ``applied_brief`` proposal kind.

* Never auto-approved, whatever the judge plugin returns; never decided by the owner.
* An open row is never edited in place by a resubmission.

The board checks no structure for this kind here, so the action below is a stand-in.
"""

from __future__ import annotations

import copy
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

import service
from exceptions import ProposalDecisionValidationError
from models import ProposalHold
from plugins import ProposalVerdict
from tests.proposal_judge_fakes import FakeProposalJudge

pytestmark = pytest.mark.usefixtures("_migrated_schema")

_OWNER = "owner-a@example.com"
_BOT = "site-agent-1"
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
