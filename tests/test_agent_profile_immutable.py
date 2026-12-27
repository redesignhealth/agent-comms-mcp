"""The ``update_agent_profile`` proposal kind is immutable while open.

* An identical resubmission (a retry) returns the same pending hold.
* A resubmission with different content is refused with ``ProposalImmutableError``
  and the pending row is unchanged -- the reviewer decides on exactly the
  description that was submitted.
* Once the first hold is decided, a resubmission inserts a new row.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

import service
from exceptions import ProposalImmutableError
from models import ProposalHold
from tests.proposal_judge_fakes import FakeProposalJudge

pytestmark = pytest.mark.usefixtures("_migrated_schema")

_OWNER = "owner-a@example.com"
_BOT = "ea-agent-1"
_KIND = "update_agent_profile"
_ACTION: dict[str, Any] = {
    "target_id": "agent-profile:00000000-0000-0000-0000-000000000001",
    "action_type": "update_profile",
    "description": "x",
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
    action: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return await service.create_proposal(
        session,
        kind=_KIND,
        proposed_by_bot_id=_BOT,
        owner_sub=_OWNER,
        action=action if action is not None else dict(_ACTION),
        rationale="refresh my agent profile",
        confidence="medium",
        importance="medium",
        impact="medium",
        judge=FakeProposalJudge(),
        target_fingerprint="ignored",
    )


async def _rows(session: AsyncSession) -> list[ProposalHold]:
    session.expire_all()
    return list(
        (await session.execute(select(ProposalHold).order_by(ProposalHold.created_at)))
        .scalars()
        .all()
    )


def test_kind_is_registered_as_immutable() -> None:
    assert _KIND in service.IMMUTABLE_PROPOSAL_KINDS


class TestImmutableWhileOpen:
    async def test_identical_resubmission_returns_the_same_hold(
        self, session: AsyncSession
    ) -> None:
        first = await _submit(session)
        second = await _submit(session)
        assert second["proposal_id"] == first["proposal_id"]
        assert second["status"] == "pending"
        assert len(await _rows(session)) == 1

    async def test_changed_resubmission_is_refused_and_row_is_unchanged(
        self, session: AsyncSession
    ) -> None:
        first = await _submit(session)
        changed = {**_ACTION, "description": "attacker-controlled"}
        with pytest.raises(ProposalImmutableError):
            await _submit(session, action=changed)
        rows = await _rows(session)
        assert len(rows) == 1
        assert str(rows[0].id) == first["proposal_id"]
        assert rows[0].action == _ACTION

    async def test_resubmission_after_withdraw_inserts_a_new_row(
        self, session: AsyncSession
    ) -> None:
        first = await _submit(session)
        await service.withdraw_proposal(
            session,
            hold_id=uuid.UUID(first["proposal_id"]),
            requesting_bot_sub=_BOT,
            reason="changed my mind",
        )
        second = await _submit(session)
        assert second["proposal_id"] != first["proposal_id"]
        assert second["status"] == "pending"
        rows = await _rows(session)
        assert [r.status for r in rows] == ["withdrawn", "pending"]
