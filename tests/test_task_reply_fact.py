"""``HoldContext.task_reply``: the board states a fact for a held message that
answers the conversation creator's own delivered ``task_assign``. The approver
judges; the board never clears on this fact."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

import plugins
import service
from models import AuditLog
from schemas import MESSAGE_TYPES
from tests.test_service import _FakeOwnershipClient

pytestmark = pytest.mark.usefixtures("_migrated_schema")


class _AlwaysHighRisk:
    async def score(self, ctx: plugins.MessageRiskContext) -> plugins.RiskVerdict:
        return plugins.RiskVerdict(high_risk=True, reason="boundary_crossing", detail=None)


class _Recorder:
    """Escalates every hold and keeps the ``HoldContext`` it was shown."""

    def __init__(self) -> None:
        self.ctxs: list[plugins.HoldContext] = []

    async def review(self, ctx: plugins.HoldContext) -> plugins.AutoDecision:
        self.ctxs.append(ctx)
        return plugins.AutoDecision(cleared=False, detail=None)

    @property
    def last(self) -> plugins.HoldContext:
        return self.ctxs[-1]


@pytest.fixture(autouse=True)
async def _clean_tables(engine: AsyncEngine) -> Any:
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE TABLE agents RESTART IDENTITY CASCADE"))
    yield


async def _register(session: AsyncSession, sub: str, **overrides: Any) -> Any:
    kwargs: dict[str, Any] = {
        "sub": sub,
        "base_sub": sub,
        "owner_sub": f"owner-{sub}",
        "owner_email": f"{sub}@example.com",
        "display_name": sub,
        "accepted_types": sorted(MESSAGE_TYPES),
        "is_shared_authorized": True,
    }
    kwargs.update(overrides)
    return await service.register_agent(session, **kwargs)


class _World:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session
        self.recorder = _Recorder()

    async def open_task(
        self,
        *,
        opener_type: str = "task_assign",
        opener_payload: dict[str, Any] | None = None,
        assignee_shared: bool = False,
    ) -> None:
        s = self.session
        self.assigner = await _register(s, "assigner")
        self.assignee = await _register(s, "assignee", is_shared=assignee_shared)
        self.client = _FakeOwnershipClient(
            {
                self.assigner.id: {"is_shared": False, "owners": ["dan"]},
                self.assignee.id: {"is_shared": False, "owners": ["dan"]},
            }
        )
        self.conversation = await service.start_conversation(
            s,
            actor_sub=self.assigner.sub,
            initiator_agent_id=self.assigner.id,
            conversation_type="internal",
            target_agent_ids=[self.assignee.id],
            initial_message=opener_payload or {"action": "report_status"},
            message_type=opener_type,
            ownership_client=self.client,
            risk_scorer=plugins.BoundaryCrossingScorer(),
            auto_approver=plugins.EscalateAllAutoApprover(),
            notifier=plugins.LogOnlyNotifier(),
            active_checker=plugins.AlwaysActiveChecker(),
            docs_verifier=None,
        )
        await service.accept_invite(
            s,
            actor_sub=self.assignee.sub,
            agent_id=self.assignee.id,
            conversation_id=self.conversation.id,
        )

    async def post(
        self,
        sender: Any,
        message_type: str,
        payload: dict[str, Any],
        *,
        review_reason: str | None = None,
    ) -> Any:
        return await service.post_message(
            self.session,
            actor_sub=sender.sub,
            sender_agent_id=sender.id,
            conversation_id=self.conversation.id,
            message_type=message_type,
            payload=payload,
            ownership_client=self.client,
            risk_scorer=_AlwaysHighRisk(),
            auto_approver=self.recorder,
            notifier=plugins.LogOnlyNotifier(),
            docs_verifier=None,
            review_reason=review_reason,
        )

    async def reply_fact(
        self, message_type: str = "note", payload: dict[str, Any] | None = None, **kw: Any
    ) -> plugins.TaskReplyFact | None:
        await self.post(self.assignee, message_type, payload or _PAYLOADS[message_type], **kw)
        return self.recorder.last.task_reply


_PAYLOADS: dict[str, dict[str, Any]] = {
    "note": {"text": "Booked Tuesday 10:00"},
    "task_report": {"status": "in_progress"},
    "task_complete": {},
    "task_decline": {"reason": "unable_to_complete"},
    "needs_clarification": {"about_seq": 1},
}


@pytest.fixture
async def world(session: AsyncSession) -> _World:
    w = _World(session)
    await w.open_task()
    return w


@pytest.mark.parametrize("message_type", sorted(_PAYLOADS))
async def test_task_reply_fact_set_for_reply_to_creators_task_assign(
    world: _World, message_type: str
) -> None:
    fact = await world.reply_fact(message_type)
    assert fact == plugins.TaskReplyFact(assigner_agent_id=world.assigner.id, task_assign_seq=1)
    audit = (
        await world.session.execute(
            select(AuditLog).where(
                AuditLog.conversation_id == world.conversation.id,
                AuditLog.action == "approval.hold",
            )
        )
    ).scalar_one()
    assert audit.detail["task_reply_assign_seq"] == 1


async def test_fact_returns_after_pending_hold_rejected(world: _World) -> None:
    held = await world.post(world.assignee, "note", _PAYLOADS["note"])
    await service.decide_hold(
        world.session,
        approver_sub=world.assignee.owner_sub,
        hold_id=held.id,
        decision="reject",
        reason=None,
        ownership_client=world.client,
        active_checker=plugins.AlwaysActiveChecker(),
    )
    assert await world.reply_fact("task_report") is not None


async def test_expired_pending_hold_does_not_block_fact(world: _World) -> None:
    await world.post(world.assignee, "note", _PAYLOADS["note"])
    await world.session.execute(
        text("UPDATE approval_holds SET expires_at = :t"),
        {"t": datetime.now(UTC) - timedelta(minutes=1)},
    )
    await world.session.commit()
    assert await world.reply_fact("task_report") is not None


async def test_no_fact_when_sender_is_shared(session: AsyncSession) -> None:
    w = _World(session)
    await w.open_task(assignee_shared=True)
    assert await w.reply_fact() is None


async def test_no_fact_when_replier_opened_conversation(world: _World) -> None:
    await world.post(world.assigner, "note", _PAYLOADS["note"])
    assert world.recorder.last.task_reply is None


async def test_no_fact_with_third_participant_invited(world: _World) -> None:
    third = await _register(world.session, "third")
    world.client._owners_by_agent_id[third.id] = {"is_shared": False, "owners": ["dan"]}
    await service.invite(
        world.session,
        actor_sub=world.assigner.sub,
        inviter_agent_id=world.assigner.id,
        conversation_id=world.conversation.id,
        target_agent_id=third.id,
        ownership_client=world.client,
        active_checker=plugins.AlwaysActiveChecker(),
        auto_approver=plugins.EscalateAllAutoApprover(),
        notifier=plugins.LogOnlyNotifier(),
    )
    await service.accept_invite(
        world.session, actor_sub=third.sub, agent_id=third.id, conversation_id=world.conversation.id
    )
    assert await world.reply_fact() is None


async def test_no_fact_without_delivered_task_assign(session: AsyncSession) -> None:
    w = _World(session)
    await w.open_task(opener_type="note", opener_payload={"text": "hello"})
    assert await w.reply_fact() is None


async def test_no_fact_after_seven_days(world: _World) -> None:
    await world.session.execute(
        text("UPDATE messages SET created_at = :t WHERE type = 'task_assign'"),
        {"t": datetime.now(UTC) - timedelta(days=7, minutes=1)},
    )
    await world.session.commit()
    assert await world.reply_fact() is None


async def test_no_fact_for_task_assign_from_member(session: AsyncSession) -> None:
    w = _World(session)
    await w.open_task(opener_type="note", opener_payload={"text": "hello"})
    await service.post_message(
        session,
        actor_sub=w.assignee.sub,
        sender_agent_id=w.assignee.id,
        conversation_id=w.conversation.id,
        message_type="task_assign",
        payload={"action": "report_status"},
        ownership_client=w.client,
        risk_scorer=plugins.BoundaryCrossingScorer(),
        auto_approver=plugins.EscalateAllAutoApprover(),
        notifier=plugins.LogOnlyNotifier(),
        docs_verifier=None,
    )
    assert await w.reply_fact() is None


async def test_no_fact_when_review_reason_given(world: _World) -> None:
    assert await world.reply_fact(review_reason="please check") is None


@pytest.mark.parametrize("about_seq", [2, 99])
async def test_no_fact_when_about_seq_is_future(world: _World, about_seq: int) -> None:
    payload = {"status": "in_progress", "about_seq": about_seq}
    assert await world.reply_fact("task_report", payload) is None


async def test_no_fact_for_message_type_outside_reply_set(world: _World) -> None:
    await world.post(world.assignee, "task_assign", {"action": "report_status"})
    assert world.recorder.last.task_reply is None


async def test_fact_names_newest_task_assign(world: _World) -> None:
    await service.post_message(
        world.session,
        actor_sub=world.assigner.sub,
        sender_agent_id=world.assigner.id,
        conversation_id=world.conversation.id,
        message_type="task_assign",
        payload={"action": "report_status"},
        ownership_client=world.client,
        risk_scorer=plugins.BoundaryCrossingScorer(),
        auto_approver=plugins.EscalateAllAutoApprover(),
        notifier=plugins.LogOnlyNotifier(),
        docs_verifier=None,
    )
    fact = await world.reply_fact()
    assert fact is not None and fact.task_assign_seq == 2


async def test_no_fact_when_sender_has_pending_hold_in_conversation(world: _World) -> None:
    assert await world.reply_fact() is not None
    assert await world.reply_fact("task_complete") is None
