"""An auto-cleared terminal message has the same conversation effect as a
direct post or a human approval: ``task_complete`` closes the conversation,
``task_decline`` cancels it, ``note`` leaves it active."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

import plugins
import service
from models import AuditLog, Conversation
from schemas import MESSAGE_TYPES
from tests.test_service import _FakeOwnershipClient

pytestmark = pytest.mark.usefixtures("_migrated_schema")


class _AlwaysHighRisk:
    async def score(self, ctx: plugins.MessageRiskContext) -> plugins.RiskVerdict:
        return plugins.RiskVerdict(high_risk=True, reason="boundary_crossing", detail=None)


class _ClearAll:
    async def review(self, ctx: plugins.HoldContext) -> plugins.AutoDecision:
        return plugins.AutoDecision(cleared=True, detail={"rule": "test_rule"})


@pytest.fixture(autouse=True)
async def _clean_tables(engine: AsyncEngine) -> Any:
    async with engine.begin() as conn:
        await conn.execute(text("TRUNCATE TABLE agents RESTART IDENTITY CASCADE"))
    yield


async def _register(session: AsyncSession, sub: str) -> Any:
    return await service.register_agent(
        session,
        sub=sub,
        base_sub=sub,
        owner_sub=f"owner-{sub}",
        owner_email=f"{sub}@example.com",
        display_name=sub,
        accepted_types=sorted(MESSAGE_TYPES),
        is_shared_authorized=True,
    )


async def _task(session: AsyncSession) -> tuple[Any, Any, Any, _FakeOwnershipClient]:
    assigner = await _register(session, "assigner")
    assignee = await _register(session, "assignee")
    client = _FakeOwnershipClient(
        {
            assigner.id: {"is_shared": False, "owners": ["dan"]},
            assignee.id: {"is_shared": False, "owners": ["dan"]},
        }
    )
    conversation = await service.start_conversation(
        session,
        actor_sub=assigner.sub,
        initiator_agent_id=assigner.id,
        conversation_type="internal",
        target_agent_ids=[assignee.id],
        initial_message={"action": "report_status"},
        message_type="task_assign",
        ownership_client=client,
        risk_scorer=plugins.BoundaryCrossingScorer(),
        auto_approver=plugins.EscalateAllAutoApprover(),
        notifier=plugins.LogOnlyNotifier(),
        active_checker=plugins.AlwaysActiveChecker(),
        docs_verifier=None,
    )
    await service.accept_invite(
        session, actor_sub=assignee.sub, agent_id=assignee.id, conversation_id=conversation.id
    )
    return assigner, assignee, conversation, client


async def _post_held(
    session: AsyncSession,
    *,
    sender: Any,
    conversation: Any,
    client: Any,
    message_type: str,
    payload: dict[str, Any],
    auto_approver: Any,
) -> Any:
    return await service.post_message(
        session,
        actor_sub=sender.sub,
        sender_agent_id=sender.id,
        conversation_id=conversation.id,
        message_type=message_type,
        payload=payload,
        ownership_client=client,
        risk_scorer=_AlwaysHighRisk(),
        auto_approver=auto_approver,
        notifier=plugins.LogOnlyNotifier(),
        docs_verifier=None,
    )


async def _state(session: AsyncSession, conversation: Any) -> str:
    row = (
        await session.execute(
            select(Conversation)
            .where(Conversation.id == conversation.id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()
    return row.state


async def test_auto_cleared_task_complete_closes_conversation(session: AsyncSession) -> None:
    _assigner, assignee, conversation, client = await _task(session)
    await _post_held(
        session,
        sender=assignee,
        conversation=conversation,
        client=client,
        message_type="task_complete",
        payload={},
        auto_approver=_ClearAll(),
    )
    assert await _state(session, conversation) == "completed"
    close = (
        await session.execute(
            select(AuditLog).where(
                AuditLog.conversation_id == conversation.id,
                AuditLog.action == "conversation.close",
            )
        )
    ).scalar_one()
    assert close.detail == {"new_state": "completed", "via": "task_complete"}
    assert close.actor_sub.startswith("system:auto_approver/")


async def test_auto_cleared_task_decline_cancels_conversation(session: AsyncSession) -> None:
    _assigner, assignee, conversation, client = await _task(session)
    await _post_held(
        session,
        sender=assignee,
        conversation=conversation,
        client=client,
        message_type="task_decline",
        payload={"reason": "unable_to_complete"},
        auto_approver=_ClearAll(),
    )
    assert await _state(session, conversation) == "canceled"


async def test_auto_cleared_note_leaves_conversation_active(session: AsyncSession) -> None:
    _assigner, assignee, conversation, client = await _task(session)
    await _post_held(
        session,
        sender=assignee,
        conversation=conversation,
        client=client,
        message_type="note",
        payload={"text": "hello"},
        auto_approver=_ClearAll(),
    )
    assert await _state(session, conversation) == "active"


async def test_human_approved_task_complete_closes_conversation(session: AsyncSession) -> None:
    _assigner, assignee, conversation, client = await _task(session)
    hold = await _post_held(
        session,
        sender=assignee,
        conversation=conversation,
        client=client,
        message_type="task_complete",
        payload={},
        auto_approver=plugins.EscalateAllAutoApprover(),
    )
    assert await _state(session, conversation) == "active"
    await service.decide_hold(
        session,
        approver_sub=assignee.owner_sub,
        hold_id=hold.id,
        decision="approve",
        reason=None,
        ownership_client=client,
        active_checker=plugins.AlwaysActiveChecker(),
    )
    assert await _state(session, conversation) == "completed"


async def test_auto_cleared_terminal_opener_writes_one_close_audit(session: AsyncSession) -> None:
    opener = await _register(session, "opener")
    target = await _register(session, "opener-target")
    conversation = await service.start_conversation(
        session,
        actor_sub=opener.sub,
        initiator_agent_id=opener.id,
        conversation_type="open",
        target_agent_ids=[target.id],
        initial_message={"reason": "no_longer_needed"},
        message_type="task_cancel",
        ownership_client=_FakeOwnershipClient({}),
        risk_scorer=_AlwaysHighRisk(),
        auto_approver=_ClearAll(),
        notifier=plugins.LogOnlyNotifier(),
        active_checker=plugins.AlwaysActiveChecker(),
        docs_verifier=None,
    )
    assert await _state(session, conversation) == "canceled"
    closes = (
        (
            await session.execute(
                select(AuditLog).where(
                    AuditLog.conversation_id == conversation.id,
                    AuditLog.action == "conversation.close",
                )
            )
        )
        .scalars()
        .all()
    )
    assert [c.detail for c in closes] == [{"new_state": "canceled", "via": "task_cancel"}]


class _ClearWith:
    def __init__(self, detail: dict[str, Any] | None) -> None:
        self._detail = detail

    async def review(self, ctx: plugins.HoldContext) -> plugins.AutoDecision:
        return plugins.AutoDecision(cleared=True, detail=self._detail)


async def _auto_approve_detail(session: AsyncSession, conversation: Any) -> dict[str, Any]:
    row = (
        await session.execute(
            select(AuditLog).where(
                AuditLog.conversation_id == conversation.id,
                AuditLog.action == "approval.auto_approve",
            )
        )
    ).scalar_one()
    return row.detail


async def test_auto_approve_audit_names_rule(session: AsyncSession) -> None:
    _assigner, assignee, conversation, client = await _task(session)
    await _post_held(
        session,
        sender=assignee,
        conversation=conversation,
        client=client,
        message_type="note",
        payload={"text": "hello"},
        auto_approver=_ClearWith({"rule": "task_reply_to_site", "other": 1}),
    )
    detail = await _auto_approve_detail(session, conversation)
    assert detail["rule"] == "task_reply_to_site"
    assert set(detail) == {"hold_id", "rule"}


@pytest.mark.parametrize("approver_detail", [None, {}, {"rule": 5}, {"rule": None}])
async def test_auto_approve_audit_omits_rule_without_string_rule(
    session: AsyncSession, approver_detail: dict[str, Any] | None
) -> None:
    _assigner, assignee, conversation, client = await _task(session)
    await _post_held(
        session,
        sender=assignee,
        conversation=conversation,
        client=client,
        message_type="note",
        payload={"text": "hello"},
        auto_approver=_ClearWith(approver_detail),
    )
    assert set(await _auto_approve_detail(session, conversation)) == {"hold_id"}


async def test_invite_auto_approve_audit_names_rule(session: AsyncSession) -> None:
    assigner, _assignee, conversation, client = await _task(session)
    await service.post_message(
        session,
        actor_sub=assigner.sub,
        sender_agent_id=assigner.id,
        conversation_id=conversation.id,
        message_type="note",
        payload={"text": "hello"},
        ownership_client=client,
        risk_scorer=plugins.BoundaryCrossingScorer(),
        auto_approver=plugins.EscalateAllAutoApprover(),
        notifier=plugins.LogOnlyNotifier(),
        docs_verifier=None,
    )
    new_agent = await _register(session, "invitee")
    client._owners_by_agent_id[new_agent.id] = {"is_shared": False, "owners": ["dan"]}
    await service.invite(
        session,
        actor_sub=assigner.sub,
        inviter_agent_id=assigner.id,
        conversation_id=conversation.id,
        target_agent_id=new_agent.id,
        ownership_client=client,
        active_checker=plugins.AlwaysActiveChecker(),
        auto_approver=_ClearWith({"rule": "internal_invite", "other": 1}),
        notifier=plugins.LogOnlyNotifier(),
    )
    detail = await _auto_approve_detail(session, conversation)
    assert detail["rule"] == "internal_invite"
    assert set(detail) == {"hold_id", "rule"}
