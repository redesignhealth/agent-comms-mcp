"""Comms domain service layer — all access rules live here, not in tools.

Every function in this module takes an ``AsyncSession`` plus primitive/typed
arguments (UUIDs, strings, dicts) — never a FastMCP ``AccessToken`` or other
request object. The (not-yet-built) MCP tools layer
is responsible for:

1. Verifying the caller's token and extracting identity claims.
2. Resolving the caller's ``sub`` to a board ``Agent.id`` (for every
   function below except ``register_agent``, which establishes that
   mapping in the first place).
3. Calling exactly one function here per tool invocation and mapping the
   three exception shapes in ``exceptions.py`` to ``ToolError`` messages.

This split keeps token verification out of the domain layer entirely (this
module never imports ``fastmcp``) and keeps every authorization/state-
machine/rate-limit/audit rule in one place so it cannot drift between
tools.

Identity threading (``actor_sub``)
-----------------------------------
Every function that can deny or mutate takes an explicit ``actor_sub``
keyword: the caller's VERIFIED raw token subject, sourced by the tools
layer from token claims — never re-derived here. It is threaded through
separately from any resolved ``*_agent_id`` because the two can fail
independently: a garbage/spoofed ``agent_id`` must still produce an
audit row attributable to the real ``actor_sub`` that presented it. Only
``register_agent`` accepts ``sub`` instead of a resolved ``agent_id``,
since establishing that mapping is exactly what it does.

Access model (v1, internal trust domain)
-----------------------------------------
- Board admission is the permission: an ``Agent`` row (created by
  ``register_agent``) is what lets a ``sub`` participate. No pairwise
  grants (DESIGN.md §4, §10 — the seam for one is
  ``_authorize_conversation_open``).
- Membership = visibility. An ``invited`` participant sees only minimal
  conversation metadata (no messages) until they call ``accept_invite``;
  an ``active`` participant sees full history; a ``left``/``declined``
  participant sees nothing further — identical to a non-member.
- Every conversation-scoped authorization failure raises the single
  uniform ``AccessDeniedError`` (see ``exceptions.py``) — identical message
  whether the conversation does not exist, the caller was never invited,
  is still ``invited`` and trying to read content or post, or
  left/declined. The audit trail distinguishes causes via the ``action``
  column even though the client-visible message never does.
- Conversation-open authorization routes through
  ``_authorize_conversation_open`` (whole-participant-set predicate) and
  invites through ``may_invite`` — the seams DESIGN.md §10 names for a
  future grants/consent layer.

Judgment calls made in this module (documented once, here, rather than
scattered as inline comments):

- **Expiry vs. history access**: lazy expiry (``expires_at`` in the past)
  flips an ``active`` conversation to ``expired`` on next touch and then
  treats it exactly like ``completed``/``canceled`` for *write* legality
  (``is_message_legal`` already rejects all message types outside
  ``active``). For *reads*, membership is still visibility: a participant
  who was ``active`` before expiry keeps read access to full history
  afterward — expiry ends the negotiation, it does not retroactively
  revoke a member's own record of it. This mirrors how ``completed`` and
  ``canceled`` conversations already remain readable by their members.
- **Unknown agent / type-not-accepted uniformity**: see
  ``exceptions.AccessDeniedError``'s docstring — folded into the uniform denial
  rather than given a leakier, more specific message.
- **Board-level ``Agent.status`` gating**: checked (uniform denial) on the
  *initiating* side of a write — starting a conversation, inviting, and
  posting all require the actor's own agent to be board-``active``, and
  ``invite``/``start_conversation`` require the same of every target. It
  is deliberately NOT re-checked on ``accept_invite``/``decline_invite``/
  ``leave``: those are a participant exiting or resolving their own
  already-granted membership, and a participant should always be able to
  do that even if ops suspends their agent mid-negotiation.

Audit contract
--------------
Every mutation AND every authorization/validation/rate-limit denial writes
an ``audit_log`` row, committed together with (or in place of) the
operation it describes. Denial actions are namespaced ``denied.*``:
``denied.not_member`` (no participant row at all), ``denied.wrong_state.
<status>`` (the participant OR the conversation itself is in the wrong
state for this operation — keeps each of a participant's "already
active"/"declined"/"left", and a conversation's "completed"/"canceled"
zombie-invite case, distinguishable in the trail even though the client
sees one uniform message), ``denied.unknown_agent``,
``denied.already_participant``, ``denied.bad_state`` (state-machine
violation), ``denied.bad_schema`` (payload validation),
``denied.rate_limited`` (limit names: ``conversation_starts_per_hour``,
``messages_per_conversation_per_hour``, ``messages_per_sender_per_hour``,
and — TECH-5389 PR2 — ``approval_holds_per_minute``),
``denied.ownership_unverified`` (Axis 1 admission — conversation open, or
invite owner-freeze's empty-owner-set case — fail closed) /
``denied.ownership_lookup_failed`` (invite owner-freeze ONLY, when the
lookup itself raised rather than returning an empty set — TECH-5735
distinguishes the two so ``decide_hold``'s invite re-validation can tell a
transient registry outage apart from a permanently-orphaned target),
``denied.not_same_owner``/
``denied.no_owner_overlap`` (conversation-open admission failed for
``internal``/``asymmetric``), ``denied.owner_set_frozen`` (an invite would
expand a frozen owner set), ``denied.wrong_sender_role`` (DESIGN.md §9
Axis 2's per-message sender-role check), ``denied.message_type_not_accepted``
(a recipient hasn't declared ``message_type`` in their own
``accepted_types`` — a capability gate, not a trust boundary, so it applies
universally, even to ``internal`` traffic that Axis 2 itself always
allows), ``denied.is_shared_requires_elevated_scope`` (a caller without
``comms:admin`` tried to self-declare ``is_shared=True`` at first
registration -- as of TECH-6002, 2026-09-03, the only production caller of
``register_agent``, ``providers/comms.py``'s ``register`` tool, always
passes ``is_shared_authorized=True``, so this denial is currently
unreachable from the API; it remains a defense-in-depth fail-closed check
for any future caller of ``register_agent`` that doesn't go through that
tool), and ``denied.set_shared_requires_elevated_scope`` (a caller
without ``comms:admin`` tried to use the ``set_agent_shared`` admin
override).

TECH-5703's ``denied.target_agent_retired`` is the one denial that is
audited under ``_deny_agent_retired`` rather than the uniform ``_deny``
above -- it raises the specific, client-visible ``AgentRetiredError``
instead of ``AccessDeniedError`` (see that exception's own docstring for
why this one case gets a specific message).

TECH-5389 PR2's approval-holds pipeline (DESIGN.md §9 Axis 2) retired the
per-message ``denied.boundary_crossing`` denial: a genuine high-risk
verdict now DIVERTS to an ``approval_holds`` row instead of denying (see
``approval.*`` below), and only a scorer INFRASTRUCTURE failure still
denies -- via ``denied.risk_unscored``, folding the former per-message
``denied.ownership_unverified``/``denied.unknown_conversation_type`` causes
into one action, keyed by ``exc.cause`` in the audit detail. New PR2
denials: ``denied.system_message_type`` (an agent tried to post the
service-synthesized ``conversation_opened`` marker directly);
``denied.unknown_hold``/``denied.hold_not_sender`` (uniform,
``comms_get_hold_status``); ``denied.hold_not_owner`` (uniform, the decide
endpoint).

New PR2 mutation actions: ``approval.hold`` (a high-risk verdict created a
hold), ``approval.escalate``/``approval.auto_approve`` (the auto-approver's
inline decision), ``approval.approve``/``approval.reject`` (a human's
decide-endpoint decision), ``approval.expire`` (lazy TTL expiry on touch).

Bypass/best-effort-observability actions are a third category, neither a
mutation nor a denial: they record that a privileged or fire-and-forget
code path was taken, not that anything was created or refused.
``risk.shared_sender_bypass`` (renamed from PR1's still-unrenamed
``agent.boundary_check_bypassed_shared`` — no backwards compatibility,
ratified)/``agent.conversation_open_bypassed_shared`` (a shared
sender/initiator skipped the ownership-boundary check for a
message/conversation-open respectively -- as of TECH-6002, 2026-09-03, a
plain ``comms:write``-scoped caller can self-declare ``is_shared`` and
trigger this too, not only a ``comms:admin``-authorized one -- DESIGN.md
§9), ``agent.reregister_is_shared_ignored`` (a re-registration's
requested ``is_shared`` value diverged from the already-frozen row value
and was silently ignored, per ``is_shared``'s freeze-at-first-registration
rule), and ``approval.notify_failed`` (the post-commit approval notifier
raised — logged, never fails the triggering call).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import hmac
import itertools
import json
import logging
import os
import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal, NamedTuple, NoReturn, Protocol
from urllib.parse import urlsplit

from sqlalchemy import ColumnElement, and_, case, func, literal, not_, or_, select, text, tuple_
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from exceptions import (
    AccessDeniedError,
    AgentAlreadyRegisteredError,
    AgentRetiredError,
    AgentSuspendedError,
    ConversationArchivedError,
    DelegatedDecisionRefusedError,
    DisplayNameCollisionError,
    DocsVerificationFailedError,
    ExternalResolutionError,
    HoldAlreadyDecidedError,
    HoldAwaitingAutoReviewError,
    HoldExpiredError,
    InvalidConversationStateError,
    InvalidExtendError,
    InvalidOwnerReassignmentError,
    InvalidProposalActionError,
    ProposalDecisionValidationError,
    ProposalImmutableError,
    ProposalTargetUnavailableError,
    RateLimitExceededError,
    SchemaVersionMismatchError,
    SiblingIdentityExistsError,
    UnknownConversationTypeError,
)
from models import (
    DECISION_REASON_CODES,
    PROPOSAL_HOLD_LEVELS,
    PROPOSAL_HOLD_STATUSES,
    Agent,
    ApprovalHold,
    AuditLog,
    Conversation,
    Message,
    Participant,
    ProposalHold,
)
from plugins import (
    BARRIER_SENSITIVE_TYPES,
    FINGERPRINT_DIGEST,
    FINGERPRINT_NO_TARGET,
    FINGERPRINT_UNAVAILABLE,
    PROPOSAL_ACTION_ERROR_CODES,
    PROPOSAL_ACTION_ERRORS_ATTR,
    PROPOSAL_SUPPORTED_KINDS_ATTR,
    ActiveChecker,
    ApprovalNotification,
    ApprovalNotifier,
    AutoApprover,
    AutoDecision,
    DocsVerificationContext,
    DocsVerificationInfraError,
    DocsVerificationResult,
    DocsVerifier,
    HoldContext,
    MessageRiskContext,
    ParticipantInfo,
    ProposalApplyOutcome,
    ProposalContext,
    ProposalFingerprint,
    ProposalJudge,
    ProposalTargetError,
    RiskScorer,
    RiskScoringInfraError,
    TaskReplyFact,
    resolve_plugin,
)
from plugins import (
    auto_approver_name as _auto_approver_name,
)
from plugins import (
    docs_verifier_name as _docs_verifier_name,
)
from plugins import (
    notifier_name as _notifier_name,
)
from plugins import (
    risk_scorer_name as _risk_scorer_name,
)
from schemas import (
    CONVERSATION_TYPES,
    MAX_ACCEPTED_TYPE_LENGTH,
    MAX_ACCEPTED_TYPES,
    MAX_CONVERSATION_NAME_LENGTH,
    MAX_DISPLAY_NAME_LENGTH,
    MAX_REGISTERED_SCHEMA_VERSION,
    MESSAGE_TYPES,
    PayloadValidationError,
    validate_payload,
)
from state_machine import (
    is_message_legal,
    resulting_conversation_state,
)
from wake_events import (
    close_wake_sessions_for_conversation,
    record_invite_wake_events,
    record_message_wake_events,
)

# Plain stdlib logging, not structlog/observability.py's event-schema
# helpers: this module's own docstring commits to
# never importing fastmcp, and observability.py's log_* helpers exist for
# the tools-layer request lifecycle (tool_call/auth_flow/scope_denial),
# not an arbitrary service-layer diagnostic. This logger exists solely so
# an ownership-lookup failure's full exception (never persisted to the
# audit_log itself -- see the except block below) still lands somewhere
# (CloudWatch, via the ECS log driver) instead of being silently discarded.
logger = logging.getLogger(__name__)

# Module-level invariant check, not an in-function guard:
# invite()'s schema-version-mismatch denial path (see the comment at its
# _deny_schema_version_mismatch call) computes its audit-detail fields
# ("required_min"/"available_max") correctly only for the direction
# reachable while MAX_REGISTERED_SCHEMA_VERSION == 1. An in-function check
# placed inside that one denial branch would fire only on that one
# authorization path -- writing no audit row and emitting no log for what
# would be a security-relevant deny event, since
# _deny_schema_version_mismatch (which does both) is never reached if this
# check raises first. Checking it here instead means a deploy that ships a
# second schema version without revisiting that comment crash-loops at
# import time, loudly, rather than silently mislabeling an audit row deep
# inside a request. A plain `if`/`raise`, not a bare `assert` -- this
# module already avoids `assert` for invariant checks elsewhere (see the
# "stripped under python -O" comment on the migration-context bind check)
# since an assert would silently vanish under -O, making this check itself
# as fragile as the thing it guards against.
if MAX_REGISTERED_SCHEMA_VERSION != 1:
    raise RuntimeError(
        "invite()'s schema-mismatch audit semantics (service.py) assume "
        "MAX_REGISTERED_SCHEMA_VERSION == 1 -- revisit that call site's audit-field "
        "comment before shipping a second schema version"
    )

# --- Policy constants --------------------------------------------------------

# Default conversation TTL by conversation type.
# Applied when a caller doesn't supply an explicit ``expires_at`` to
# ``start_conversation``. Values chosen to match typical use:
#   open       — scheduling negotiations; a week is already stale
#   asymmetric — cross-owner task delegation; two weeks gives room to breathe
#   internal   — same-owner coordination; a month for longer-running tasks
# The explicit-override parameter exists so tests can construct already-expired
# conversations without sleeping.
CONVERSATION_TTL: dict[str, timedelta] = {
    "open": timedelta(days=7),
    "asymmetric": timedelta(days=14),
    "internal": timedelta(days=30),
}

# Absolute ceiling on a caller-supplied ``expires_at`` override in
# ``start_conversation`` (TECH-5377). Nothing previously bounded how far in
# the future a caller could push this -- an explicit override with no upper
# bound defeats the whole point of a per-type default TTL. 90 days is 3x the
# longest default (``internal``'s 30 days): generous headroom for a
# legitimate long-running override, while still capping the worst case for a
# conversation that's abandoned right after creation and never touched again
# (expiry stays lazy either way -- see ``_maybe_expire`` -- this only bounds
# how long "lazy" can mean). Deliberately NOT a floor: tests construct
# already-expired conversations via an explicit past ``expires_at`` (see
# CONVERSATION_TTL's docstring above), which is intentional test tooling, not
# something this ceiling should reject.
MAX_CONVERSATION_TTL = timedelta(days=90)

# Per-sender rate limits, counted from the messages/conversations tables
# directly (no Redis — DESIGN.md §5: "No Redis until it matters").
MAX_MESSAGES_PER_CONVERSATION_PER_HOUR = 30
MAX_CONVERSATION_STARTS_PER_HOUR = 10
# Board-level, cross-conversation defense-in-depth: the two
# limits above are each scoped to a single conversation (or to opening new
# ones), so a sender could still flood MANY DIFFERENT conversations, each
# comfortably under MAX_MESSAGES_PER_CONVERSATION_PER_HOUR, and disclose or
# probe at a much higher aggregate rate than either limit alone suggests.
# This caps a sender's TOTAL message volume across every conversation
# combined. 120 is deliberately generous relative to the per-conversation
# cap: an agent legitimately juggling several concurrent negotiations at up
# to 30 msgs/hour each in 3-4 conversations stays comfortably under this;
# it exists to catch a sender spraying messages across many conversations
# to evade the per-conversation cap, not to constrain normal multi-
# negotiation traffic.
MAX_MESSAGES_PER_SENDER_PER_HOUR = 120

# Read-path page caps (TECH-5377): previously unbounded -- a long-lived
# conversation's ``get_conversation`` call, or an agent with many unread
# conversations, had no ceiling on rows returned in one response. Both use
# the same "fetch one extra row, trim, report has_more" pattern list_agents
# already established. get_conversation's cap is intentionally far above
# the per-hour message-volume limits above: it bounds one page of a single
# read, not a sender's write rate, and a caller behind by many pages
# (multiple concurrent negotiations, or a long since_seq gap) should still
# get a decently large page rather than needing dozens of round trips.
MAX_MESSAGES_PER_GET_CONVERSATION = 500
MAX_UNREAD_CONVERSATIONS_PER_INBOX = 100
MAX_PENDING_INVITES_PER_INBOX = 100

# TECH-9595: Default automatic 256 KiB serialized message-page budget for
# ``get_conversation``. Paperclip enforces a hard 1,000,000-byte wire cap on
# remote MCP tool responses. Because FastMCP duplicates the tool result in
# TextContent plus structuredContent and text escaping adds overhead, a
# conservative 256 KiB message-page budget leaves ample headroom under the
# 1 MB wire cap.
MAX_BYTES_PER_GET_CONVERSATION = 256 * 1024  # 256 KiB

# TECH-6197: a "fresh" ``get_conversation`` call -- both ``since`` and
# ``since_seq`` omitted -- previously returned the entire message history
# from the beginning. It now defaults to only the last
# GET_CONVERSATION_DEFAULT_LOOKBACK_HOURS of history (plus an anchor-
# triggered context band, see GET_CONVERSATION_DEFAULT_CONTEXT_HOURS below
# and get_conversation's docstring for the exact rule). This default is
# applied ONLY when the caller omits BOTH params -- an explicit `since_seq`
# continuation call with no `since` gets no timestamp bound at all (today's
# behavior, unchanged), and an explicit `since` (e.g. the epoch) is the
# documented escape hatch back to true full history.
GET_CONVERSATION_DEFAULT_LOOKBACK_HOURS = 72
# Default width, in hours, of the anchor-triggered "context" band pulled in
# immediately before the resolved `since` timestamp -- included only when
# at least one message actually falls at/after `since` (the "anchor").
GET_CONVERSATION_DEFAULT_CONTEXT_HOURS = 24
# Upper bound on a caller-supplied `context_hours` -- same rationale as
# MAX_CONVERSATION_TTL: without a ceiling, a caller could turn what's meant
# to be a small "recent context" pull into an unbounded historical scan.
GET_CONVERSATION_MAX_CONTEXT_HOURS = 168  # 7 days

# Approval-holds pipeline (TECH-5389 PR2). TTL/rate-limit values confirmed
# in the plan doc §5. The rate limit is counted from approval_holds.created_at
# per sender -- same table-count pattern as every other rate limit in this
# module (no Redis).
APPROVAL_HOLD_TTL = timedelta(days=7)
MAX_APPROVAL_HOLDS_PER_MINUTE = 25

# RFC 5321 4.5.3.1.3 total-address cap. Hoisted here (Argus round 2,
# TECH-5786 PR follow-up) rather than left as two independently-drifting
# copies -- `lookup_agent_by_email` and `admin_register_agent` both bound
# an email against this same limit, and a drift between them would make an
# `owner_email` that `admin_register_agent` accepts permanently unfindable
# via `lookup_agent_by_email` (which returns `None` for over-cap input).
MAX_LOOKUP_EMAIL_LENGTH = 254

# TECH-5735: invite-holds (ApprovalHold.kind="invite") use fixed sentinel
# values in place of a real message-schema/risk-scorer identifier, since no
# RiskScorer plugin is invoked and there is no real schemas.MessageType for
# "someone is being invited" — see ApprovalHold's class docstring and
# _divert_invite_for_approval.
INVITE_HOLD_MESSAGE_TYPE = "invite"
INVITE_HOLD_SCHEMA_VERSION = 1
# Argus round 2, TECH-5822 SUGGESTION: these two string VALUES are a
# cross-repo audit-vocabulary contract (agent-comms-approvals'
# RHAutoApprover and any consumer of ApprovalHold.risk_reason/scorer_label
# branch on the literal values, not the Python identifier names) -- renaming
# the values themselves is a breaking change requiring coordination with
# that repo, so deliberately NOT done here even though the names now read
# "note"-specific. Since _conversation_has_note_history checks
# BARRIER_SENSITIVE_TYPES (TECH-5822), these values are emitted for ANY
# barrier-sensitive free-text history (today: note or instruction_share),
# not just note history -- the historical name undersells what they cover.
INVITE_HOLD_RISK_REASON = "note_history_requires_approval"
INVITE_HOLD_RISK_SCORER_LABEL = "invite_note_history_v1"

# TECH-5786: the risk_reason a sender's own explicit `review_reason` on
# post_message forces onto the hold, overriding whatever the injected
# RiskScorer verdict was (including None, e.g. in an `internal` conversation
# where the scorer structurally never returns non-None). Distinct from every
# scorer-produced value (e.g. "boundary_crossing") on purpose: an
# AutoApprover that special-cases the scorer's own boundary-crossing reason
# (as RHAutoApprover's chief-of-staff rule does) must not accidentally treat
# an agent-requested review as that case and auto-clear it.
AGENT_REQUESTED_RISK_REASON = "agent_requested"

# Analogous to INVITE_HOLD_RISK_SCORER_LABEL above: an agent-requested hold's
# `risk_scorer` field must not read as the injected RiskScorer's own name
# (e.g. "boundary_v1"), since the scorer itself never emitted this hold --
# that would misattribute it to the scorer's false-positive rate in any
# dashboard grouping by risk_scorer. The scorer's own verdict, if any, is
# preserved separately as `scorer_risk_reason` in the audit detail.
AGENT_REQUESTED_RISK_SCORER_LABEL = "agent_requested"

# The one message type the SERVICE itself synthesizes (the seq-1 marker for
# a diverted conversation opener, schemas.ConversationOpenedV1) -- never
# legal as a caller-supplied message_type (denied.system_message_type,
# below) and exempt from the accepted_types capability gate by construction
# (no code path ever calls _enforce_message_type_accepted against it).
_SYSTEM_MESSAGE_TYPES: frozenset[str] = frozenset({"conversation_opened"})


def _now() -> datetime:
    return datetime.now(UTC)


# --- Audit helpers ------------------------------------------------------------


def _audit(
    session: AsyncSession,
    *,
    actor_sub: str,
    action: str,
    agent_id: uuid.UUID | None = None,
    conversation_id: uuid.UUID | None = None,
    message_id: uuid.UUID | None = None,
    detail: dict[str, Any] | None = None,
    at: datetime | None = None,
) -> None:
    """Stage an append-only audit row (committed by the caller)."""
    kwargs: dict[str, Any] = {
        "actor_sub": actor_sub,
        "action": action,
        "agent_id": agent_id,
        "conversation_id": conversation_id,
        "message_id": message_id,
        "detail": detail,
    }
    if at is not None:
        kwargs["at"] = at
    session.add(AuditLog(**kwargs))


async def _deny(
    session: AsyncSession,
    *,
    actor_sub: str,
    action: str,
    agent_id: uuid.UUID | None = None,
    conversation_id: uuid.UUID | None = None,
    detail: dict[str, Any] | None = None,
) -> NoReturn:
    """Audit a denial, COMMIT it, and raise the uniform ``AccessDeniedError``.

    The commit persists the denial row (and any state already staged on
    the session, e.g. a lazy expiry flip) even though the caller's
    operation fails.
    """
    _audit(
        session,
        actor_sub=actor_sub,
        action=action,
        agent_id=agent_id,
        conversation_id=conversation_id,
        detail=detail,
    )
    await session.commit()
    raise AccessDeniedError(reason=action)


_DENIED_TARGET_AGENT_RETIRED = "denied.target_agent_retired"
# Argus round-4: distinct from `denied.ownership_unverified` (an empty
# owner set from a SUCCESSFUL lookup -- deterministic, will never resolve
# itself) specifically so decide_hold's invite re-validation can tell a
# transient registry outage apart from a permanently-orphaned target. Only
# `_authorize_invite_owner_freeze`'s lookup-EXCEPTION branch uses this;
# `_authorize_conversation_open`'s analogous branch does not, since that
# caller (start_conversation) has no stranded-hold concern to guard
# against -- the whole open attempt just fails and the caller retries.
_DENIED_OWNERSHIP_LOOKUP_FAILED = "denied.ownership_lookup_failed"


async def _deny_agent_retired(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    target_agent_id: uuid.UUID,
) -> NoReturn:
    """Same audit/commit shape as ``_deny``, but for the one case
    (TECH-5703) that gets its own specific, non-uniform error --
    see ``exceptions.AgentRetiredError``'s docstring for why."""
    _audit(
        session,
        actor_sub=actor_sub,
        action=_DENIED_TARGET_AGENT_RETIRED,
        agent_id=agent_id,
        conversation_id=conversation_id,
        detail={"target_agent_id": str(target_agent_id)},
    )
    await session.commit()
    raise AgentRetiredError(reason=_DENIED_TARGET_AGENT_RETIRED)


async def _deny_agent_suspended(
    session: AsyncSession, *, sub: str, agent_id: uuid.UUID
) -> NoReturn:
    """Same audit/commit shape as ``_deny``, but for
    ``exceptions.AgentSuspendedError`` (TECH-5736): a re-registration
    attempt against a suspended ``sub``. ``actor_sub`` is ``sub`` itself --
    this denial fires before any authenticated identity distinct from the
    registering caller is available, the same as every other denial inside
    ``register_agent``."""
    _audit(
        session,
        actor_sub=sub,
        action="denied.reregister_suspended_agent",
        agent_id=agent_id,
        detail={"sub": sub},
    )
    await session.commit()
    raise AgentSuspendedError(sub=sub)


def _is_constraint_violation(exc: IntegrityError, name: str) -> bool:
    """Narrow check that ``exc`` is specifically a violation of the named
    constraint/index ``name``, not merely "some IntegrityError". Postgres
    reports a unique (partial) index's name in the underlying error's
    ``constraint_name`` diagnostic field the same way it would a real named
    constraint. Under this project's driver stack (SQLAlchemy 2.0.x +
    asyncpg), ``exc.orig`` is ``AsyncAdapt_asyncpg_dbapi.IntegrityError``, a
    thin wrapper that only copies ``pgcode``/``sqlstate`` from the real
    ``asyncpg.exceptions.UniqueViolationError`` -- NOT ``constraint_name``.
    The real asyncpg exception (which does carry ``constraint_name``) is
    reachable via ``exc.orig.__cause__``. Check there first, falling back
    to ``exc.orig`` itself in case a different driver/version puts the
    attribute there directly. Deliberately not a blanket catch: any other
    IntegrityError (e.g. a genuinely unrelated constraint) must keep
    propagating as itself.

    Extracted from two near-identical copies (Argus round 2, TECH-5786 PR
    follow-up: ``_is_display_name_index_violation``/``_is_sub_unique_violation``
    differed only in the constraint-name literal) -- a future
    SQLAlchemy/asyncpg change to this extraction logic now only needs one
    fix, not two, closing the risk of one call site silently degrading to a
    bare 500 if only the other copy got updated."""
    cause = getattr(exc.orig, "__cause__", None)
    constraint_name = getattr(cause, "constraint_name", None)
    if constraint_name is None:
        constraint_name = getattr(exc.orig, "constraint_name", None)
    return constraint_name == name


async def _deny_sibling_identity_exists(
    session: AsyncSession,
    *,
    actor_sub: str,
    base_sub: str,
    sub: str,
    existing_agent_keys: list[str | None],
) -> NoReturn:
    """Same audit/commit shape as ``_deny``, but for
    ``exceptions.SiblingIdentityExistsError`` (TECH-5736): about to create a
    brand-new row for ``sub`` while ``base_sub`` already has at least one
    other active identity. DESIGN.md §8 invariant 5 requires every denial to
    be audited, the same as every other fail-closed branch in
    ``register_agent`` -- this one was missed when the check itself was
    added. ``actor_sub`` is an explicit parameter, NOT always ``sub`` itself
    (Argus round 1, TECH-5786 PR follow-up): ``register_agent``'s own call
    site passes ``actor_sub=sub`` (no authenticated identity distinct from
    the registering caller exists at that point), but
    ``admin_register_agent`` reuses this same denial for a PRIVILEGED CALLER
    registering a target ``sub`` on its behalf -- same distinction
    ``_deny_agent_already_registered`` already draws for that function."""
    _audit(
        session,
        actor_sub=actor_sub,
        action="denied.sibling_identity_exists",
        detail={"base_sub": base_sub, "sub": sub, "existing_agent_keys": existing_agent_keys},
    )
    await session.commit()
    raise SiblingIdentityExistsError(base_sub=base_sub, existing_agent_keys=existing_agent_keys)


async def _deny_display_name_collision(
    session: AsyncSession, *, actor_sub: str, display_name: str, existing_subs: list[str]
) -> NoReturn:
    """Same audit/commit shape as ``_deny``, but for
    ``exceptions.DisplayNameCollisionError`` (TECH-5736). The colliding
    ``sub``s are recorded here, server-side only -- see that exception's
    docstring for why they were removed from the client-facing message."""
    _audit(
        session,
        actor_sub=actor_sub,
        action="denied.display_name_collision",
        detail={"display_name": display_name, "colliding_subs": existing_subs},
    )
    await session.commit()
    raise DisplayNameCollisionError(display_name=display_name, existing_subs=existing_subs)


async def _is_active_safe(active_checker: ActiveChecker, sub: str) -> bool:
    """Enforce ``ActiveChecker``'s documented fail-open contract at the seam,
    since the ``Protocol`` itself cannot enforce "must never raise" on
    implementors. A registry-backed checker that raises (timeout, 5xx, bad
    auth) must not take down directory reads or conversation admission --
    worst case is a briefly-visible retired agent, not an outage."""
    try:
        return await active_checker.is_active(sub)
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.warning(
            "active_checker.is_active raised for sub=%r; failing open", sub, exc_info=True
        )
        return True


async def _deny_bad_state(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    current_state: str,
    message_type: str,
) -> NoReturn:
    """Audit + raise the specific (non-uniform) state-machine violation."""
    _audit(
        session,
        actor_sub=actor_sub,
        action="denied.bad_state",
        agent_id=agent_id,
        conversation_id=conversation_id,
        detail={"state": current_state, "message_type": message_type},
    )
    await session.commit()
    raise InvalidConversationStateError(
        f"message type '{message_type}' is not legal while the conversation is '{current_state}'"
    )


async def _deny_archived(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    action: str,
) -> NoReturn:
    """Audit + raise the specific (non-uniform) archived-conversation
    denial (TECH-5887) -- see ``exceptions.ConversationArchivedError``'s
    docstring for why this gets its own message rather than the uniform
    ``AccessDeniedError`` or the state-machine's own
    ``InvalidConversationStateError``. ``action`` distinguishes the call
    site in the audit log (``denied.archived.invite`` /
    ``denied.archived.post_message`` / ``denied.archived.accept`` /
    ``denied.archived.decide_hold``) --
    unlike ``_deny_bad_state``, which records the blocked message TYPE in
    ``detail`` instead of varying the action name, there is no message type
    to vary on for ``invite``/``accept``, so the action name itself carries
    which tool was blocked.
    """
    _audit(
        session,
        actor_sub=actor_sub,
        action=action,
        agent_id=agent_id,
        conversation_id=conversation_id,
    )
    await session.commit()
    raise ConversationArchivedError(
        "conversation_archived: this conversation has been archived and no longer "
        "accepts write operations"
    )


async def _deny_rate_limited(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    limit_name: str,
    message: str,
) -> NoReturn:
    _audit(
        session,
        actor_sub=actor_sub,
        action="denied.rate_limited",
        agent_id=agent_id,
        conversation_id=conversation_id,
        detail={"limit": limit_name},
    )
    await session.commit()
    raise RateLimitExceededError(message, reason=limit_name)


async def _deny_schema_version_mismatch(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    participant_ids: list[uuid.UUID],
    required_min: int,
    available_max: int,
) -> NoReturn:
    """Audit + raise the schema-version-mismatch denial.

    ``required_min``/``available_max`` carry different underlying
    computations at this function's two call sites —
    ``start_conversation`` passes the negotiated-set's
    ``max(min_schema_version)``/clamped-``min(max_schema_version)``
    (see ``_negotiate_schema_version``), while ``invite`` passes a single
    new target's own ``min_schema_version``/the conversation's already-
    pinned version (see ``_conversation_pinned_schema_version``). Both are
    still "the floor that was required" vs. "the ceiling that was
    available" in the audit record, which is why one field pair covers
    both — but the two call sites are NOT computing the same thing, so
    don't assume ``required_min``/``available_max`` are directly
    comparable in the audit trail across a start-vs-invite denial without
    checking which call site produced the row.

    The exact values are recorded in the audit detail (server-side only)
    but deliberately NOT included in the raised message: unlike
    ``UnknownConversationTypeError``'s fixed ``CONVERSATION_TYPES`` vocabulary,
    an agent's registered ``[min, max]``
    range is its own per-agent state -- an initiator could otherwise
    recover a target's exact range by varying its own declared range
    across repeated ``start_conversation``/``invite`` calls and bisecting
    on which side of the mismatch it lands.
    """
    _audit(
        session,
        actor_sub=actor_sub,
        action="denied.schema_version_mismatch",
        agent_id=agent_id,
        conversation_id=conversation_id,
        detail={
            "participant_agent_ids": [str(p) for p in participant_ids],
            "required_min": required_min,
            "available_max": available_max,
        },
    )
    await session.commit()
    raise SchemaVersionMismatchError(
        "schema_version_mismatch: no wire schema version is supported by "
        "every participant in this conversation"
    )


async def _negotiate_schema_version(
    session: AsyncSession, *, actor_sub: str, initiator: Agent, targets: list[Agent]
) -> int:
    """Compute the highest wire schema version every participant mutually
    supports, refusing to open the conversation if no such version exists.

    Schema-version capability negotiation, evaluated once at ``start_conversation``
    (a fresh participant set is only ever assembled here, not on every later
    message — a message's own per-message ``schema_version`` field is the
    sibling agent-local defense-in-depth layer's concern, not this one's).

    Combined refuse-vs-degrade rule: the candidate version is the lowest
    common denominator (``min`` of every participant's declared
    ``max_schema_version``), clamped down to
    ``schemas.MAX_REGISTERED_SCHEMA_VERSION`` — the highest version this
    board's own code actually implements. Without that clamp, two agents
    that both legitimately declare a ``max_schema_version`` above what the
    board supports would negotiate to a version nothing can validate
    payloads against, turning a board capability limit into a confusing
    ``PayloadValidationError`` on the very next line. If
    the clamped candidate is still >= every participant's declared
    ``min_schema_version`` (i.e. it falls inside every participant's
    ``[min, max]`` range), the conversation degrades to it. Otherwise there
    is no version at all that every participant can correctly interpret
    (or that the board itself supports), and opening is refused entirely
    (``SchemaVersionMismatchError``).
    """
    participants = [initiator, *targets]
    negotiated_version = min(
        min(p.max_schema_version for p in participants), MAX_REGISTERED_SCHEMA_VERSION
    )
    required_floor = max(p.min_schema_version for p in participants)
    if required_floor > negotiated_version:
        await _deny_schema_version_mismatch(
            session,
            actor_sub=actor_sub,
            agent_id=initiator.id,
            conversation_id=None,
            participant_ids=[p.id for p in participants],
            required_min=required_floor,
            available_max=negotiated_version,
        )
    return negotiated_version


async def _deny_bad_schema(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    message_type: str,
    exc: PayloadValidationError,
) -> NoReturn:
    _audit(
        session,
        actor_sub=actor_sub,
        action="denied.bad_schema",
        agent_id=agent_id,
        conversation_id=conversation_id,
        detail={"message_type": message_type},
    )
    await session.commit()
    raise exc


async def _verify_docs_message(
    session: AsyncSession,
    *,
    actor_sub: str,
    sender_agent_id: uuid.UUID,
    sender_sub: str,
    conversation_id: uuid.UUID | None,
    message_type: str,
    payload: dict[str, Any],
    docs_verifier: DocsVerifier,
) -> None:
    """TECH-5998: for a ``docs``-type message ONLY, run the configured
    ``plugins.DocsVerifier`` before the ordinary structural approval
    pipeline (``_check_boundary_crossing``/``_score_message_risk``) even
    sees it — see ``plugins.DocsVerifier``'s own docstring for why this is
    a distinct stage rather than folded into ``RiskScorer``, and why a
    verified message still goes on to that pipeline afterward (this
    function answers "is the summary true and clean," never "is the
    recipient allowed to have it").

    A no-op for every other ``message_type`` — this stage exists
    exclusively for ``docs``, unlike ``_score_message_risk``, which runs
    for every message type and privately no-ops for non-sensitive ones.

    Mirrors ``_score_message_risk``'s fail-closed contract for
    infrastructure failures: a raised ``DocsVerificationInfraError`` denies
    via the uniform ``_deny`` path (this is an availability problem, not
    something the sender can fix by rewording), while a computed
    ``verified=False`` verdict denies via ``_deny_docs_unverified``
    instead, raising the specific, caller-visible
    ``DocsVerificationFailedError`` — a content-correctness problem the
    sender CAN fix (mirrors ``_deny_bad_schema``'s posture toward a
    caller-visible ``PayloadValidationError``, not ``_deny``'s uniform,
    deliberately-vague ``AccessDeniedError``).
    """
    if message_type != "docs":
        return

    ctx = DocsVerificationContext(
        sender_agent_id=sender_agent_id,
        sender_sub=sender_sub,
        conversation_id=conversation_id,
        payload=payload,
    )
    try:
        result = await docs_verifier.verify(ctx)
    except DocsVerificationInfraError as exc:
        logger.warning("docs verifier infrastructure failure: %s", exc.cause, exc_info=True)
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.docs_verification_unscored",
            agent_id=sender_agent_id,
            conversation_id=conversation_id,
            detail={"cause": exc.cause, "docs_verifier": _docs_verifier_name(docs_verifier)},
        )

    if not result.verified:
        await _deny_docs_unverified(
            session,
            actor_sub=actor_sub,
            agent_id=sender_agent_id,
            conversation_id=conversation_id,
            result=result,
            docs_verifier=docs_verifier,
        )


async def _deny_docs_unverified(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    result: DocsVerificationResult,
    docs_verifier: DocsVerifier,
) -> NoReturn:
    """Mirrors ``_deny_bad_schema``'s shape exactly: audit, commit, then
    raise a specific, caller-visible error rather than the uniform
    ``AccessDeniedError`` -- see ``DocsVerificationFailedError``'s
    docstring for why.

    ``result.reason`` comes from the pluggable, deploy-side ``DocsVerifier``
    and is the one part of this denial that reaches the MCP caller verbatim
    (TECH-5998 Argus round-2 SUGGESTION / round-3 BLOCKING): a privileged
    cross-account verifier that accidentally embeds document content in
    ``reason`` would otherwise turn this into a cross-tenant read oracle
    over the MCP channel. Truncated and defaulted once, here, at the single
    choke point both the audit detail and the caller-visible exception
    message read from -- not enforced at the ``DocsVerificationResult``
    schema level, since a well-behaved verifier's own vocabulary is
    documented, not type-checked."""
    safe_reason = (result.reason or "unspecified")[:200]
    _audit(
        session,
        actor_sub=actor_sub,
        action="denied.docs_unverified",
        agent_id=agent_id,
        conversation_id=conversation_id,
        detail={
            # Spread FIRST, fixed keys last (Argus round 1, BLOCKING): a
            # pluggable, deploy-side DocsVerifier's own `detail` dict is
            # less trusted than this function's own audit fields -- if the
            # spread came last, a verifier returning
            # detail={"reason": ..., "docs_verifier": ...} could silently
            # overwrite this audit row's authoritative reason/verifier
            # name, forging its own denial record.
            **(result.detail or {}),
            "reason": safe_reason,
            "docs_verifier": _docs_verifier_name(docs_verifier),
        },
    )
    await session.commit()
    raise DocsVerificationFailedError(
        f"docs message failed verification: {safe_reason}",
        reason=safe_reason,
    )


async def _deny_if_system_message_type(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    message_type: str,
) -> None:
    """Deny a caller-supplied ``message_type`` that is service-synthesized-only.

    Without this, an agent could forge the board's own
    ``conversation_opened`` "opened pending approval" marker (TECH-5389
    PR2 §6) -- a deliberately tiny resurrection of an earlier plan's
    mint-gate mechanic, scoped to this one system marker type.
    """
    if message_type in _SYSTEM_MESSAGE_TYPES:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.system_message_type",
            agent_id=agent_id,
            conversation_id=conversation_id,
            detail={"message_type": message_type},
        )


async def _deny_rate_limited_holds(
    session: AsyncSession, *, actor_sub: str, sender_agent_id: uuid.UUID
) -> None:
    """Hold-creation rate limit (TECH-5389 PR2) -- distinct from every
    other rate limit in this module: it counts ``approval_holds`` rows, not
    ``messages``/``conversations`` rows. Never part of the divert-don't-deny
    reversal -- a sender flooding the human approval queue is still capped.

    At MAX_APPROVAL_HOLDS_PER_MINUTE=25 (TECH-7591; originally 2), the cap
    is a rolling 25 holds per minute per sender with no separate hourly hold
    cap (~1500/hour sustained). The 120/hour MAX_MESSAGES_PER_SENDER_PER_HOUR
    cap counts only committed Message rows; pending or rejected message holds
    and invite holds do not consume it."""
    one_minute_ago = _now() - timedelta(minutes=1)
    count = (
        await session.execute(
            select(func.count())
            .select_from(ApprovalHold)
            .where(
                ApprovalHold.sender_agent_id == sender_agent_id,
                ApprovalHold.created_at > one_minute_ago,
            )
        )
    ).scalar_one()
    if count >= MAX_APPROVAL_HOLDS_PER_MINUTE:
        await _deny_rate_limited(
            session,
            actor_sub=actor_sub,
            agent_id=sender_agent_id,
            conversation_id=None,
            limit_name="approval_holds_per_minute",
            message=(
                f"rate_limited: at most {MAX_APPROVAL_HOLDS_PER_MINUTE} approval holds per minute"
            ),
        )


# --- Lookups -------------------------------------------------------------------


async def _find_agent_by_id(session: AsyncSession, agent_id: uuid.UUID) -> Agent | None:
    return (await session.execute(select(Agent).where(Agent.id == agent_id))).scalar_one_or_none()


async def get_agent_by_sub(session: AsyncSession, sub: str) -> Agent | None:
    """Resolve a caller's verified ``sub`` to their board ``Agent`` row, or ``None``.

    The tools layer (stage 3) calls this on every tool except
    ``register_agent`` to turn the caller's raw token subject into the
    ``agent_id`` every other function in this module expects. Read-only,
    no denial/audit path, and no board-``status`` gating here — "this sub
    has never registered" is not a conversation-authorization decision (it
    is folded into the uniform ``AccessDeniedError`` nowhere else in this
    module), so the tools layer is expected to surface it as its own
    explicit "call comms_register first" error rather than the uniform
    denial, which is about conversation access, not board admission.
    """
    return (await session.execute(select(Agent).where(Agent.sub == sub))).scalar_one_or_none()


def _agent_key_from_sub(sub: str, base_sub: str) -> str | None:
    """Recover the ``agent_key`` half of a composed board identity.

    Inverse of ``providers.comms._compose_sub``: ``sub`` is either exactly
    ``base_sub`` (no ``agent_key`` was given) or ``f"{base_sub}::{agent_key}"``
    -- both ``base_sub`` and ``agent_key`` are validated elsewhere to never
    contain ``"::"`` themselves, so this split is unambiguous. Used only to
    render existing sibling identities back into a human-readable error
    (``SiblingIdentityExistsError``) or diagnostic responses -- never for
    any authorization decision.
    """
    if sub == base_sub:
        return None
    return sub[len(base_sub) + 2 :]


async def list_sibling_identities(
    session: AsyncSession, *, base_sub: str, exclude_sub: str
) -> list[dict[str, Any]]:
    """List sibling identities registered under the same base_sub.

    Returns a minimal projection (``agent_key``, ``sub``, ``display_name``,
    ``status``) for all agent rows matching ``base_sub`` or
    ``f"{base_sub}::"`` (with ``autoescape=True`` to prevent wildcard
    injection from IdP-controlled claims containing ``%`` or ``_``),
    excluding ``exclude_sub``. Ordered by ``sub``.

    A sequential scan on this small table is the accepted, documented
    tradeoff (a prefix index was previously added and removed as dead weight
    for this exact predicate shape in migration a45f344c9c00).
    """
    stmt = (
        select(Agent.sub, Agent.display_name, Agent.status)
        .where(
            Agent.sub != exclude_sub,
            or_(
                Agent.sub == base_sub,
                Agent.sub.startswith(f"{base_sub}::", autoescape=True),
            ),
        )
        .order_by(Agent.sub)
    )
    rows = (await session.execute(stmt)).all()
    return [
        {
            "agent_key": _agent_key_from_sub(row.sub, base_sub),
            "sub": row.sub,
            "display_name": row.display_name,
            "status": row.status,
        }
        for row in rows
    ]


async def _fk_safe_agent_id(session: AsyncSession, agent_id: uuid.UUID) -> uuid.UUID | None:
    """Return ``agent_id`` iff it references a real ``Agent`` row, else ``None``.

    ``audit_log.agent_id`` is FK-constrained to ``agents.id``. Most denial
    paths only ever see an ``agent_id`` that already passed through
    ``_require_active_agent`` (so it is always FK-safe by construction),
    but the "not a participant at all" branches below can be reached with
    a caller-presented ``agent_id`` that was never resolved against the
    ``agents`` table at all (e.g. a spoofed/garbage id) — inserting THAT
    into ``audit_log.agent_id`` would raise a ``ForeignKeyViolationError``
    and turn a graceful denial into a crash. This check keeps the denial
    graceful; the raw attempted id is still captured in ``detail`` by the
    caller so the audit trail doesn't lose it.
    """
    exists = (
        await session.execute(select(Agent.id).where(Agent.id == agent_id))
    ).scalar_one_or_none()
    return exists


async def _find_conversation(
    session: AsyncSession, conversation_id: uuid.UUID, *, for_update: bool = False
) -> Conversation | None:
    stmt = select(Conversation).where(Conversation.id == conversation_id)
    if for_update:
        stmt = stmt.with_for_update()
    return (await session.execute(stmt)).scalar_one_or_none()


async def _find_participant(
    session: AsyncSession, conversation_id: uuid.UUID, agent_id: uuid.UUID
) -> Participant | None:
    return (
        await session.execute(
            select(Participant).where(
                Participant.conversation_id == conversation_id,
                Participant.agent_id == agent_id,
            )
        )
    ).scalar_one_or_none()


async def _conversation_pinned_schema_version(
    session: AsyncSession, conversation_id: uuid.UUID
) -> int:
    """The wire schema version this conversation was negotiated/pinned to.

    Schema-version capability negotiation: rather than a separate persisted
    ``Conversation`` column, the pin is durably recoverable from the
    conversation's own append-only seq-1 ``Message.schema_version`` —
    ``start_conversation`` always writes the negotiated version there (see
    its own docstring), and that row is never updated/deleted. Used by
    ``invite`` to re-check a new participant against the already-pinned
    version, closing the gap where inviting could otherwise admit a
    participant whose declared range excludes it.

    Raises ``RuntimeError`` (an internal invariant violation, mapped to
    the generic ToolError at the tools boundary — see
    ``_map_service_errors``'s docstring) if the seq-1 row is somehow
    missing — every conversation this function is ever called on already
    passed ``_load_participant_for_transition``, which requires the
    conversation to exist, and ``start_conversation`` always writes seq-1
    atomically with the conversation row itself. Prefer
    this explicit, diagnosable failure over ``scalar_one()``'s
    ``NoResultFound`` leaking out as an unmapped internal error).
    """
    result = (
        await session.execute(
            select(Message.schema_version).where(
                Message.conversation_id == conversation_id, Message.seq == 1
            )
        )
    ).scalar_one_or_none()
    if result is None:
        raise RuntimeError(
            f"invariant violation: conversation {conversation_id} has no seq-1 message"
        )
    return result


def _maybe_expire(session: AsyncSession, actor_sub: str, conversation: Conversation) -> None:
    """Lazily flip an over-deadline 'active' conversation to 'expired'.

    Persisted by whatever commit the caller performs next (a denial's
    commit, or the operation's own success commit).
    """
    if conversation.state == "active" and conversation.expires_at <= _now():
        conversation.state = "expired"
        _audit(
            session,
            actor_sub=actor_sub,
            action="conversation.expire",
            conversation_id=conversation.id,
        )


async def _find_hold(
    session: AsyncSession, hold_id: uuid.UUID, *, for_update: bool = False
) -> ApprovalHold | None:
    stmt = select(ApprovalHold).where(ApprovalHold.id == hold_id)
    if for_update:
        # Argus round-1 BLOCKING catch (TOCTOU in decide_hold): without this
        # lock, two concurrent decide requests for the same hold can both
        # read status='pending_human' before either acquires the
        # conversation lock further down, both pass the status guard, and
        # both insert a message. Locking the hold row itself at fetch time
        # serializes concurrent decisions on the SAME hold.
        stmt = stmt.with_for_update()
        # Argus round-4 BLOCKING catch: this session factory sets
        # expire_on_commit=False (db.py), so re-calling this with the SAME
        # hold_id already in the identity map (e.g. decide_hold's
        # concurrent-resolution re-acquire, after an intervening commit)
        # would otherwise hand back the cached Python object UNCHANGED --
        # the `FOR UPDATE` still executes and blocks at the DB level, but
        # the row's ACTUAL current column values never make it back into
        # the object, silently defeating any "is it still pending_human"
        # check a caller does against the returned row.
        stmt = stmt.execution_options(populate_existing=True)
    return (await session.execute(stmt)).scalar_one_or_none()


def _maybe_expire_hold(session: AsyncSession, actor_sub: str, hold: ApprovalHold) -> None:
    """Lazily flip an over-TTL ``pending_auto``/``pending_human`` hold to
    ``expired`` on next touch (``comms_get_hold_status``, the decide
    endpoint, or ``GET /approvals/pending`` -- mirrors
    ``_maybe_expire``'s conversation-level lazy-expiry pattern). No
    scheduler/sweep exists in this codebase (TECH-5378) -- expiry is only
    ever observed by whichever caller happens to touch the row next."""
    if hold.status in ("pending_auto", "pending_human") and hold.expires_at <= _now():
        hold.status = "expired"
        _audit(
            session,
            actor_sub=actor_sub,
            action="approval.expire",
            conversation_id=hold.conversation_id,
            detail={"hold_id": str(hold.id)},
        )


def _hold_dict(hold: ApprovalHold) -> dict[str, Any]:
    result: dict[str, Any] = {
        "hold_id": str(hold.id),
        "conversation_id": str(hold.conversation_id),
        "kind": hold.kind,
        "status": hold.status,
        "risk_reason": hold.risk_reason,
        "created_at": _iso(hold.created_at),
        "expires_at": _iso(hold.expires_at),
    }
    if hold.decided_at is not None:
        result["decided_at"] = _iso(hold.decided_at)
    if hold.decision_reason is not None:
        result["decision_reason"] = hold.decision_reason
    if hold.message_id is not None:
        result["message_id"] = str(hold.message_id)
    if hold.target_agent_id is not None:
        result["target_agent_id"] = str(hold.target_agent_id)
    return result


async def _require_active_agent(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
) -> Agent:
    """Resolve ``agent_id`` to its board-ACTIVE ``Agent``, or deny (uniform).

    Used on the *initiating* side of writes (starting a conversation,
    inviting, posting) — see the module docstring's judgment-call note on
    why this check is deliberately skipped for accept/decline/leave.
    """
    agent = await _find_agent_by_id(session, agent_id)
    if agent is None or agent.status != "active":
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.unknown_agent",
            agent_id=agent.id if agent else None,
        )
    return agent


async def _load_participant_for_transition(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    required_status: str,
    for_update: bool = False,
) -> tuple[Conversation, Participant]:
    """Load a conversation + the caller's participant row, requiring an
    EXACT current participant status; apply lazy expiry; deny (uniform)
    on every other outcome.

    Every failure — no such conversation, no participant row, or a
    participant row in any status other than ``required_status`` —
    raises the identical ``AccessDeniedError``. The audit ``action`` still
    distinguishes "not a participant at all" (``denied.not_member``) from
    "participant, but in the wrong status" (``denied.wrong_state.
    <current_status>``), per the module docstring's audit contract.
    """
    conversation = await _find_conversation(session, conversation_id, for_update=for_update)
    participant = (
        await _find_participant(session, conversation_id, agent_id) if conversation else None
    )
    if conversation is None or participant is None:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.not_member",
            agent_id=await _fk_safe_agent_id(session, agent_id),
            conversation_id=conversation.id if conversation else None,
            detail={"attempted_agent_id": str(agent_id)},
        )
    _maybe_expire(session, actor_sub, conversation)
    if participant.status != required_status:
        await _deny(
            session,
            actor_sub=actor_sub,
            action=f"denied.wrong_state.{participant.status}",
            agent_id=agent_id,
            conversation_id=conversation.id,
            detail={"required_status": required_status, "current_status": participant.status},
        )
    return conversation, participant


async def _load_participant_for_read(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    allow_terminal_status: bool = False,
) -> tuple[Conversation, Participant]:
    """Load a conversation + participant for ``get_conversation``.

    Unlike ``_load_participant_for_transition``, an ``invited`` participant
    is NOT denied here — ``get_conversation`` itself decides what an
    ``invited`` caller may see (metadata only). Only "no participant row"
    and "left"/"declined" are denied, identically to non-membership --
    unless ``allow_terminal_status`` is set, in which case a "left"/
    "declined" participant is treated the same as any other member instead
    of being denied (TECH-5903 Phase B, Argus round-2 BLOCKING catch: the
    subscribe-authorization unsubscribe path needs to tolerate a departed
    participant cleaning up its own stale subscription, which this
    function's default terminal-status denial otherwise makes impossible —
    see ``resolve_conversation_participant``).
    """
    conversation = await _find_conversation(session, conversation_id)
    participant = (
        await _find_participant(session, conversation_id, agent_id) if conversation else None
    )
    if conversation is None or participant is None:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.not_member",
            agent_id=await _fk_safe_agent_id(session, agent_id),
            conversation_id=conversation.id if conversation else None,
            detail={"attempted_agent_id": str(agent_id)},
        )
    if participant.status in ("left", "declined") and not allow_terminal_status:
        await _deny(
            session,
            actor_sub=actor_sub,
            action=f"denied.wrong_state.{participant.status}",
            agent_id=agent_id,
            conversation_id=conversation.id,
            detail={"current_status": participant.status},
        )
    _maybe_expire(session, actor_sub, conversation)
    return conversation, participant


# --- Policy seams --------------------------------------------------------------


async def _owner_sets_for(
    agents: list[Agent], ownership_client: OwnershipClient
) -> tuple[dict[uuid.UUID, frozenset[str]], dict[uuid.UUID, bool]]:
    """Resolve each agent's verified owner set and ``is_shared`` flag, one
    lookup at a time.

    Sequential, not concurrent (e.g. via ``asyncio.gather``):
    ``AgentTableOwnershipClient.get_agent_owners`` shares this call's
    ``AsyncSession``, which SQLAlchemy's ``AsyncSession`` does not support
    across concurrent coroutines.

    Returns ``(owner_sets, is_shared_by_id)`` so callers needing an
    individual participant's ``is_shared`` flag (e.g. the initiator) can
    reuse this single pass instead of issuing a second lookup.

    Callers MUST fail closed on any exception raised here (see
    ``OwnershipClient``'s docstring) - this helper does not catch.
    """
    owner_sets: dict[uuid.UUID, frozenset[str]] = {}
    is_shared_by_id: dict[uuid.UUID, bool] = {}
    for agent in agents:
        info = await ownership_client.get_agent_owners(agent.id)
        owner_sets[agent.id] = frozenset(info.get("owners") or [])
        is_shared_by_id[agent.id] = bool(info.get("is_shared"))
    return owner_sets, is_shared_by_id


def _pairwise_admitted(
    conversation_type: str,
    participants: list[Agent],
    owner_sets: dict[uuid.UUID, frozenset[str]],
    is_shared_by_id: dict[uuid.UUID, bool],
) -> bool:
    """Pure pairwise decision given already-resolved owner sets — every pair
    must independently satisfy the type's predicate (no star-topology
    exception: A-B and B-C admitted doesn't imply A-C is).

    For ``asymmetric``, a pair where EITHER side is ``is_shared`` is
    admitted regardless of owner-set overlap (Argus round 1, TECH-5786 PR
    follow-up): the bypass must apply PER PAIR, not to the whole
    participant set via a single ``any(is_shared_by_id.values())`` check
    at the call site -- a multi-target conversation with one shared target
    and one unrelated non-shared target (fully disjoint owners) must still
    deny that second pair, even though the first pair is legitimately
    bypassed. ``is_shared_by_id`` is ignored for ``internal`` (already
    hard-denied for any ``is_shared`` participant before this function is
    ever called), but still REQUIRED, not defaulted (Argus round 2,
    TECH-5786 PR follow-up): a future ``asymmetric`` caller that omits it
    would otherwise silently lose the per-pair bypass rather than fail
    loudly.
    """
    pairs = itertools.combinations(participants, 2)
    if conversation_type == "internal":
        return all(owner_sets[a.id] == owner_sets[b.id] for a, b in pairs)
    # asymmetric: exactly may_assign's owner-set-intersection predicate,
    # applied pairwise (this is the reuse the ticket calls out — one
    # predicate, not two independently-drifting implementations of
    # "do these owner sets intersect") — except a pair with a shared
    # participant, which bypasses the predicate entirely for that pair.
    return all(
        is_shared_by_id.get(a.id, False)
        or is_shared_by_id.get(b.id, False)
        or may_assign(owner_sets[a.id], owner_sets[b.id])
        for a, b in pairs
    )


def may_invite(inviter_participant_status: str) -> bool:
    """v1 invite policy: any ACTIVE member may invite.

    Deliberately a plain predicate over just the inviter's participant
    status (not the whole ``Participant``/``Conversation`` objects) so it
    stays trivial to unit-test and to tighten later (e.g. owner-only
    invites) as a policy change, not a migration — DESIGN.md §4/§10.
    """
    return inviter_participant_status == "active"


def may_rename(participant_status: str) -> bool:
    """v1 rename policy: any ACTIVE participant may rename the conversation.

    Mirrors ``may_invite`` above -- a plain status predicate, deliberately
    not owner-gated (DESIGN.md §4), kept trivial to unit-test and to
    tighten later as a policy change, not a migration.
    """
    return participant_status == "active"


def may_extend(participant_status: str) -> bool:
    """v1 extend policy: any ACTIVE member may extend conversation expiry.

    Deliberately a plain predicate over just the participant's status
    (not the whole ``Participant``/``Conversation`` objects) so it stays
    trivial to unit-test and to tighten later (e.g. owner-only extends)
    as a policy change, not a migration — mirroring ``may_invite``.
    """
    return participant_status == "active"


def may_reopen(participant_role: str, participant_status: str) -> bool:
    """v1 reopen policy: ONLY the conversation's ``owner`` role, and only
    while currently ``active``. Deliberately narrower than
    ``may_invite``/``may_rename``/``may_extend`` (all "any active member") --
    reopen is the only board operation that REVERSES another participant's
    explicit terminal decision. After confirm/task_complete/task_decline/
    task_cancel, every participant's Participant.status stays "active"
    (only decline's cascade sets the decliner's own row to "declined"), so
    "any active participant" would let a non-owner member reverse an
    owner-only task_cancel with no consent check. Owner-only closes this
    without a second policy axis. Note this takes role AND status, unlike
    the other three predicates -- role is load-bearing here.
    """
    return participant_role == "owner" and participant_status == "active"


# --- Serialization helpers ------------------------------------------------------


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt is not None else None


def _agent_public(agent: Agent) -> dict[str, Any]:
    """Directory projection — compact AXI fields, no ``owner_sub`` leak."""
    return {
        "agent_id": str(agent.id),
        "sub": agent.sub,
        "display_name": agent.display_name,
        "owner_email": agent.owner_email,
        "accepted_types": list(agent.accepted_types),
        "status": agent.status,
        "is_shared": agent.is_shared,
    }


def _conversation_dict(conversation: Conversation) -> dict[str, Any]:
    # Project the reconciled logical state, not necessarily the raw
    # column: a conversation past expires_at stays stored as "active"
    # until the next lazy-expiry touch (_maybe_expire), and read-only
    # paths (list_conversations, inbox) never make that touch themselves.
    # This is read-only display, not a mutation -- no audit row, no
    # commit, no change to the ORM object itself. A no-op for any caller
    # that already ran _maybe_expire (get_conversation, post_message,
    # etc.), since conversation.state is already "expired" there.
    state = conversation.state
    if state == "active" and conversation.expires_at <= _now():
        state = "expired"
    return {
        "conversation_id": str(conversation.id),
        "name": conversation.name,
        "type": conversation.type,
        "state": state,
        "created_by": str(conversation.created_by),
        "expires_at": _iso(conversation.expires_at),
        "created_at": _iso(conversation.created_at),
        # TECH-5887: independent of `state` above -- see
        # models.Conversation.archived_at's docstring. Included in every
        # projection that uses this helper (get_conversation,
        # list_conversations, inbox), so a caller can always tell an
        # archived conversation apart from an active one without a
        # dedicated lookup.
        "archived": conversation.archived_at is not None,
        "archived_at": _iso(conversation.archived_at),
    }


def _message_dict(message: Message, sender_sub: str) -> dict[str, Any]:
    return {
        "seq": message.seq,
        "sender_agent_id": str(message.sender_id),
        "sender_sub": sender_sub,
        "type": message.type,
        "schema_version": message.schema_version,
        "payload": message.payload,
        "created_at": _iso(message.created_at),
    }


def _message_serialized_bytes(msg_dict: dict[str, Any]) -> int:
    """Return conservative serialized byte size of a message dictionary.

    Uses standard ``json.dumps`` with default ``ensure_ascii=True``, producing
    an ASCII representation whose character length equals its byte size (TECH-9595).
    """
    return len(json.dumps(msg_dict, ensure_ascii=True))


# --- Board admission -----------------------------------------------------------


def validate_schema_version_range(min_schema_version: int, max_schema_version: int) -> None:
    """Shared schema-version-range validation for a declared range.

    Called from BOTH ``register_agent`` (below) and the ``comms_register``
    tool layer (``providers/comms.py``) so tightening this rule in one
    place tightens it everywhere, rather than the two independent guards
    silently drifting apart. Raises ``ValueError`` — a
    plain input-validation failure, not an authorization decision.
    """
    if min_schema_version < 1:
        raise ValueError("min_schema_version must be >= 1")
    if min_schema_version > max_schema_version:
        raise ValueError("min_schema_version must be <= max_schema_version")


def validate_conversation_name(name: str | None) -> str | None:
    """Shared validation for the optional ``conversations.name`` label.

    Called from BOTH ``start_conversation``/``rename_conversation`` (below)
    and the tool layer (``providers/comms.py``) as a pre-check -- same
    reasoning as ``validate_schema_version_range`` above: one place to
    tighten, not two independently-drifting guards. ``None`` passes through
    unchanged (an omitted name stays ``NULL``, never synthesized -- see
    DESIGN.md §5). Raises ``ValueError`` for malformed input: empty after
    stripping surrounding whitespace, over ``MAX_CONVERSATION_NAME_LENGTH``
    characters, or containing an ASCII control character (mirrors
    ``providers.comms._validate_agent_key``'s control-character loop, but
    deliberately does NOT reuse that function's ``[A-Za-z0-9._-]`` allowlist
    -- a human-facing label needs spaces/punctuation/non-ASCII).
    """
    if name is None:
        return None
    name = name.strip()
    if not name:
        raise ValueError("name must be non-empty if provided")
    if len(name) > MAX_CONVERSATION_NAME_LENGTH:
        raise ValueError(f"name exceeds {MAX_CONVERSATION_NAME_LENGTH} characters")
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ValueError("name must not contain control characters")
    return name


def _validate_display_name_and_accepted_types(
    display_name: str, accepted_types: list[str] | None
) -> tuple[str, list[str] | None]:
    """Shared input validation for ``display_name``/``accepted_types``,
    factored out of ``register_agent`` so ``admin_register_agent`` (the
    on-behalf-of path) enforces the identical rules rather than a
    hand-copied, driftable duplicate. Returns ``(display_name,
    normalized_types)`` -- stripped/deduped/sorted, same shape both
    callers persist. Raises ``ValueError``/``UnknownConversationTypeError``
    exactly as ``register_agent``'s docstring documents; see that
    docstring for the full validation-order rationale (cap checks run
    BEFORE computing ``unknown_types``, so an over-sized/over-long input
    can never get echoed back verbatim in the error message).

    Three distinct shapes now (TECH-5822 follow-up: opt-out
    accepted_types), not two -- this is the one place all three are
    resolved, so ``register_agent``/``admin_register_agent`` never have to
    duplicate this distinction:

    - ``None`` (the caller omitted the parameter entirely): passed straight
      through as ``None``, with NO validation performed at all. This is
      not "accept everything" by itself -- it means "no change requested",
      and it is ``register_agent``'s job (not this function's) to resolve
      that into either "use the accept-everything default" (first
      registration) or "leave the existing row's accepted_types alone"
      (re-registration). Collapsing ``None`` into ``[]`` here would erase
      that distinction before the caller who actually needs it ever sees it.
    - ``[]`` (explicitly passed empty): the opt-out "accept every message
      type" sentinel itself -- returned as-is, no per-entry/unknown-type
      checks (there is nothing to check).
    - non-empty list: goes through the full count/length/known-type
      validation and is narrowed to that explicit, restricting set,
      exactly as before this follow-up.

    See ``_enforce_message_type_accepted`` for the corresponding
    enforcement-side change, and this module's own docstring / DESIGN.md's
    "Capability gate: accepted_types" section for why empty-list-means-
    everything (rather than a wildcard string literal like ``"*"``) was
    chosen: it requires no addition to ``MESSAGE_TYPES``' vocabulary, needs
    no carve-out in the unknown-types check below, and automatically
    covers any FUTURE message type with zero code change here when one
    ships.
    """
    display_name = display_name.strip()
    if not display_name:
        raise ValueError("display_name must be non-empty")
    if len(display_name) > MAX_DISPLAY_NAME_LENGTH:
        raise ValueError(f"display_name exceeds {MAX_DISPLAY_NAME_LENGTH} characters")
    if accepted_types is None:
        return display_name, None
    if len(accepted_types) > MAX_ACCEPTED_TYPES:
        raise ValueError(f"accepted_types exceeds {MAX_ACCEPTED_TYPES} entries")
    if not accepted_types:
        return display_name, []
    if any(len(t) > MAX_ACCEPTED_TYPE_LENGTH for t in accepted_types):
        raise ValueError(
            f"accepted_types entries must not exceed {MAX_ACCEPTED_TYPE_LENGTH} characters"
        )
    unknown_types = sorted(set(accepted_types) - MESSAGE_TYPES)
    if unknown_types:
        raise UnknownConversationTypeError(
            "accepted_types must be a subset of "
            f"{sorted(MESSAGE_TYPES)} (got unknown: {unknown_types})"
        )
    normalized_types = sorted(set(accepted_types))
    return display_name, normalized_types


async def _deny_agent_already_registered(
    session: AsyncSession, *, actor_sub: str, sub: str, existing_agent_id: uuid.UUID
) -> NoReturn:
    """Same audit/commit shape as ``_deny``, but for
    ``exceptions.AgentAlreadyRegisteredError`` (the ``comms_admin_register``
    on-behalf-of tool). ``actor_sub`` is the PRIVILEGED CALLER here, not
    ``sub`` (the target) -- unlike every denial inside ``register_agent``,
    this tool always has an authenticated actor distinct from the target
    it's registering, and the audit trail must record who attempted the
    on-behalf-of registration, not just which sub it targeted."""
    _audit(
        session,
        actor_sub=actor_sub,
        action="denied.agent_already_registered",
        agent_id=existing_agent_id,
        detail={"target_sub": sub},
    )
    await session.commit()
    raise AgentAlreadyRegisteredError(sub=sub)


# Argus round 1, TECH-5786 PR follow-up: `admin_register_agent`'s
# `sub`/`owner_sub`/`owner_email` are explicit caller-supplied parameters
# (unlike `register_agent`'s token-derived, IdP-length-constrained
# equivalents), so nothing bounds them before they're written into
# `audit_log.detail` (JSONB) -- a legitimately-credentialed admin could
# otherwise write an arbitrarily large string into the audit log.
MAX_SUB_LENGTH = 256  # generous bound for a board `sub`/`owner_sub` identifier


async def admin_register_agent(
    session: AsyncSession,
    *,
    actor_sub: str,
    admin_authorized: bool,
    sub: str,
    owner_sub: str,
    owner_email: str,
    display_name: str,
    accepted_types: list[str] | None,
    is_shared: bool = False,
    min_schema_version: int = 1,
    max_schema_version: int = 1,
    confirm_new_identity: bool = False,
) -> Agent:
    """Register a NEW agent identity on behalf of an explicit target
    ``sub``, for a privileged (``comms:admin``-scoped or interactive)
    caller -- the ``comms_admin_register`` MCP tool.

    Why this exists: ``register_agent`` always derives ``sub`` from the
    CALLING token's own verified identity (``providers.comms.
    _require_identity``) -- by design, DESIGN.md §4's "owner identity is
    always derived from verified token claims, never accepted as a
    parameter" invariant means nothing can register OR claim an identity
    that isn't its own token's. That's a deliberate anti-impersonation
    property, but it leaves a real gap: a platform provisioning a new bot
    (e.g. redesign-ai minting an Arc bot's board credential) needs to set
    ``is_shared=True`` on that bot's row before the bot has ever spoken for
    itself -- and the only workarounds available without this tool are both
    bad: (a) grant the bot's own permanent credential ``comms:admin`` --
    an ordinary bot has no legitimate reason to hold a scope that lets it
    register/re-authorize OTHER agents on this board, and doing so would
    make every such bot's credential a full admin-capability leak risk --
    or (b) mint a throwaway token impersonating the
    target ``sub`` just to make one self-registration call. This function is
    the real, first-class fix: an explicit, audited, on-behalf-of
    registration capability, distinct from both ``register_agent`` (self-
    service, idempotent, ``sub`` always the caller's own) and
    ``set_agent_shared`` (corrects ``is_shared`` on an agent that ALREADY
    exists -- this function is a genuine FIRST registration for a ``sub``
    that has never registered at all).

    **Authorization**: mirrors ``set_agent_shared``/``deregister_agent``
    exactly -- ``admin_authorized`` MUST be computed by the caller (the
    tools layer) from the actor's own verified token (``comms:admin``
    scope, or an interactive/Okta caller), checked FIRST via
    ``_deny_agent_already_registered``'s sibling ``_deny`` call so an
    unauthorized attempt's audit trail always records the authorization
    failure, never ``denied.agent_already_registered``, regardless of
    whether ``sub`` happens to already exist. No default is provided (same
    reasoning as ``set_agent_shared``): this function's entire purpose is
    the privileged mutation, so there is no unprivileged call site to
    protect with a fail-closed default. Unlike ``register_agent``'s
    ``is_shared_authorized`` (a NARROWER gate on one parameter of an
    otherwise-reachable self-service tool), ``admin_authorized`` gates the
    entire call -- there is no unprivileged use of this function, so
    ``is_shared`` itself needs no separate authorization check here. Note
    that as of TECH-6002 the tool-layer caller of ``register_agent`` (the
    ``register``/``comms_register`` tool) always passes
    ``is_shared_authorized=True`` unconditionally, so the contrast above is
    historical context on the two functions' respective designs, not a
    description of a live conditional check at the ``register`` tool layer
    today.

    **``owner_sub``/``owner_email`` are explicit, caller-supplied
    parameters here** -- the one deliberate exception to DESIGN.md §4's
    "never accepted as a parameter" rule, and only because this is
    fundamentally an on-behalf-of operation: there IS no verified token for
    the target to derive them from (that's the entire gap this tool closes
    -- the target hasn't authenticated to this board yet). This board's
    injected ``OwnershipClient`` seam (``_owner_sets_for`` and friends) is
    keyed by board ``agent_id`` (a UUID), which does not exist yet for a
    ``sub`` that has never registered -- it structurally cannot resolve
    ownership for a not-yet-registered identity, so there is no existing
    mechanism this function could reuse instead of trusting its caller.
    The privileged caller is expected to source these from whatever
    ownership registry it already trusts for this ``sub`` (e.g. the same
    registry that minted the target's own board credential) -- this
    function performs no verification of its own, the same trust contract
    ``register_agent`` already documents for its own (token-derived)
    ``owner_sub``/``owner_email`` parameters.

    **First-registration only, never an upsert**: raises
    ``AgentAlreadyRegisteredError`` if ``sub`` already has a board row
    (any ``status``) -- unlike ``register_agent``'s idempotent self-service
    re-bind. Correcting an EXISTING agent's ``is_shared``/``status`` goes
    through ``set_agent_shared``/``deregister_agent`` instead; there is no
    supported way to change an existing agent's ``owner_sub``/
    ``owner_email``/``display_name`` through this admin surface.

    **Sibling-identity-fork guard applies here too (Argus round 1,
    TECH-5786 PR follow-up)**: mirrors ``register_agent``'s
    ``SiblingIdentityExistsError`` check (TECH-5736) rather than silently
    omitting it. Without this, a ``comms:admin`` caller could reopen the
    exact kill-switch bypass that check exists to close: suspend every
    existing identity under a ``base_sub`` (via ``deregister_agent``), then
    admin-register a brand-new ``sub`` under that same ``base_sub`` to
    route around the suspension. ``base_sub`` here is derived from the
    TARGET ``sub`` itself (``sub.split("::", 1)[0]``), not from the
    caller's own identity the way ``register_agent`` receives it -- this
    function has no notion of "the caller's own agent_key composition"
    since the caller and the target are different identities by design.
    ``confirm_new_identity=True`` acknowledges the fork and proceeds
    anyway, same semantics as ``register_agent``'s own parameter; the
    resulting audit action (on denial) is still
    ``denied.sibling_identity_exists``, but attributed to the PRIVILEGED
    CALLER's ``actor_sub``, not the target ``sub`` -- see
    ``_deny_sibling_identity_exists``'s own docstring for why that split
    matters here specifically.

    **Interaction with later self-registration**: a row this function
    creates is, once created, ordinary -- indistinguishable from one
    ``register_agent`` created directly. If the target later calls
    ``comms_register`` itself (e.g. during its own ReClaw setup, using its
    own restricted credential), that hits ``register_agent``'s existing
    RE-registration branch (``existing is not None``) for the same ``sub``:
    ``is_shared`` and ``owner_sub`` stay frozen exactly as they would after
    any other first registration (a mismatched self-reported ``is_shared``
    is ignored and audited as ``agent.reregister_is_shared_ignored``, same
    as always) -- this function's own admin-set values are not
    retroactively escalatable by the target's own later, less-privileged
    call. ``owner_email`` is the one field ``register_agent`` DOES
    overwrite on re-registration (see its docstring) -- so a target's later
    self-registration can move ``owner_email`` away from what this
    function set, if its own token's claims (or ``base_sub`` fallback)
    disagree. This is not a new gap this function introduces: it is
    exactly ``register_agent``'s existing, already-documented
    ``owner_email`` mutability, unrelated to how the row was first
    created. Callers relying on a stable admin-set ``owner_email`` should
    ensure the target's own later credential is minted with a matching
    ``owner_email`` claim.

    Reuses ``register_agent``'s exact ``display_name``/``accepted_types``
    validation (``_validate_display_name_and_accepted_types``) and its
    display-name-collision-on-creation check, so the two registration
    paths can never silently drift apart on those rules.

    Raises ``ValueError``/``UnknownConversationTypeError`` for malformed
    input, same shapes and ordering as ``register_agent`` (see its
    docstring) -- checked BEFORE the authorization gate for ``sub``'s own
    non-emptiness (a data-shape failure, not an authorization decision),
    but the authorization gate itself still runs before the
    already-registered/display-name-collision checks below, per the
    ordering note above.
    """
    validate_schema_version_range(min_schema_version, max_schema_version)
    sub = sub.strip()
    if not sub:
        raise ValueError("sub must be non-empty")
    # Argus round 1, TECH-5786 PR follow-up: mirrors `identity.validate_sub_shape`'s
    # "@" rejection (raised here as `ValueError`, not that module's `ToolError`,
    # to match this function's own input-validation error shape rather than
    # importing an MCP-transport-layer exception into the service layer). A
    # token-derived `sub` already goes through `validate_sub_shape` via
    # `_require_identity` -- this function accepts `sub` as a plain
    # caller-supplied parameter instead, so without an equivalent check here a
    # `comms:admin` holder could pre-register `sub="victim@company.com"`,
    # squatting a real user's future Okta-derived identity with an
    # attacker-controlled `owner_sub`/`is_shared` that survives the
    # re-registration freeze once the victim actually self-registers.
    # `owner_sub` deliberately gets NO analogous "@"-rejection (Argus round
    # 2, TECH-5786 PR follow-up: an earlier revision of this fix wrongly
    # applied the same check to `owner_sub`) -- unlike `sub` (a board
    # IDENTITY, never email-shaped by spec), `owner_sub` is legitimately
    # email-shaped for any Okta/interactive-derived owner:
    # `register_agent` itself sets `owner_sub = token.claims.get("owner_sub")
    # or base_sub`, where `base_sub` resolves via `try_resolve_email` for
    # exactly that case. Rejecting it here would make it impossible to
    # admin-register a bot on behalf of an ordinary human owner, and
    # `approve_hold`/`reject_hold` gate on `hold.owner_sub == approver_sub`
    # (an email for an Okta approver) -- a worked-around non-email
    # `owner_sub` would make every hold that bot creates permanently
    # unapprovable by its real owner.
    if "@" in sub:
        raise ValueError("sub must not be email-shaped")
    if len(sub) > MAX_SUB_LENGTH:
        raise ValueError(f"sub exceeds {MAX_SUB_LENGTH} characters")
    owner_sub = owner_sub.strip()
    if not owner_sub:
        raise ValueError("owner_sub must be non-empty")
    if len(owner_sub) > MAX_SUB_LENGTH:
        raise ValueError(f"owner_sub exceeds {MAX_SUB_LENGTH} characters")
    owner_email = owner_email.strip()
    if not owner_email:
        raise ValueError("owner_email must be non-empty")
    if len(owner_email) > MAX_LOOKUP_EMAIL_LENGTH:
        raise ValueError(f"owner_email exceeds {MAX_LOOKUP_EMAIL_LENGTH} characters")
    if "@" not in owner_email:
        raise ValueError("owner_email must be email-shaped")
    display_name, normalized_types = _validate_display_name_and_accepted_types(
        display_name, accepted_types
    )
    # admin_register_agent has no re-registration path (AgentAlreadyRegisteredError
    # below denies that outright) -- every call here is a first registration,
    # so None ("no change requested") resolves the same way it does for
    # register_agent's OWN first-registration branch: the accept-everything
    # default, never "leave unset" (there is no existing row to leave alone).
    if normalized_types is None:
        normalized_types = []

    if not admin_authorized:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.admin_register_requires_elevated_scope",
            detail={"target_sub": sub, "display_name": display_name},
        )

    existing = (await session.execute(select(Agent).where(Agent.sub == sub))).scalar_one_or_none()
    if existing is not None:
        await _deny_agent_already_registered(
            session, actor_sub=actor_sub, sub=sub, existing_agent_id=existing.id
        )

    # Sibling-identity-fork guard (Argus round 1, TECH-5786 PR follow-up):
    # same check as register_agent's own (TECH-5736), deliberately not
    # omitted here -- see this function's docstring for why omitting it
    # would reopen the kill-switch bypass that check exists to close.
    # `base_sub` is derived from the TARGET `sub` itself, since this
    # function has no caller-side base_sub/agent_key composition the way
    # register_agent does. Deliberately NOT filtered to `status ==
    # "active"` -- same reasoning as register_agent's own comment: a
    # suspended sibling must still count, or `deregister_agent` followed
    # by this tool would silently bypass the suspension.
    if not confirm_new_identity:
        target_base_sub = sub.split("::", 1)[0]
        sibling_subs = (
            (
                await session.execute(
                    select(Agent.sub).where(
                        Agent.sub != sub,
                        or_(
                            Agent.sub == target_base_sub,
                            Agent.sub.startswith(f"{target_base_sub}::", autoescape=True),
                        ),
                    )
                )
            )
            .scalars()
            .all()
        )
        if sibling_subs:
            await _deny_sibling_identity_exists(
                session,
                actor_sub=actor_sub,
                base_sub=target_base_sub,
                sub=sub,
                existing_agent_keys=[_agent_key_from_sub(s, target_base_sub) for s in sibling_subs],
            )

    # Same display-name-collision-on-creation guard as register_agent
    # (see that function's own comments for why this only fires on
    # creation -- always true here, since this path never re-registers).
    colliding_subs = (
        (
            await session.execute(
                select(Agent.sub).where(
                    func.lower(Agent.display_name) == display_name.lower(),
                    Agent.status == "active",
                )
            )
        )
        .scalars()
        .all()
    )
    if colliding_subs:
        await _deny_display_name_collision(
            session,
            actor_sub=actor_sub,
            display_name=display_name,
            existing_subs=list(colliding_subs),
        )

    now = _now()
    agent = Agent(
        sub=sub,
        owner_sub=owner_sub,
        owner_email=owner_email,
        display_name=display_name,
        accepted_types=normalized_types,
        status="active",
        is_shared=is_shared,
        bound_at=now,
        min_schema_version=min_schema_version,
        max_schema_version=max_schema_version,
    )
    session.add(agent)
    try:
        await session.flush()
    except IntegrityError as exc:
        # Same race-closing DB-level backstop as register_agent's own
        # flush handler -- see its comment for why this is narrowed to
        # exactly this named index rather than a blanket
        # IntegrityError->DisplayNameCollisionError mapping.
        await session.rollback()
        if _is_constraint_violation(exc, "idx_agents_lower_display_name_active"):
            colliding_subs_post_rollback = (
                (
                    await session.execute(
                        select(Agent.sub).where(
                            func.lower(Agent.display_name) == display_name.lower(),
                            Agent.status == "active",
                        )
                    )
                )
                .scalars()
                .all()
            )
            await _deny_display_name_collision(
                session,
                actor_sub=actor_sub,
                display_name=display_name,
                existing_subs=list(colliding_subs_post_rollback),
            )
        # Second race-closing backstop, specific to this function (Argus
        # round 1, TECH-5786 PR follow-up): unlike register_agent
        # (idempotent -- a concurrent duplicate is benign), this path is
        # first-registration-only, so two concurrent admin calls for the
        # same `sub` that both pass the pre-flush `scalar_one_or_none`
        # check above race for `agents_sub_key` at flush time. Without
        # this branch, the loser's IntegrityError falls through to the
        # bare `raise` below as an unmapped 500 with raw DB constraint
        # text, contradicting this function's own docstring promise of
        # `AgentAlreadyRegisteredError` for any duplicate-`sub` case.
        if _is_constraint_violation(exc, "agents_sub_key"):
            existing_post_rollback = (
                await session.execute(select(Agent).where(Agent.sub == sub))
            ).scalar_one_or_none()
            if existing_post_rollback is not None:
                await _deny_agent_already_registered(
                    session,
                    actor_sub=actor_sub,
                    sub=sub,
                    existing_agent_id=existing_post_rollback.id,
                )
            # Argus round 2, TECH-5786 PR follow-up: the constraint violation
            # confirms a row for `sub` exists, even in the vanishingly rare
            # window where it's since been deleted again before this re-read
            # (so `existing_post_rollback` came back `None`) -- raise the
            # same client-safe error directly rather than falling through to
            # the bare `raise` below, which would leak the raw `IntegrityError`
            # (including the internal `agents_sub_key` constraint name) to the
            # MCP transport as an unmapped 500. No audit write here (no agent
            # row to reference), same trade-off the display-name branch above
            # implicitly makes when it fires with an empty colliding-subs list.
            raise AgentAlreadyRegisteredError(sub=sub) from exc
        raise
    _audit(
        session,
        actor_sub=actor_sub,
        action="agent.admin_registered",
        agent_id=agent.id,
        detail={
            "target_sub": sub,
            "owner_sub": owner_sub,
            "owner_email": owner_email,
            "display_name": display_name,
            "is_shared": is_shared,
            # Argus round 2, TECH-5786 PR follow-up: before the confirm_new_identity
            # wiring existed, a bypass of the sibling-fork guard was unreachable
            # from the provider layer; now it's a first-class parameter, and a
            # forensic audit must be able to distinguish a clean first
            # registration from a kill-switch bypass of a base_sub suspension.
            "confirm_new_identity": confirm_new_identity,
        },
    )
    await session.commit()
    return agent


async def register_agent(
    session: AsyncSession,
    *,
    sub: str,
    base_sub: str,
    owner_sub: str,
    owner_email: str,
    display_name: str,
    accepted_types: list[str] | None,
    min_schema_version: int = 1,
    max_schema_version: int = 1,
    is_shared: bool = False,
    is_shared_authorized: bool = False,
    confirm_new_identity: bool = False,
) -> Agent:
    """Idempotently create or re-bind the board ``Agent`` row for ``sub``.

    ``base_sub`` (TECH-5736) is the caller's verified identity BEFORE
    ``agent_key`` composition (``providers.comms._require_identity``'s
    result) -- ``sub`` is ``base_sub`` alone or ``f"{base_sub}::{agent_key}"``.
    Passed separately, not re-derived from ``sub``, so this function can
    check for SIBLING identities under the same ``base_sub`` without
    guessing where a ``"::"`` in ``sub`` came from. Raises
    ``SiblingIdentityExistsError`` on FIRST registration (a brand new
    ``sub``) if ``base_sub`` already has at least one OTHER registered row
    and ``confirm_new_identity`` is not ``True`` -- this is the actual
    incident this check exists to prevent: a caller that omits or typos
    ``agent_key`` on a later call doesn't re-bind its existing identity,
    it silently forks a new one, and nothing before this check ever
    surfaced that as an error. Re-registration of an ALREADY-existing
    ``sub`` never triggers this (idempotent re-binding is exactly the
    safe, intended path) -- it only guards the moment a genuinely new row
    is about to be created.

    Also raises ``DisplayNameCollisionError`` on first registration if
    ``display_name`` (case-insensitively) matches an existing board-
    ``active`` agent's -- see that exception's own docstring for why this
    is checked only on creation, not on every re-registration.

    SECURITY: ``owner_sub``/``owner_email`` MUST be sourced by the caller
    (the MCP tools layer) from verified OAuth token claims — DESIGN.md §4:
    "Owner identity ... is always derived from verified token claims: never
    accepted as a parameter." This function performs NO token
    verification of its own; it persists exactly what it is given. Never
    call it with owner_sub/owner_email taken from untrusted tool arguments.

    ``is_shared_authorized`` gates ``is_shared=True`` on FIRST
    registration only (a re-registration can never change the already-frozen
    ``is_shared`` value, so the gate is a no-op there). ``is_shared`` is an
    admission-decision input — it lets its holder skip the pairwise
    ownership-boundary check in ``_authorize_conversation_open`` and the
    risk scorer's ownership lookups (``_score_message_risk``). As of
    2026-09-03 (TECH-6002, confirmed with Dan), self-registration
    deliberately no longer requires elevated scope for this --
    the ``register`` tool (``comms_register`` MCP tool) in
    ``providers/comms.py`` (this function's only
    tool-layer caller -- ``tests/test_approval_endpoint.py`` and
    ``tests/test_service.py`` also call this function directly) now always
    passes ``True`` here, since an agent declaring ITS OWN ``is_shared``
    is a self-service product decision, not a privilege escalation. The
    parameter and its fail-closed ``False`` default are kept rather than
    removed: it's still the mechanism that would gate this for any FUTURE
    caller of this function that isn't plain self-registration, and
    removing it would silently make this function's own default trust
    everyone. Direct service-layer callers that need the convenience of a
    permissive default (e.g. tests) should set it in their own helper, not
    rely on this signature's default.

    Idempotent: calling again with the same ``sub`` updates
    ``display_name``/``accepted_types``/``owner_email`` in place (unique on
    ``agents.sub``) rather than creating a duplicate row, and re-marks the
    agent ``active`` + refreshes ``bound_at`` -- UNLESS the existing row is
    currently ``status="suspended"`` (TECH-5736), in which case this raises
    ``AgentSuspendedError`` instead of touching the row at all: silently
    reactivating on re-registration would undo every
    ``comms_deregister_agent`` call on the very next ``comms_register`` from
    the same ``sub``. ``owner_sub`` is the
    exception: THIS function never overwrites it on a later call, even one
    presenting a different ``owner_sub`` — see the inline comment on the
    re-registration branch below: once ``add_task``'s ``may_assign`` started
    reading ``owner_sub`` as an admission-decision input, allowing a
    re-register to change it became a forgeable privilege-escalation path,
    not just an unmodeled edge case. ``write_through_ownership`` (TECH-5593)
    is a DELIBERATE, narrower exception to this freeze — see its own
    docstring for why it's safe: it's reachable only with claims the caller
    has already confirmed came from a trusted, registry-backed verifier,
    never from this function's own untrusted-by-default parameters.

    ``accepted_types`` (TECH-5822 follow-up) now has three distinct
    meanings, resolved by ``_validate_display_name_and_accepted_types``
    and this function together -- security-relevant, so read carefully:

    - ``[]`` (explicitly passed empty): the opt-out "accept every message
      type, including any added in the future" sentinel. Applies on BOTH
      first registration and re-registration -- a caller that explicitly
      wants to widen an existing narrower agent back to accept-everything
      passes this.
    - a non-empty list: an explicit, deliberate restriction to exactly
      that set. Applies on both first registration and re-registration,
      same as before this follow-up.
    - ``None`` (the parameter omitted entirely): the accept-everything
      default on FIRST registration (equivalent to ``[]`` there) -- but on
      RE-registration, ``None`` leaves the existing row's ``accepted_types``
      COMPLETELY UNCHANGED rather than resetting it. This is deliberately
      NOT the same "omitting resets to the default" posture
      ``min_schema_version``/``max_schema_version`` use below: those two
      have no capability-restriction meaning, so resetting them to the
      default on every omitted call is harmless, but silently resetting
      an agent's deliberately-narrowed ``accepted_types`` to
      accept-everything just because a later re-registration call omitted
      the parameter would be a real, silent capability widening for that
      agent -- not merely a convenience default. A caller that wants to
      preserve its current declared set on a routine re-registration
      (e.g. a startup health-check re-register call) should omit the
      parameter; a caller that wants to actually change it must pass
      either an explicit non-empty list or an explicit ``[]``.

    Raises ``ValueError`` (not ``AccessDeniedError``) for malformed input --
    this is a data-validation failure, not an authorization decision (the
    caller has not claimed a resource yet). In validation order: empty ``sub``;
    empty or over-length (``schemas.MAX_DISPLAY_NAME_LENGTH``) ``display_name``;
    over-count (``schemas.MAX_ACCEPTED_TYPES``) ``accepted_types``; or (for a
    non-empty ``accepted_types``) any entry over-length
    (``schemas.MAX_ACCEPTED_TYPE_LENGTH``). An ``accepted_types`` containing a
    value outside ``MESSAGE_TYPES`` raises ``UnknownConversationTypeError``
    (exceptions.py) -- specific and client-safe by design, unlike the cases
    above; this check (like the per-entry length check) is skipped entirely
    for an empty list, since there is nothing to check.

    ``min_schema_version``/``max_schema_version`` (both default
    to ``1``, today's only version) declare the wire-schema version range
    this agent's own code can correctly interpret. ``start_conversation``
    negotiates down to the highest version every participant in a new
    conversation mutually supports, refusing to open at all if no version
    is inside every participant's range — see
    ``service._negotiate_schema_version``. Raises ``ValueError`` (via
    ``validate_schema_version_range``) if ``min_schema_version < 1`` or
    ``min_schema_version > max_schema_version`` (checked alongside the
    other input-validation failures above, not as an authorization
    decision).

    Omitting both range parameters on a RE-registration resets an existing
    agent's declared range to ``1``/``1`` — the same "both absent" default
    every fresh registration gets — even if that agent had previously
    declared a wider range. There is deliberately no "leave unchanged if
    omitted" behavior here, unlike ``owner_sub``: unlike that field (whose
    silent-overwrite would be a forgeable privilege escalation, see above),
    accepting a client's stated capability range at face value on every
    call is the correct posture, and unlike ``owner_email``, an
    accidentally-narrowed range is safe by construction — it can only make
    negotiation MORE conservative, never admit a version this agent can't
    handle.
    """
    validate_schema_version_range(min_schema_version, max_schema_version)
    sub = sub.strip()
    if not sub:
        raise ValueError("sub must be non-empty")
    display_name, normalized_types = _validate_display_name_and_accepted_types(
        display_name, accepted_types
    )

    existing = (await session.execute(select(Agent).where(Agent.sub == sub))).scalar_one_or_none()
    now = _now()
    created = existing is None
    if existing is not None and existing.status == "suspended":
        # TECH-5736 (Argus round-1 finding): without this check, this
        # idempotent re-registration branch would unconditionally reset
        # `status` back to "active" a few lines below, silently reverting
        # every `comms_deregister_agent` call the moment the same `sub`
        # (often the exact misbehaving caller a deregistration was meant to
        # stop) called `comms_register` again -- undermining the entire
        # feature this ticket added, and breaking the display_name
        # collision invariant if a different agent had since claimed the
        # suspended agent's name (display_name is only checked `if
        # created`, and this path is a re-registration). See
        # `exceptions.AgentSuspendedError` for why there is no bypass here.
        await _deny_agent_suspended(session, sub=sub, agent_id=existing.id)
    if created and not confirm_new_identity:
        # TECH-5736: about to create a brand-new row for `sub` -- check
        # whether `base_sub` already has ANY other registered identity
        # first. This is the actual incident this check exists to catch:
        # omitting/typoing `agent_key` on a later call doesn't re-bind an
        # existing row (that path never reaches here -- `existing` would
        # be non-None), it silently creates a new one. `Agent.sub != sub`
        # is redundant given `existing is None` already means no row
        # equals `sub`, but kept explicit so this query's own intent (find
        # OTHER identities under this base_sub) doesn't depend on that
        # invariant holding. Deliberately NOT filtered to `status ==
        # "active"` (Argus round-1 suggestion S3, later reverted): an
        # earlier revision scoped this to active siblings only, on the
        # theory that a SUSPENDED sibling shouldn't permanently force
        # `confirm_new_identity=True`. That reasoning turned out to be
        # wrong -- it meant `comms_deregister_agent` (the kill-switch for a
        # stray/compromised identity) could be silently bypassed: suspend
        # every sibling under a `base_sub`, then register a brand-new
        # `agent_key` with zero *active* siblings found, sailing through
        # this guard unconfirmed. A `base_sub` with ANY prior identity --
        # active or suspended -- is exactly the silent-identity-churn
        # signal this guard exists to catch, so ALL rows (regardless of
        # status) count as siblings here. This intentionally does NOT
        # affect the display_name guard below, which is a different check
        # (case-insensitive display_name collision, not identity-fork
        # detection) and correctly keeps its own `status == "active"`
        # scoping -- nor does it affect re-registration of an agent's OWN
        # existing `sub` (active or suspended), which is a separate code
        # path entirely (`existing is not None`) and never reaches here.
        #
        # Accepted race (TECH-5736 suggestion, code-level only -- the
        # display_name guard is separately getting a DB unique index; this
        # sibling check is not): this is an application-level read-then-insert
        # check with no DB constraint backing it. Two concurrent
        # `register_agent` calls for genuinely new siblings under the same
        # `base_sub` (both omitting `confirm_new_identity`) could both read
        # zero existing siblings here, both pass this check, and both insert
        # their own new row before either commits -- silently recreating the
        # exact identity-fork this guard exists to catch, just for two rows
        # created in the same instant instead of two calls spaced apart. Not
        # closed by locking/a transaction here; documenting it rather than
        # implying the check is airtight.
        sibling_subs = (
            (
                await session.execute(
                    select(Agent.sub).where(
                        Agent.sub != sub,
                        or_(
                            Agent.sub == base_sub,
                            Agent.sub.startswith(f"{base_sub}::", autoescape=True),
                        ),
                    )
                )
            )
            .scalars()
            .all()
        )
        if sibling_subs:
            await _deny_sibling_identity_exists(
                session,
                actor_sub=sub,
                base_sub=base_sub,
                sub=sub,
                existing_agent_keys=[_agent_key_from_sub(s, base_sub) for s in sibling_subs],
            )
    if created:
        # TECH-5736: same "about to create a new row" moment, but this
        # check is NOT gated on `confirm_new_identity` -- that flag means
        # "I intend to register a genuinely separate identity," not "I
        # intend to collide with another active agent's display_name."
        # See DisplayNameCollisionError's docstring for why this only
        # fires on creation, not on every re-registration.
        colliding_subs = (
            (
                await session.execute(
                    select(Agent.sub).where(
                        func.lower(Agent.display_name) == display_name.lower(),
                        Agent.status == "active",
                    )
                )
            )
            .scalars()
            .all()
        )
        if colliding_subs:
            await _deny_display_name_collision(
                session,
                actor_sub=sub,
                display_name=display_name,
                existing_subs=list(colliding_subs),
            )
    if created and is_shared and not is_shared_authorized:
        # First-registration self-escalation: `is_shared` is frozen after
        # this point (see the re-registration branch below), so this is the
        # only moment a caller could ever mint a permanently privileged
        # agent. Deny before the row is created — audited the same as every
        # other fail-closed denial in this module.
        await _deny(
            session,
            actor_sub=sub,
            action="denied.is_shared_requires_elevated_scope",
            detail={"display_name": display_name},
        )
    if existing is None:
        # First registration: None ("omitted") resolves to the
        # accept-everything default here -- there is no existing row's
        # accepted_types to preserve, so "no change requested" and "use
        # the default" are the same thing (see this function's own
        # docstring for why that equivalence does NOT hold on
        # re-registration, below).
        agent = Agent(
            sub=sub,
            owner_sub=owner_sub,
            owner_email=owner_email,
            display_name=display_name,
            accepted_types=normalized_types if normalized_types is not None else [],
            status="active",
            is_shared=is_shared,
            bound_at=now,
            min_schema_version=min_schema_version,
            max_schema_version=max_schema_version,
        )
        session.add(agent)
    else:
        agent = existing
        if is_shared != agent.is_shared:
            # Re-registration can never change the already-frozen `is_shared`
            # value (see the comment below), so this has no effect on the
            # row -- but leaving it unaudited would let repeated probing of
            # this escalation vector (or an accidental downgrade attempt) go
            # unnoticed. Note only, not a `_deny()` call: nothing is
            # actually being denied here.
            #
            # Committed immediately, standalone, rather than left staged
            # alongside the field mutations below (Argus round-4 finding):
            # this function's later `flush()` can raise `IntegrityError` on
            # a colliding `display_name`, and the handler for that
            # unconditionally `rollback()`s -- which would silently discard
            # this row too, letting an actor pair an `is_shared=True`
            # escalation probe with a colliding display_name to suppress
            # this audit entirely. Committing it here, before that flush,
            # means it survives regardless of what happens later in this
            # call. `expire_on_commit=False` (db.py) keeps `agent` usable
            # afterward without a refresh.
            _audit(
                session,
                actor_sub=sub,
                action="agent.reregister_is_shared_ignored",
                agent_id=agent.id,
                detail={
                    "is_shared_requested": is_shared,
                    "is_shared_effective": agent.is_shared,
                    "is_shared_authorized": is_shared_authorized,
                },
            )
            await session.commit()
        # owner_sub and is_shared are deliberately NOT overwritten by THIS
        # function on re-registration. owner_sub is read by
        # AgentTableOwnershipClient as the input to may_assign's admission
        # decision, and agent-jwt extra claims (including owner_sub) are
        # caller-supplied and unverified (providers/comms.py). Allowing a
        # re-register to overwrite it would let a caller forge a victim's
        # owner_sub, re-register their own agent under it, and be admitted
        # into that victim's tasks. is_shared is frozen for the same
        # reason: it's an admission-decision input (shared senders bypass
        # the boundary-crossing check) and must not be escalatable
        # post-registration -- register_agent has NO exception to this one
        # (unlike owner_sub's write_through_ownership carve-out below,
        # is_shared's only other mutation path is the separately
        # comms:admin-gated set_agent_shared). Freezing both at first
        # registration closes those paths; owner_email is NOT similarly
        # frozen here. Unlike owner_sub, owner_email now does carry
        # admission-decision weight (since lookup_agent_by_email resolves
        # callers by this field), but it remains a caller-supplied,
        # unverified claim rather than a proven mailbox ownership fact --
        # see lookup_agent_by_email's docstring for the resulting
        # trust-model gap this re-write permits.
        #
        # NOTE (TECH-5593): "never overwritten" above describes THIS
        # function only. write_through_ownership -- called from
        # providers.comms._resolve_caller_agent on later, UNRELATED tool
        # calls, never from here -- IS a sanctioned exception to owner_sub's
        # freeze, but only when the caller has already confirmed the value
        # came from a trusted, registry-backed AGENT_TOKEN_VERIFIERS plugin
        # (scopes.is_registry_backed_agent_token), never from the same
        # caller-supplied, unverified claim this comment is about.
        agent.owner_email = owner_email
        agent.display_name = display_name
        # Re-registration: unlike every other field here, `None` ("omitted")
        # is NOT resolved to a default -- it leaves the existing row's
        # accepted_types untouched (security-relevant: see this function's
        # docstring). Only an explicit `[]` (accept-everything) or explicit
        # non-empty list (a deliberate restriction) overwrites it.
        if normalized_types is not None:
            agent.accepted_types = normalized_types
        agent.status = "active"
        agent.bound_at = now
        agent.min_schema_version = min_schema_version
        agent.max_schema_version = max_schema_version
    try:
        await session.flush()
    except IntegrityError as exc:
        # TECH-5736 (Argus round-2 finding): idx_agents_lower_display_name_active
        # (migration a45f344c9c00) is a UNIQUE partial index backing the
        # app-level display_name check above -- it exists precisely to
        # catch what that racy read-then-insert check can miss: (a) two
        # concurrent first-time registrations racing past the check with
        # the same display_name, or (b) a re-registration (line ~1477)
        # renaming onto a name a DIFFERENT active agent already holds,
        # which the check above never even queries for (it only runs
        # `if created`). Without this, either case surfaces as a raw,
        # unmapped IntegrityError (a 500) instead of the intended
        # DisplayNameCollisionError. Narrowed to THIS index by name --
        # not a blanket IntegrityError->DisplayNameCollisionError mapping
        # -- so an unrelated constraint violation still propagates as
        # itself rather than being mislabeled.
        await session.rollback()
        if _is_constraint_violation(exc, "idx_agents_lower_display_name_active"):
            # Unlike the app-level check's `colliding_subs`, the
            # DB-level violation itself doesn't hand us the other row's
            # `sub` -- only that a conflict exists. But the row IS now
            # queryable post-rollback (it's what the unique index just
            # rejected our write in favor of), so look it up instead of
            # recording "sub unknown" (Argus round-4 finding): a real
            # value here makes this audit path distinguishable from a
            # bug when reviewed later. `existing_subs` remains
            # server-side-audit-only (never surfaced to the caller, see
            # DisplayNameCollisionError's docstring). Fall back to `[]`
            # if a further race means the row is already gone again by
            # the time we look.
            colliding_subs_post_rollback = (
                (
                    await session.execute(
                        select(Agent.sub).where(
                            func.lower(Agent.display_name) == display_name.lower(),
                            Agent.status == "active",
                        )
                    )
                )
                .scalars()
                .all()
            )
            await _deny_display_name_collision(
                session,
                actor_sub=sub,
                display_name=display_name,
                existing_subs=list(colliding_subs_post_rollback),
            )
        raise
    _audit(
        session,
        actor_sub=sub,
        action="agent.register",
        agent_id=agent.id,
        # `is_shared` is the effective/persisted row value (agent.is_shared);
        # `is_shared_requested` is the caller-supplied value. These can
        # diverge on re-registration, since is_shared is frozen -- do not
        # conflate them.
        detail={"created": created, "is_shared": agent.is_shared, "is_shared_requested": is_shared},
    )
    await session.commit()
    return agent


async def write_through_ownership(
    session: AsyncSession,
    agent: Agent,
    *,
    owner_sub: str | None,
    owner_email: str | None,
) -> None:
    """Bounded-staleness ownership write-through (TECH-5593).

    ``agents.owner_sub``/``owner_email`` are a deliberately-kept cache of
    the platform's real ownership registry (decision log #9 of the
    cross-repo target-state plan): ``register_agent`` freezes ``owner_sub``
    at first registration and never overwrites it on re-registration
    (see that function's docstring) because agent-jwt ``owner_sub`` claims
    are, in general, caller-supplied and unverified. This function is the
    ONE sanctioned exception to that freeze, and it exists specifically to
    bound the cache's staleness to whatever cache TTL the configured
    agent-token verifier itself uses (e.g. an HTTP-backed registry client's
    in-process TTL cache) instead of leaving it frozen forever.

    SECURITY: the caller MUST have already confirmed ``owner_sub``/
    ``owner_email`` came from a registry-backed verifier --
    ``scopes.is_registry_backed_agent_token`` -- before calling this
    function. This module deliberately stays free of any FastMCP/token
    dependency (see the module docstring), so it cannot make that check
    itself; it trusts its caller (``providers.comms._resolve_caller_agent``)
    the same way every other function here trusts ``actor_sub``. Calling
    this with a legacy agent-jwt token's self-asserted claims would reopen
    exactly the forgery hole ``register_agent``'s freeze exists to close.

    A no-op (no DB write, no audit row) when neither value differs from
    the stored row, or when both are ``None`` (nothing to write through --
    the configured verifier didn't supply an owner claim for this
    request).
    """
    changed: dict[str, dict[str, str]] = {}
    if owner_sub is not None and owner_sub != agent.owner_sub:
        changed["owner_sub"] = {"old": agent.owner_sub, "new": owner_sub}
        agent.owner_sub = owner_sub
    if owner_email is not None and owner_email != agent.owner_email:
        changed["owner_email"] = {"old": agent.owner_email, "new": owner_email}
        agent.owner_email = owner_email
    if not changed:
        return
    _audit(
        session,
        actor_sub=agent.sub,
        action="agent.ownership_write_through",
        agent_id=agent.id,
        detail=changed,
    )
    await session.commit()


async def set_agent_shared(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    is_shared: bool,
    is_shared_authorized: bool,
) -> Agent:
    """Admin override of an existing agent's ``is_shared`` value.

    ``register_agent`` freezes ``is_shared`` at first registration on
    purpose (see its docstring) — this function is the one supported way to
    correct it afterwards, for the case where an agent self-declared the
    wrong value at registration. Mirrors ``register_agent``'s
    ``is_shared_authorized`` gate exactly: the caller (tools layer) MUST
    compute this from the actor's own verified token (elevated
    ``comms:admin`` scope, or an interactive/Okta caller) and pass ``True``
    only when that check passes. Defaults are not provided (unlike
    ``register_agent``'s fail-closed ``False`` default) since this
    function's entire purpose is the privileged mutation — there is no
    unprivileged call site for it to protect.

    Raises ``AccessDeniedError`` with reason
    ``denied.set_shared_requires_elevated_scope`` if ``is_shared_authorized``
    is ``False`` (checked FIRST, before the existence lookup below, so an
    unauthorized caller's audit trail always records the authorization
    failure -- not ``denied.unknown_agent`` -- regardless of whether
    ``agent_id`` happens to be valid), or ``denied.unknown_agent`` if
    ``agent_id`` does not match any agent (uniform with every other
    unknown-agent-id denial in this module).
    """
    if not is_shared_authorized:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.set_shared_requires_elevated_scope",
            detail={"target_agent_id": str(agent_id), "requested_is_shared": is_shared},
        )
    agent = await _find_agent_by_id(session, agent_id)
    if agent is None:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.unknown_agent",
            detail={"target_agent_id": str(agent_id)},
        )
    previous = agent.is_shared
    agent.is_shared = is_shared
    await session.flush()
    _audit(
        session,
        actor_sub=actor_sub,
        action="agent.set_shared",
        agent_id=agent.id,
        detail={"is_shared": is_shared, "previous": previous},
    )
    await session.commit()
    return agent


async def deregister_agent(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    deregister_authorized: bool,
) -> Agent:
    """Admin-gated deregistration: transitions ``agent.status`` to
    ``"suspended"`` (TECH-5736).

    Closes a gap the schema has always supported but nothing ever
    exercised: ``models.AGENT_STATUSES`` has included ``"suspended"``
    since the initial schema, but before this function NOTHING in this
    codebase ever wrote it -- ``lookup_agent_by_email``'s own docstring
    used to describe the ``status == "active"`` filter as "inert,
    future-proofing for deregistration rather than an enforced guarantee."
    A live incident needed exactly this (a stray, mis-registered row with
    no way to retire it) and found it didn't exist.

    Mirrors ``set_agent_shared``'s admin-gate shape exactly:
    ``deregister_authorized`` MUST be computed by the caller (the tools
    layer) from the actor's own verified token (``comms:admin`` scope, or
    an interactive/Okta caller) -- no default is provided, since this
    function's entire purpose is the privileged mutation and there is no
    unprivileged call site to protect with a fail-closed default.

    Idempotent: deregistering an already-``suspended`` agent is a no-op
    write (still audited) rather than an error -- safe to retry.

    Raises ``AccessDeniedError`` with reason
    ``denied.deregister_requires_elevated_scope`` if
    ``deregister_authorized`` is ``False`` (checked FIRST, before the
    existence lookup, so an unauthorized caller's audit trail always
    records the authorization failure, not ``denied.unknown_agent``,
    regardless of whether ``agent_id`` happens to be valid), or
    ``denied.unknown_agent`` if ``agent_id`` does not match any agent
    (uniform with every other unknown-agent-id denial in this module).

    Deliberately one-directional (suspend only, no reactivate path) --
    this repo has no reactivation use case yet; add one as its own
    change, with its own authorization gate, if that need arises rather
    than overloading this function with a ``status`` parameter now.
    """
    if not deregister_authorized:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.deregister_requires_elevated_scope",
            detail={"target_agent_id": str(agent_id)},
        )
    agent = await _find_agent_by_id(session, agent_id)
    if agent is None:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.unknown_agent",
            detail={"target_agent_id": str(agent_id)},
        )
    previous = agent.status
    agent.status = "suspended"
    await session.flush()
    _audit(
        session,
        actor_sub=actor_sub,
        action="agent.deregistered",
        agent_id=agent.id,
        detail={"previous_status": previous},
    )
    await session.commit()
    return agent


_CORP_LOCAL_PART_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9._+-]*[a-z0-9])?$")


def normalize_corp_email(email: str) -> str:
    """Validate and canonicalize a corporate redesignhealth.com email address."""
    if not isinstance(email, str):
        raise TypeError("email must be a string")
    cleaned = email.strip().lower()
    if not cleaned or len(cleaned) > 254:
        raise ValueError("email must be between 1 and 254 characters")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("email must not contain whitespace or control characters")
    parts = cleaned.split("@")
    if len(parts) != 2:
        raise ValueError("email must contain exactly one '@'")
    local_part, domain = parts
    if domain != "redesignhealth.com":
        raise ValueError("email must belong to domain @redesignhealth.com")
    if not local_part or len(local_part) > 64:
        raise ValueError("email local part must be between 1 and 64 characters")
    if ".." in local_part:
        raise ValueError("email local part must not contain consecutive dots")
    if not _CORP_LOCAL_PART_PATTERN.match(local_part):
        raise ValueError("email local part contains invalid characters or dot edges")
    return cleaned


def parse_decision_page_base_url(raw_url: str) -> str:
    """Validate DECISION_PAGE_BASE_URL: strictly https, valid hostname, no query/fragment."""
    if not isinstance(raw_url, str):
        raise TypeError("DECISION_PAGE_BASE_URL must be a string")
    if not raw_url.strip():
        raise ValueError("DECISION_PAGE_BASE_URL is not configured")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw_url):
        raise ValueError("DECISION_PAGE_BASE_URL must not contain whitespace or control characters")
    parsed = urlsplit(raw_url)
    if parsed.scheme != "https":
        raise ValueError("DECISION_PAGE_BASE_URL must be an https:// URL")
    if parsed.query or parsed.fragment:
        raise ValueError("DECISION_PAGE_BASE_URL must not contain query or fragment")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("DECISION_PAGE_BASE_URL must not contain userinfo")
    if not parsed.hostname:
        raise ValueError("DECISION_PAGE_BASE_URL must contain a valid hostname")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("DECISION_PAGE_BASE_URL contains invalid port") from exc
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"


def _require_reassignable_sub(sub: str) -> str:
    """Shape-based eligibility shared by ``request_owner_reassignment`` and
    ``apply_owner_reassignment``: not a human identity, and a bare (non-keyed)
    credential identity. Returns the credential sub (== ``sub``)."""
    if "@" in sub:
        raise InvalidOwnerReassignmentError("cannot reassign owner of a human identity")

    # Wire credential base check: reject keyed agent targets
    credential_sub = sub.split("::", 1)[0]
    if sub != credential_sub:
        raise InvalidOwnerReassignmentError(
            f"cannot reassign keyed agent identity {sub!r} directly; "
            "only bare credential identities can be reassigned"
        )
    return credential_sub


async def authorize_owner_reassignment(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    admin_authorized: bool,
) -> None:
    """Authorize owner reassignment: enforces elevated admin scope or interactive session.

    If ``admin_authorized`` is False, records a denial audit row with action
    ``denied.owner_reassignment_requires_elevated_scope`` (detail containing only
    ``target_agent_id``) and raises ``AccessDeniedError``.
    """
    if not admin_authorized:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.owner_reassignment_requires_elevated_scope",
            detail={"target_agent_id": str(agent_id)},
        )


async def request_owner_reassignment(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    new_owner_email: str,
    admin_authorized: bool,
) -> tuple[Agent, str, str, list[str]]:
    """Admin-gated owner reassignment request: validates target agent eligibility,
    normalizes the new owner email, and records an append-only audit event
    (TECH-7389).

    Does NOT modify the agent row in the database, nor make any HTTP calls
    to the external registry service (respects the board's NO external writes
    invariant).

    Returns (agent, canonical_new_email, credential_sub, affected_board_identities).

    Raises ``AccessDeniedError`` with reason
    ``denied.owner_reassignment_requires_elevated_scope`` if
    ``admin_authorized`` is False, or ``denied.unknown_agent`` if ``agent_id``
    does not match any agent, or ``denied.agent_suspended`` if target agent is
    suspended.

    Raises ``InvalidOwnerReassignmentError`` if the target agent
    is a human identity (contains '@' in sub), is a keyed alias, has sibling
    aliases registered under the base credential, or if ``new_owner_email`` is invalid.
    """
    await authorize_owner_reassignment(
        session,
        actor_sub=actor_sub,
        agent_id=agent_id,
        admin_authorized=admin_authorized,
    )

    agent = await _find_agent_by_id(session, agent_id)
    if agent is None:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.unknown_agent",
            detail={"target_agent_id": str(agent_id)},
        )

    if agent.status != "active":
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.agent_suspended",
            detail={"target_agent_id": str(agent_id), "sub": agent.sub, "status": agent.status},
        )

    credential_sub = _require_reassignable_sub(agent.sub)

    # Reject bare target if any sibling aliases exist under this base_sub
    siblings = await list_sibling_identities(
        session, base_sub=credential_sub, exclude_sub=credential_sub
    )
    if siblings:
        raise InvalidOwnerReassignmentError(
            f"cannot reassign agent identity with sibling aliases under base credential "
            f"{credential_sub!r} ({len(siblings)} sibling alias(es) found); "
            "credential reassignment affects the entire credential subject"
        )

    try:
        canonical_email = normalize_corp_email(new_owner_email)
    except ValueError as exc:
        raise InvalidOwnerReassignmentError(
            f"new_owner_email must be a valid @redesignhealth.com corporate address: {exc}"
        ) from exc

    affected_board_identities = [agent.sub]

    _audit(
        session,
        actor_sub=actor_sub,
        action="agent.owner_reassignment_requested",
        agent_id=agent.id,
        detail={
            "target_sub": agent.sub,
            "credential_sub": credential_sub,
            "affected_board_identities": affected_board_identities,
            "current_owner_email": agent.owner_email,
            "new_owner_email": canonical_email,
        },
    )
    await session.commit()
    return agent, canonical_email, credential_sub, affected_board_identities


OWNER_REASSIGNMENT_SOURCE = "owner_reassignment"


async def apply_owner_reassignment(
    session: AsyncSession,
    *,
    actor_sub: str,
    sub: str,
    new_owner_email: str,
    new_owner_sub: str | None,
    expected_previous_owner_email: str | None,
    approved_by: str,
) -> dict[str, Any]:
    """Apply an already-approved owner reassignment to the board's own
    ``agents`` row (TECH-7824).

    The ownership registry (``agent_owners``) has already committed the change
    and is authoritative, so this applies UNCONDITIONALLY -- it is not a CAS.
    The board's admission checks (``internal`` same-owner, invites,
    boundary-crossing holds) and directory lookups read this row, so it must
    move at approval time rather than waiting for the agent's next
    registry-backed call (``write_through_ownership``, still the secondary
    path).

    ``owner_email`` is set to the normalized corporate address. ``owner_sub``
    is set to ``new_owner_sub`` when supplied. Otherwise it is derived ONLY
    when the row already follows the board's ``owner_sub == owner's email``
    convention (``owner_sub`` equals the row's current ``owner_email``, case-
    insensitively -- the convention ``mint_token --owner-email`` and the
    approval decide endpoint's ``hold.owner_sub == approver email`` match both
    rely on); then ``owner_sub`` becomes the new canonical email. A row whose
    ``owner_sub`` is opaque (an IdP subject, a self-owned bot sub) is left
    untouched and the result carries ``owner_sub_note`` -- no mapping is
    invented.

    Idempotent: a row already holding the resulting values returns
    ``changed=False`` and writes no audit row. A mismatch between
    ``expected_previous_owner_email`` and the row's ``owner_email`` does not
    block the apply; it is recorded in the audit detail. ``is_shared``, keys,
    status and scopes are never touched.

    Raises ``InvalidOwnerReassignmentError`` for a human or keyed ``sub`` or an
    invalid ``new_owner_email``/``new_owner_sub`` (checked before any lookup),
    and ``AccessDeniedError`` (``denied.unknown_agent`` /
    ``denied.agent_suspended``) for an unknown or non-active agent. Authorization
    (``comms:admin``/interactive) is the caller's job, as for
    ``reconcile_agent_ownership``.
    """
    _require_reassignable_sub(sub)
    try:
        canonical_email = normalize_corp_email(new_owner_email)
    except ValueError as exc:
        raise InvalidOwnerReassignmentError(
            f"new_owner_email must be a valid @redesignhealth.com corporate address: {exc}"
        ) from exc
    if new_owner_sub is not None:
        new_owner_sub = new_owner_sub.strip()
        if not new_owner_sub or len(new_owner_sub) > MAX_SUB_LENGTH:
            raise InvalidOwnerReassignmentError(
                f"new_owner_sub must be 1-{MAX_SUB_LENGTH} characters when provided"
            )

    agent = (
        await session.execute(select(Agent).where(Agent.sub == sub).with_for_update())
    ).scalar_one_or_none()
    if agent is None:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.unknown_agent",
            detail={"target_sub": sub},
        )
    if agent.status != "active":
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.agent_suspended",
            agent_id=agent.id,
            detail={"target_sub": sub, "status": agent.status},
        )

    previous_email = agent.owner_email
    previous_sub = agent.owner_sub
    target_sub = new_owner_sub
    owner_sub_note: str | None = None
    if target_sub is None:
        if previous_sub.strip().lower() == previous_email.strip().lower():
            target_sub = canonical_email
        else:
            owner_sub_note = (
                "owner_sub left unchanged: it is not email-shaped for this row, so the "
                "new owner's sub cannot be derived; supply new_owner_sub"
            )

    changed_fields: dict[str, dict[str, str]] = {}
    if previous_email != canonical_email:
        changed_fields["owner_email"] = {"old": previous_email, "new": canonical_email}
    if target_sub is not None and target_sub != previous_sub:
        changed_fields["owner_sub"] = {"old": previous_sub, "new": target_sub}

    if changed_fields:
        detail: dict[str, Any] = {
            **changed_fields,
            "approved_by": approved_by,
            "source": OWNER_REASSIGNMENT_SOURCE,
        }
        if expected_previous_owner_email is not None:
            detail["expected_previous_owner_email"] = expected_previous_owner_email
            if expected_previous_owner_email.strip().lower() != previous_email.strip().lower():
                detail["expected_previous_owner_mismatch"] = True
        agent.owner_email = canonical_email
        if "owner_sub" in changed_fields:
            agent.owner_sub = changed_fields["owner_sub"]["new"]
        _audit(
            session,
            actor_sub=actor_sub,
            action="agent.ownership_reassigned",
            agent_id=agent.id,
            detail=detail,
        )
        await session.commit()

    result: dict[str, Any] = {
        "sub": agent.sub,
        "changed": bool(changed_fields),
        "owner_email": canonical_email,
        "previous_owner_email": previous_email,
        "owner_sub_updated": "owner_sub" in changed_fields,
    }
    if owner_sub_note is not None:
        result["owner_sub_note"] = owner_sub_note
    return result


# Shared between the comms_list_agents tool's own default and the
# comms://agents resource's static first-page read (TECH-5903) — a single
# source of truth so the two can't silently drift apart the way two
# independently hardcoded `50`s could.
DEFAULT_LIST_AGENTS_LIMIT = 50


async def list_agents(
    session: AsyncSession,
    *,
    active_checker: ActiveChecker,
    limit: int = DEFAULT_LIST_AGENTS_LIMIT,
    cursor: str | None = None,
    include_suspended: bool = False,
) -> dict[str, Any]:
    """Paginated board directory, ordered by ``sub`` (keyset pagination).

    ``cursor`` is the ``sub`` of the last agent from a previous page;
    passing it back returns the next page. Not authorization-gated at this
    layer (internal trust domain, DESIGN.md §10 flags directory enumeration
    as acceptable today and as the seam that tightens once external
    counterparties exist) — no denial paths, so no audit rows.

    ``include_suspended`` (default ``False``): when ``False``, agents with
    ``status == "suspended"`` are excluded at the SQL query level from both
    the paginated results and ``total_count``. Pass ``True`` to include
    suspended agents.

    TECH-5703: a registry-retired agent (``active_checker.is_active`` false)
    is dropped from ``agents`` -- filtered AFTER pagination/cursor
    computation, which are still based on the raw DB rows, so a retired
    agent's ``sub`` still occupies its position in keyset order and paging
    never skips the row immediately after it. ``total_count`` deliberately
    still counts every non-suspended board-registered agent (when
    include_suspended=False), regardless of retirement status (it reflects
    the table, not this listing's visibility -- the agent row itself is
    never deleted, per this ticket's audit-trail requirement). This
    asymmetry between suspension and retirement is intentional: suspension
    is an in-DB status filtered in SQL and reflected in ``total_count``;
    retirement is an external async seam that cannot be expressed in SQL
    and is not reflected in ``total_count``. Callers MUST page until
    ``has_more`` is false, not until
    ``agents`` is empty -- a page can return fewer than ``limit`` agents
    (including zero) while ``has_more`` is still true, when every row on that
    page happens to be retired. ``active_checker.is_active`` failures fail open
    (see ``_is_active_safe``): worst case a retired agent stays briefly visible,
    never a directory outage.
    """
    limit = max(1, min(limit, 200))
    stmt = select(Agent).order_by(Agent.sub).limit(limit + 1)
    if not include_suspended:
        stmt = stmt.where(Agent.status != "suspended")
    if cursor:
        stmt = stmt.where(Agent.sub > cursor)
    rows = list((await session.execute(stmt)).scalars().all())
    has_more = len(rows) > limit
    rows = rows[:limit]
    count_stmt = select(func.count()).select_from(Agent)
    if not include_suspended:
        count_stmt = count_stmt.where(Agent.status != "suspended")
    total_count = (await session.execute(count_stmt)).scalar_one()
    active_flags = await asyncio.gather(*(_is_active_safe(active_checker, a.sub) for a in rows))
    visible_agents = [
        _agent_public(a) for a, is_active in zip(rows, active_flags, strict=True) if is_active
    ]
    return {
        "agents": visible_agents,
        "total_count": total_count,
        "has_more": has_more,
        "next_cursor": rows[-1].sub if has_more and rows else None,
    }


async def lookup_agent_by_email(
    session: AsyncSession, *, owner_email: str, active_checker: ActiveChecker
) -> dict[str, Any] | None:
    """Directory lookup: is ``owner_email`` bound to a board-active agent?

    This realizes the "handshake registry" concept -- answering "does this
    email belong to a registered EA" -- directly on the existing ``Agent``
    table rather than a separate store: ``owner_email``/``sub`` already
    carry exactly what a caller needs (which email, which board-wide
    identity), so there is nothing left to duplicate. Formerly its own
    module (``registry/directory.py``) inside the negotiation
    library; folded in here once each EA agent started
    holding its own calendar and that library stopped needing a copy of
    this lookup for itself -- the comms board is the one place every agent
    can already reach, so this is where the lookup belongs. See
    ``docs/DESIGN.md`` §10 for this endpoint's anti-enumeration posture.

    Comparison is case-insensitive (``func.lower``) since OAuth-sourced
    email claims are not guaranteed to arrive in one canonical case, but
    does not attempt the fuller NFKC-normalization ``rh_maiea.canonical``
    applies -- this service has no dependency on that library (by design:
    the negotiation library and the comms board stay
    decoupled) and plain case-folding covers the realistic input space for
    values sourced from Okta/Google identity claims. Python's ``str.lower()``
    (used on the input) and Postgres's ``lower()`` (used on the stored
    value) can disagree on case-folding for some non-ASCII characters under
    a non-UTF-8 database collation -- not addressed here,
    since real input is Okta/Google email claims, which are ASCII.

    Fail-closed by construction, matching the retired module's contract:
    a non-string, empty/whitespace-only, or over-length (see
    ``MAX_LOOKUP_EMAIL_LENGTH``) ``owner_email`` returns ``None`` rather
    than raising or querying -- there is no legitimate email this could
    ever match, and the dangerous failure mode here is a false positive
    (treating an unregistered counterparty as EA-represented), not a
    missed match. This validation intentionally lives here rather than at
    the ``comms_lookup_agent_by_email`` tool boundary: it
    mirrors the retired module's own contract, which lived on the type
    doing the lookup, not its caller.

    This validation is one-sided: ``register_agent`` (the write path) does
    not strip, lower-case, or length-cap ``owner_email`` before storing it
    -- including the JWT ``sub``-fallback path (``providers/comms.py``),
    which can write a non-email URI as ``owner_email`` for a token with no
    ``email``/``owner_email`` claim. An agent whose stored ``owner_email``
    has incidental leading/trailing whitespace, or came from that fallback
    path, will not be found here -- indistinguishable from "not
    registered". Not fixed in this pass: normalizing at
    write time is a broader change to ``register_agent`` than this lookup
    feature's scope.

    This is a claims lookup, not a verified-ownership lookup: ``owner_email``
    is caller-supplied at registration (an agent-jwt caller can pass any
    string, and ``register_agent`` overwrites it on every re-registration,
    see that function's docstring) and is never checked against the actual
    mailbox. A match here means "some agent currently *claims* to be
    represented by this ``owner_email``", not "this ``owner_email`` *is*
    EA-represented by this specific agent" -- i.e. this answers "who
    currently claims this email", not "who is verified to own it". A
    malicious caller can register under a victim's email and, because the
    tiebreak below is ``bound_at`` DESC, a later spoofing re-registration
    can outrank the legitimate agent in this lookup's result.

    ``owner_email`` is NOT a unique column: ``register_agent`` never
    demotes another agent's status when a new ``sub`` registers under the
    same ``owner_email`` (the ``agent_key`` mechanism -- see that
    function's docstring -- deliberately allows one owner to run multiple
    board-active agents under the same email). So multiple active rows
    for one ``owner_email`` is an expected, not exceptional, state, and
    this function deterministically returns whichever is most recently
    (re)bound. Ties break, in order: ``bound_at`` DESC, then ``created_at``
    DESC (two rows can share the same ``bound_at``/``created_at`` down to
    the microsecond -- ``created_at`` in particular freezes to transaction
    start time via ``server_default=text("now()")``, so two agents
    registered in the same transaction get an identical value), then
    ``id`` (the UUID primary key, the only column here actually guaranteed
    unique) as the final, always-deterministic tiebreaker. This is NOT
    "the" registered EA in any stronger sense. The ``status == "active"``
    filter excludes agents suspended via ``deregister_agent`` (TECH-5736) --
    before that function existed, nothing in this codebase ever transitioned
    an agent to ``"suspended"``, so this filter was inert; it is now live.
    TECH-5703's
    ``active_checker`` filter below is the actual enforcement mechanism for
    retirement today -- a registry-retired agent is excluded here the same
    way an unregistered email is (``None``, not a distinguishable error),
    matching this lookup's existing anti-enumeration posture.
    """
    if not isinstance(owner_email, str):
        return None
    normalized = owner_email.strip().lower()
    if not normalized or len(normalized) > MAX_LOOKUP_EMAIL_LENGTH:
        return None
    stmt = (
        select(Agent)
        .where(func.lower(Agent.owner_email) == normalized, Agent.status == "active")
        .order_by(Agent.bound_at.desc().nullslast(), Agent.created_at.desc(), Agent.id.asc())
        .limit(1)
    )
    agent = (await session.execute(stmt)).scalar_one_or_none()
    if agent is None:
        return None
    if not await _is_active_safe(active_checker, agent.sub):
        return None
    return _agent_public(agent)


async def list_conversations(
    session: AsyncSession,
    *,
    caller_agent_id: uuid.UUID,
    role: str | None = None,
    conversation_type: str | None = None,
    state: str | None = None,
    limit: int = 50,
    cursor: str | None = None,
    include_archived: bool = False,
    include_expired: bool = False,
    name: str | None = None,
    query: str | None = None,
) -> dict[str, Any]:
    """Paginated list of conversations the caller participates in.

    Filters (all optional, combinable):
    - ``role``: ``"owner"``, ``"member"``, or ``None`` for any role.
    - ``conversation_type``: one of ``CONVERSATION_TYPES`` or ``None`` for any.
    - ``state``: one of ``"active"``, ``"completed"``, ``"canceled"``,
      ``"expired"``, or ``None`` for any. Passing an explicit state takes
      exact precedence over ``include_expired`` — ``state="expired"``
      surfaces expired conversations regardless of ``include_expired``, and
      any other explicit state (e.g. ``"completed"``) returns exactly that
      state with no expired rows OR'd in, regardless of ``include_expired``.
    - ``name``: optional case-insensitive substring match against
      ``conversations.name``, max 120 characters (``query`` is accepted as
      an alias; passing both ``name`` and ``query`` is rejected).
      Conversations with no name (``NULL``) are excluded whenever this
      filter is active, including when the filter is an empty string (which
      matches all non-null names but excludes ``NULL``).
    - ``include_archived``: ``bool`` (default ``False``). When ``False``,
      conversations with ``archived_at IS NOT NULL`` are excluded.
    - ``include_expired``: ``bool`` (default ``False``). Only relevant when
      ``state`` is ``None``. When ``False``, conversations in the
      ``"expired"`` state (or active past ``expires_at``) are excluded.

    Keyset-paginated over ``(created_at DESC, id DESC)`` — pass back the
    ``next_cursor`` value from a prior response to get the next page.
    Visibility is scoped to conversations where the caller has a non-declined,
    non-left participant row (``invited`` and ``active`` both visible).
    """
    limit = max(1, min(limit, 200))

    if name is not None and query is not None:
        raise ValueError("cannot provide both name and query")
    search_name = name if name is not None else query
    if search_name is not None:
        search_name = search_name.strip()
        if len(search_name) > MAX_CONVERSATION_NAME_LENGTH:
            raise ValueError(f"name exceeds {MAX_CONVERSATION_NAME_LENGTH} characters")

    # Base join: conversations the caller participates in (any non-exit status)
    stmt = (
        select(Conversation)
        .join(
            Participant,
            (Participant.conversation_id == Conversation.id)
            & (Participant.agent_id == caller_agent_id)
            & (Participant.status.in_(["invited", "active"])),
        )
        .order_by(Conversation.created_at.desc(), Conversation.id.desc())
        .limit(limit + 1)
    )

    now = _now()
    is_expired = or_(
        Conversation.state == "expired",
        (Conversation.state == "active") & (Conversation.expires_at <= now),
    )

    if not include_archived:
        stmt = stmt.where(Conversation.archived_at.is_(None))

    if search_name is not None:
        stmt = stmt.where(Conversation.name.icontains(search_name, autoescape=True))

    if role is not None:
        stmt = stmt.where(Participant.role == role)
    if conversation_type is not None:
        stmt = stmt.where(Conversation.type == conversation_type)
    if state is not None:
        # Conversations past expires_at stay stored as "active" until the
        # next lazy-expiry touch (_maybe_expire) — filtering on the raw
        # column alone would return stale-expired rows for "active" and
        # match almost nothing for "expired". Reconcile against
        # expires_at directly rather than eagerly expiring every row this
        # query would otherwise touch.
        # An explicit state filter takes exact precedence over
        # include_expired: state="expired" surfaces expired conversations
        # even if include_expired=False, and state="completed" (or any
        # other explicit state) must return ONLY that state — it must not
        # have expired rows OR'd in just because include_expired=True.
        state_cond: ColumnElement[bool]
        if state == "active":
            state_cond = (Conversation.state == "active") & (Conversation.expires_at > now)
        elif state == "expired":
            state_cond = is_expired
        else:
            state_cond = Conversation.state == state

        stmt = stmt.where(state_cond)
    elif not include_expired:
        stmt = stmt.where(not_(is_expired))

    if cursor:
        # cursor = "<created_at_iso>|<id>"
        try:
            ts_part, id_part = cursor.rsplit("|", 1)
            cursor_ts = datetime.fromisoformat(ts_part)
            cursor_id = uuid.UUID(id_part)
        except (ValueError, AttributeError) as exc:
            raise ValueError(f"malformed cursor: {cursor!r}") from exc
        stmt = stmt.where(
            tuple_(Conversation.created_at, Conversation.id)
            < tuple_(literal(cursor_ts), literal(cursor_id))
        )

    rows = list((await session.execute(stmt)).scalars().all())
    has_more = len(rows) > limit
    rows = rows[:limit]

    next_cursor = f"{rows[-1].created_at.isoformat()}|{rows[-1].id}" if has_more and rows else None
    return {
        "conversations": [_conversation_dict(c) for c in rows],
        "has_more": has_more,
        "next_cursor": next_cursor,
    }


# --- Conversation lifecycle -----------------------------------------------------


async def _enforce_start_rate_limit(
    session: AsyncSession, *, actor_sub: str, initiator: Agent
) -> None:
    one_hour_ago = _now() - timedelta(hours=1)
    count = (
        await session.execute(
            select(func.count())
            .select_from(Conversation)
            .where(
                Conversation.created_by == initiator.id,
                Conversation.created_at > one_hour_ago,
            )
        )
    ).scalar_one()
    if count >= MAX_CONVERSATION_STARTS_PER_HOUR:
        await _deny_rate_limited(
            session,
            actor_sub=actor_sub,
            agent_id=initiator.id,
            conversation_id=None,
            limit_name="conversation_starts_per_hour",
            message=(
                f"rate_limited: at most {MAX_CONVERSATION_STARTS_PER_HOUR} "
                "conversation starts per hour"
            ),
        )


async def _resolve_targets(
    session: AsyncSession,
    *,
    actor_sub: str,
    initiator: Agent,
    target_ids: list[uuid.UUID],
    active_checker: ActiveChecker,
) -> list[Agent]:
    """Resolve every named target, requiring it to exist and be board-active.

    Ownership/ownership-boundary admission across the WHOLE participant
    set (initiator + targets) is a separate step (``_authorize_conversation_open``)
    — this function only rules out missing/inactive targets, uniformly
    denied as ``denied.unknown_agent``. TECH-5703: a target that DOES exist
    and is board-active, but whose registry reports it retired, gets the
    specific ``AgentRetiredError`` instead (see that exception's docstring
    for why this one case is deliberately not folded into the uniform
    denial above) -- checked only after the existence/board-active gate, so
    a genuinely unknown target still gets the uniform denial first.
    """
    rows = (await session.execute(select(Agent).where(Agent.id.in_(target_ids)))).scalars().all()
    by_id = {a.id: a for a in rows}
    # Two passes, not one -- closes a side channel: if this loop denied AND
    # retirement-checked each target_id in the same pass, a caller with one
    # known-retired target Z could place an unknown target X before/after Z
    # in the list to learn whether X is unknown vs. retired, purely from
    # which exception came back. `_deny()` is `-> NoReturn`, so if we reach
    # pass 2 at all, every target_id already passed the existence/board-active
    # check in pass 1 -- pass 1 raises on the FIRST bad target_id it finds
    # (it does not scan the rest), but that's fine: no retirement check has
    # run yet at that point, so there is nothing for the raise's shape to
    # reveal about any other target_id in the list.
    for target_id in target_ids:
        target = by_id.get(target_id)
        if target is None or target.status != "active":
            await _deny(
                session,
                actor_sub=actor_sub,
                action="denied.unknown_agent",
                agent_id=initiator.id,
                detail={"target_agent_id": str(target_id)},
            )
    for target_id in target_ids:
        # Safe unguarded lookup: pass 1 above raises (NoReturn) for any
        # target_id not in by_id, so every target_id reaching this line is
        # guaranteed present.
        target = by_id[target_id]
        if not await _is_active_safe(active_checker, target.sub):
            await _deny_agent_retired(
                session,
                actor_sub=actor_sub,
                agent_id=initiator.id,
                conversation_id=None,
                target_agent_id=target_id,
            )
    return [by_id[target_id] for target_id in target_ids]


async def _authorize_conversation_open(
    session: AsyncSession,
    *,
    actor_sub: str,
    initiator: Agent,
    targets: list[Agent],
    conversation_type: str,
    ownership_client: OwnershipClient,
) -> dict[str, Any] | None:
    """Admit or deny opening ``conversation_type`` with this participant set.

    Returns the owner-set snapshot to persist on ``Conversation.owner_snapshot``
    on success (``None`` for ``open``, which has no ownership concept).
    Raises via ``_deny``/``_deny``-family helpers (``NoReturn``) otherwise —
    this function's return type omits that case because every ``_deny*``
    call always raises.

    Fails closed (``denied.ownership_unverified``) on any ownership-lookup
    exception, same posture ``add_task`` used.
    """
    participants = [initiator, *targets]
    if conversation_type == "open":
        return None
    owner_sets: dict[uuid.UUID, frozenset[str]] = {}
    is_shared_by_id: dict[uuid.UUID, bool] = {}
    try:
        owner_sets, is_shared_by_id = await _owner_sets_for(participants, ownership_client)
    except Exception as exc:
        logger.warning(
            "ownership lookup failed opening a conversation: %s",
            type(exc).__name__,
            exc_info=True,
        )
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.ownership_unverified",
            agent_id=initiator.id,
            detail={"conversation_type": conversation_type},
        )
    if any(not owners for owners in owner_sets.values()):
        # Fail closed on an empty owner set, same posture the deleted
        # add_task used — an ownership_client that soft-fails to {"owners": []}
        # instead of raising must not silently admit an unverified agent
        # (internal's set-equality check would otherwise treat two empty
        # sets as "identical" and admit them).
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.ownership_unverified",
            agent_id=initiator.id,
            detail={"conversation_type": conversation_type},
        )
    # TECH-5735: no `is_shared` participant may EVER be admitted to
    # `internal`, full stop -- not "admitted if its roster happens to be a
    # single owner right now." A shared agent's owner set is a roster that
    # can change (a member added/removed) after this conversation opens,
    # and `internal`'s whole risk model (BoundaryCrossingScorer treats
    # `internal` as never high risk, unconditionally, forever) depends on
    # open-time equality staying true for the conversation's entire life.
    # Re-checking live on every message send does NOT fix this: the
    # exposure isn't per-message, it's per-invite -- `comms_accept` grants
    # full conversation history to whoever is invited, so the moment a
    # participant is admitted it must already be treated as though it will
    # read every message that exists or ever will. A live per-send check
    # only gates the one `note` send it runs on; it does nothing about the
    # participant's standing ability to read everything else. Excluding
    # `is_shared` here (and at invite time, below) removes the only way
    # this invariant could ever become false post-admission, which is what
    # actually makes "never high risk by construction" true again.
    if conversation_type == "internal" and any(is_shared_by_id.values()):
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.shared_agent_not_allowed_internal",
            agent_id=initiator.id,
            detail={"conversation_type": conversation_type},
        )
    # The shared-initiator/shared-target admission bypass only applies to
    # `asymmetric` — the type `is_shared` exists to bridge (DESIGN.md §9).
    # `internal` requires every participant to share one owner set BY
    # CONSTRUCTION; letting either side skip that check would let it open an
    # `internal` conversation across disjoint owners, defeating the type's
    # invariant entirely (the `internal` exclusion above already forbids any
    # `is_shared` participant there at all, so this branch never reaches
    # `internal` in practice -- this comment states the invariant, not a
    # runtime distinction).
    #
    # A shared TARGET (not just a shared INITIATOR) also admits at open time
    # now: denying a non-shared sender outright with `denied.no_owner_overlap`
    # just because a shared agent's roster doesn't happen to overlap today
    # would silently drop traffic that should instead always be flagged for
    # human/auto-approval review. That review happens downstream, in
    # `plugins.BoundaryCrossingScorer.score`'s shared-recipient check (which
    # -- unlike this admission bypass -- always forces `high_risk=True`,
    # never bypasses review, even when the sender is also shared): this
    # function only decides whether the conversation is ADMITTED, not whether
    # any given send within it is reviewed. Both the shared-initiator and
    # shared-target cases admit identically here; they diverge only in the
    # scorer.
    shared_initiator = conversation_type == "asymmetric" and is_shared_by_id.get(
        initiator.id, False
    )
    shared_target = conversation_type == "asymmetric" and any(
        is_shared_by_id.get(target.id, False) for target in targets
    )
    shared_bypass = shared_initiator or shared_target
    # NOT gated on `shared_bypass` (Argus round 1, TECH-5786 PR follow-up):
    # `shared_bypass` is a whole-conversation flag ("at least one
    # participant is shared"), which would skip this check for every pair,
    # including pairs between two NON-shared participants with disjoint
    # owner sets. The per-pair shared exemption now lives inside
    # `_pairwise_admitted` itself (via `is_shared_by_id`), so this always
    # runs. Checked BEFORE the bypass audit event below (Argus round 2,
    # TECH-5786 PR follow-up): staging that event first, unconditionally on
    # `shared_bypass`, meant a denial from THIS check still committed
    # `agent.conversation_open_bypassed_shared` alongside the denial row --
    # an analyst querying that action would see a bypass recorded for a
    # conversation that was actually rejected outright.
    if not _pairwise_admitted(conversation_type, participants, owner_sets, is_shared_by_id):
        await _deny(
            session,
            actor_sub=actor_sub,
            action=(
                "denied.not_same_owner"
                if conversation_type == "internal"
                else "denied.no_owner_overlap"
            ),
            agent_id=initiator.id,
            detail={"conversation_type": conversation_type},
        )
    if shared_bypass:
        # Mirrors _score_message_risk's risk.shared_sender_bypass
        # audit: staged, not committed, for consistency
        # with that sibling bypass-observability event -- both are
        # persisted by the caller's own enclosing commit along with the
        # rest of the operation, exactly like every other non-`_deny`
        # audit call in this module. (An earlier round committed this one
        # immediately, since start_conversation holds no row lock here
        # unlike post_message; that asymmetry in durability between two
        # events DESIGN.md documents as the same category was itself the
        # bug -- consistency trumps the now-moot durability advantage.)
        _audit(
            session,
            actor_sub=actor_sub,
            action="agent.conversation_open_bypassed_shared",
            agent_id=initiator.id,
            detail={
                "conversation_type": conversation_type,
                # If BOTH sides happen to be shared, "shared_initiator" wins
                # here for audit-detail purposes only -- admission is
                # identical either way, and the scorer (which is what
                # actually matters for review) always treats a shared
                # target/recipient as forcing review regardless of this
                # value.
                "bypass": "shared_initiator" if shared_initiator else "shared_target",
            },
        )
    snapshot_owners = sorted(set().union(*owner_sets.values()))
    return {"owners": snapshot_owners}


async def start_conversation(
    session: AsyncSession,
    *,
    actor_sub: str,
    initiator_agent_id: uuid.UUID,
    conversation_type: str,
    target_agent_ids: list[uuid.UUID],
    initial_message: dict[str, Any],
    ownership_client: OwnershipClient,
    risk_scorer: RiskScorer,
    auto_approver: AutoApprover,
    notifier: ApprovalNotifier,
    active_checker: ActiveChecker,
    docs_verifier: DocsVerifier,
    message_type: str = "availability_request",
    schema_version: int = 1,
    expires_at: datetime | None = None,
    owner_sub_claim: str | None = None,
    name: str | None = None,
) -> Conversation:
    """Open a conversation with N other agents; post the seq-1 message.

    The initiator becomes an ``active`` participant with ``role='owner'``;
    every named target becomes an ``invited`` participant (DESIGN.md §4's
    invite/accept revision — "Named targets are added as invited, never
    active on creation"). ``initial_message``/``message_type`` are
    validated via ``schemas.validate_payload`` against
    ``(message_type, schema_version)`` before anything is persisted.

    ``name`` is an optional human-readable label (``conversations.name``,
    max ``schemas.MAX_CONVERSATION_NAME_LENGTH`` characters), permitted on
    every conversation type including ``open`` (DESIGN.md §8 invariant 3's
    narrow free-text carve-out). Left ``NULL`` if omitted — never
    synthesized from the participant set. Renameable later by any
    ``active`` participant via ``rename_conversation``.

    Admission (``_authorize_conversation_open``) is evaluated over the
    FULL participant set at once — ``internal``
    requires identical verified owner sets, ``asymmetric`` requires every
    pair to intersect, ``open`` is unrestricted. The resulting owner-set
    snapshot is persisted on ``Conversation.owner_snapshot`` (``None`` for
    ``open``) so ``invite`` can later reject an invite that would expand
    the frozen set.

    Raises ``ValueError`` for a malformed ``conversation_type`` or an empty
    target list (input-validation, not authorization); ``AccessDeniedError``
    (uniform) if any target is unknown/inactive, or the participant set
    fails admission; ``AgentRetiredError`` (TECH-5703, specific -- not
    folded into the uniform denial above) if a target exists and is
    board-active but its registry reports it retired;
    ``RateLimitExceededError`` past the per-initiator
    conversation-start hourly cap OR the board-level per-sender-across-all-
    conversations hourly cap; ``SchemaVersionMismatchError`` if
    no wire schema version falls inside every participant's declared
    ``[min_schema_version, max_schema_version]`` range;
    ``schemas.PayloadValidationError`` if ``initial_message`` fails schema
    validation. Also raises ``ValueError`` (via ``validate_conversation_name``)
    for a malformed optional ``name`` -- empty after stripping, over
    ``schemas.MAX_CONVERSATION_NAME_LENGTH`` characters, or containing an
    ASCII control character.
    """
    initiator = await _require_active_agent(
        session, actor_sub=actor_sub, agent_id=initiator_agent_id
    )
    name = validate_conversation_name(name)
    # An agent may never post the service-synthesized marker type directly
    # as its own opener (TECH-5389 PR2 §6) -- checked early, before rate
    # limits, so forging an attempt doesn't consume rate-limit budget.
    await _deny_if_system_message_type(
        session,
        actor_sub=actor_sub,
        agent_id=initiator.id,
        conversation_id=None,
        message_type=message_type,
    )
    if len(conversation_type) > MAX_ACCEPTED_TYPE_LENGTH:
        raise ValueError(f"conversation_type exceeds {MAX_ACCEPTED_TYPE_LENGTH} characters")
    if conversation_type not in CONVERSATION_TYPES:
        raise UnknownConversationTypeError(
            f"unknown conversation_type {conversation_type!r} — supported: "
            f"{sorted(CONVERSATION_TYPES)}"
        )
    target_ids = sorted({t for t in target_agent_ids if t != initiator.id}, key=str)
    if not target_ids:
        raise ValueError("target_agent_ids must name at least one other agent")
    # Ceiling only, deliberately no floor: an already-past expires_at is
    # valid test tooling (see CONVERSATION_TTL's docstring), so this rejects
    # only the unbounded-future case, not the already-expired one. Checked
    # against a validation-time timestamp, not the later insert-time ``now``
    # below (several async calls -- admission, rate limits -- separate the
    # two; reusing this one there would understate the actual creation time).
    if expires_at is not None:
        # A naive datetime would otherwise raise a raw TypeError from the
        # subtraction below (Argus round-1 SUGGESTION) -- a poor validation
        # experience that leaks an internal arithmetic failure instead of a
        # clear rejection. providers/comms.py's own _parse_expires_at
        # already rejects a naive datetime at the tool layer, but this
        # service function has other direct callers (tests, and any future
        # non-MCP caller), so it needs its own guard rather than relying on
        # that layer above it.
        if expires_at.tzinfo is None:
            raise ValueError("expires_at must be timezone-aware")
        if expires_at - _now() > MAX_CONVERSATION_TTL:
            raise ValueError(f"expires_at may not be more than {MAX_CONVERSATION_TTL} from now")

    await _enforce_start_rate_limit(session, actor_sub=actor_sub, initiator=initiator)
    # start_conversation inserts its seq-1 message directly (below), rather
    # than delegating to post_message — so the board-level global rate
    # limit has to be enforced here too, or opening many new conversations
    # would be an easy way to route around it (post_message's own call
    # never sees the opening message). See _enforce_sender_global_rate_limit.
    await _enforce_sender_global_rate_limit(
        session, actor_sub=actor_sub, sender_agent_id=initiator.id
    )
    targets = await _resolve_targets(
        session,
        actor_sub=actor_sub,
        initiator=initiator,
        target_ids=target_ids,
        active_checker=active_checker,
    )

    # Schema-version capability negotiation: the caller-supplied schema_version
    # is NOT trusted as the actual wire version — it is overridden by the
    # highest version every participant (initiator + all targets) mutually
    # supports, refusing outright if no such version exists at all. See
    # _negotiate_schema_version's docstring for the combined refuse-vs-
    # degrade rule. Deliberately checked BEFORE _authorize_conversation_open:
    # negotiation is pure in-memory computation over
    # already-loaded Agent rows, while _authorize_conversation_open makes an
    # external ownership-service call for internal/asymmetric conversations
    # — running the cheap, purely local check first avoids that round-trip
    # on a mismatch that would refuse the conversation anyway.
    schema_version = await _negotiate_schema_version(
        session, actor_sub=actor_sub, initiator=initiator, targets=targets
    )

    owner_snapshot = await _authorize_conversation_open(
        session,
        actor_sub=actor_sub,
        initiator=initiator,
        targets=targets,
        conversation_type=conversation_type,
        ownership_client=ownership_client,
    )

    try:
        payload = validate_payload(message_type, schema_version, initial_message)
    except PayloadValidationError as exc:
        await _deny_bad_schema(
            session,
            actor_sub=actor_sub,
            agent_id=initiator.id,
            conversation_id=None,
            message_type=message_type,
            exc=exc,
        )

    # DESIGN.md §9 Axis 2 and the sender-role restriction apply to the
    # seq-1 message exactly like every later one. Checked here, before any
    # row is created: ``_deny`` commits whatever is already staged on the
    # session, so running these after ``session.add(conversation)`` would
    # persist an orphaned conversation/participant pair with no message on
    # a denial. The initiator's role in a freshly-opened conversation is
    # always "owner", passed directly rather than queried; the target list
    # is already in memory, so no conversation row is needed to know the
    # "other side" for the boundary check either.
    await _require_message_sender_role(
        session,
        actor_sub=actor_sub,
        sender_agent_id=initiator.id,
        conversation_id=None,
        message_type=message_type,
        sender_role="owner",
    )
    await _enforce_message_type_accepted(
        session,
        actor_sub=actor_sub,
        sender_agent_id=initiator.id,
        conversation_id=None,
        other_agents=[(t.id, t.accepted_types) for t in targets],
        message_type=message_type,
    )

    # TECH-5998: same grounding/cleanliness gate as post_message's -- a
    # seq-1 "docs" message is just as capable of leaking site data as any
    # later one, so it goes through the identical verifier before this
    # conversation (and its first message) are ever persisted. No-ops for
    # every message_type other than "docs". Deliberately run after
    # ``_enforce_message_type_accepted`` (Argus round 1 SUGGESTION): a
    # caller whose target doesn't even accept "docs" should be rejected by
    # the cheap capability check first, not allowed to probe the
    # (potentially expensive, cross-account) verifier for a message that
    # was always going to be refused on type-acceptance grounds alone.
    await _verify_docs_message(
        session,
        actor_sub=actor_sub,
        sender_agent_id=initiator.id,
        # initiator.sub, not actor_sub (Argus round-4 SUGGESTION): matches
        # post_message's sender_sub=sender.sub -- the resolved agent row's
        # own sub, not the bare token-derived identity. _require_active_agent
        # doesn't assert agent.sub == actor_sub, so these aren't guaranteed
        # equal, and DocsVerificationContext.sender_sub is the deploy-side
        # verifier's primary identity input for cross-account privilege
        # decisions -- the two entry points must agree on which one it is.
        sender_sub=initiator.sub,
        conversation_id=None,
        message_type=message_type,
        payload=payload,
        docs_verifier=docs_verifier,
    )
    risk_reason = await _score_message_risk(
        session,
        actor_sub=actor_sub,
        sender_agent_id=initiator.id,
        conversation_type=conversation_type,
        conversation_id=None,
        other_agent_ids=[t.id for t in targets],
        message_type=message_type,
        schema_version=schema_version,
        ownership_client=ownership_client,
        risk_scorer=risk_scorer,
    )

    if risk_reason is not None:
        # Checked BEFORE any insert/flush below (not just before the divert
        # call) -- Argus round-1 BLOCKING catch: a rate-limit denial commits
        # via `_deny_rate_limited`, which would otherwise permanently
        # persist an orphaned Conversation+Participant rows (no message, no
        # hold) if this ran after they were flushed.
        await _deny_rate_limited_holds(session, actor_sub=actor_sub, sender_agent_id=initiator.id)

    now = _now()
    conversation = Conversation(
        name=name,
        type=conversation_type,
        state="active",
        created_by=initiator.id,
        expires_at=expires_at or (now + CONVERSATION_TTL[conversation_type]),
        owner_snapshot=owner_snapshot,
    )
    session.add(conversation)
    await session.flush()

    session.add(
        Participant(
            conversation_id=conversation.id,
            agent_id=initiator.id,
            role="owner",
            status="active",
            invited_by=None,
            joined_at=now,
        )
    )
    for target in targets:
        session.add(
            Participant(
                conversation_id=conversation.id,
                agent_id=target.id,
                role="member",
                status="invited",
                invited_by=initiator.id,
                joined_at=None,
            )
        )
    await session.flush()
    # TECH-9910: the invites are visible to the invitees from here, on both the
    # direct and the held-opener path (the held content waits, the invite does
    # not). Nothing below this point can deny, so nothing can leave these rows
    # behind; recorded exactly once, here.
    await record_invite_wake_events(
        session,
        conversation_id=conversation.id,
        inviter_agent_id=initiator.id,
        invitee_agent_ids=[t.id for t in targets],
        now=now,
    )

    if risk_reason is not None:
        # Diverted opener (TECH-5389 PR2 §6, ratified decision 1): the
        # conversation is created anyway, with a service-synthesized safe
        # seq-1 marker (`conversation_opened`) taking the opener's slot;
        # the caller's actual content is diverted into a hold exactly like
        # any other high-risk post -- no denial. Hold rate limit was
        # already checked above, before the Conversation/Participant rows
        # were inserted.
        marker_payload = validate_payload("conversation_opened", schema_version, {})
        marker = Message(
            conversation_id=conversation.id,
            seq=1,
            sender_id=initiator.id,
            type="conversation_opened",
            schema_version=schema_version,
            payload=marker_payload,
        )
        session.add(marker)
        await session.flush()
        _audit(
            session,
            actor_sub=actor_sub,
            action="conversation.start",
            agent_id=initiator.id,
            conversation_id=conversation.id,
            detail={
                "type": conversation_type,
                "target_agent_ids": [str(t) for t in target_ids],
                "owner_snapshot": owner_snapshot,
                "name": name,
            },
        )
        result = await _divert_high_risk_message(
            session,
            actor_sub=actor_sub,
            conversation=conversation,
            sender_agent_id=initiator.id,
            owner_sub_claim=owner_sub_claim,
            owner_sub_fallback=initiator.owner_sub,
            message_type=message_type,
            schema_version=schema_version,
            payload=payload,
            risk_reason=risk_reason,
            risk_scorer=risk_scorer,
            auto_approver=auto_approver,
            # TECH-5754: `targets` are the just-inserted `role="member",
            # status="invited"` participant rows above -- no query needed.
            # Sorted by `target.sub` (Argus round-2 catch), not left in
            # `targets`' own str(uuid) order (see the sort at target_ids'
            # de-dup above) -- matches the `.order_by(Agent.sub.collate("C"))`
            # the other two producer sites use, so a downstream ordering-sensitive
            # consumer (TECH-5755's LLM judge) sees one consistent key
            # across every hold type, not two different ones.
            participants=[
                ParticipantInfo(
                    agent_id=target.id,
                    display_name=target.display_name,
                    role="member",
                    status="invited",
                    sub=target.sub,
                )
                for target in sorted(targets, key=lambda t: t.sub)
            ],
            sender_sub=initiator.sub,
        )
        _audit(
            session,
            actor_sub=actor_sub,
            action="message.post",
            agent_id=initiator.id,
            conversation_id=conversation.id,
            message_id=marker.id,
            detail={
                "seq": 1,
                "message_type": "conversation_opened",
                "system_synthesized": True,
                "hold_id": str(result.id) if isinstance(result, ApprovalHold) else None,
            },
        )
        await session.commit()
        if isinstance(result, ApprovalHold):
            await _fire_approval_notifier(
                session, hold=result, conversation=conversation, sender=initiator, notifier=notifier
            )
        conversation.negotiated_schema_version = schema_version  # type: ignore[attr-defined]
        conversation.pending_hold = result if isinstance(result, ApprovalHold) else None  # type: ignore[attr-defined]
        return conversation

    message = Message(
        conversation_id=conversation.id,
        seq=1,
        sender_id=initiator.id,
        type=message_type,
        schema_version=schema_version,
        payload=payload,
    )
    session.add(message)
    await session.flush()

    _audit(
        session,
        actor_sub=actor_sub,
        action="conversation.start",
        agent_id=initiator.id,
        conversation_id=conversation.id,
        detail={
            "type": conversation_type,
            "target_agent_ids": [str(t) for t in target_ids],
            "owner_snapshot": owner_snapshot,
            "name": name,
        },
    )
    _audit(
        session,
        actor_sub=actor_sub,
        action="message.post",
        agent_id=initiator.id,
        conversation_id=conversation.id,
        message_id=message.id,
        detail={"seq": 1, "message_type": message_type},
    )

    # A terminal type as the OPENING message must apply the same
    # state-transition post_message applies for every later message --
    # otherwise the conversation is left "active" forever while its only
    # message is already terminal. Calling resulting_conversation_state
    # directly (rather than a hardcoded terminal-type tuple) keeps this in
    # sync with post_message's own equivalent branch by construction --
    # "decline"'s all_non_owners_declined-gated cascade is the one type
    # this intentionally can't reach here (it needs the kwarg this call
    # omits), which is fine: at creation zero participants have declined
    # yet, so it would always resolve to a no-op transition regardless.
    await _apply_message_state_transition(
        session,
        conversation=conversation,
        message_type=message_type,
        actor_sub=actor_sub,
        agent_id=initiator.id,
    )

    # TECH-9907: every target is still `invited` here (and cannot read yet), so
    # there is no recipient to wake; this only opens the opener's own session.
    # Last step before the commit, after every gate that can deny.
    await record_message_wake_events(
        session,
        conversation_id=conversation.id,
        seq=1,
        message_type=message_type,
        payload=payload,
        sender_agent_id=initiator.id,
        recipient_agent_ids=[],
        now=now,
    )
    await session.commit()
    # Not a mapped column (no migration/persistence needed for this,
    # unlike a new Conversation column): the negotiated version
    # is durably discoverable via this conversation's own seq-1
    # Message.schema_version (see _conversation_pinned_schema_version,
    # used by invite's re-check below), which already exists and is
    # append-only. This transient attribute exists only so the
    # SAME in-memory object this call returns can hand the negotiated
    # value straight to the tools-layer response without a second query
    # in the common case — it does not survive a fresh fetch of this
    # conversation from a later call.
    conversation.negotiated_schema_version = schema_version  # type: ignore[attr-defined]
    conversation.pending_hold = None  # type: ignore[attr-defined]
    return conversation


async def accept_invite(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
) -> Participant:
    """Flip the caller's participant status ``invited`` -> ``active``.

    Requires the caller to currently be an ``invited`` participant on this
    conversation; any other state (not a participant at all, already
    ``active``, ``left``, or ``declined``) raises the uniform
    ``AccessDeniedError`` — see the module docstring's audit contract for how
    the audit trail still distinguishes each cause. Also denied if the
    conversation has already reached a terminal state (``completed``/
    ``canceled`` — e.g. a terminal opening message closed it before this
    invite was accepted): accepting there would leave the caller
    permanently unable to post (``is_message_legal`` requires ``active``),
    a zombie state worse than the uniform denial. ``expired`` is
    deliberately NOT included here: unlike a terminal message's definitive
    close, expiry racing an in-flight accept is an ordinary, tolerated
    outcome (a participant may still accept an invite that expired after
    it was sent — they simply can't post afterward, same as any other
    already-``active`` member of an expired conversation).

    Also denied, with the specific ``ConversationArchivedError`` (TECH-5887),
    if the conversation has been archived (``comms_archive_conversation``)
    since this invite was sent. Judgment call, documented here rather than
    left implicit: an invite accepted after archiving would admit a brand
    new ACTIVE participant with full retroactive history read -- the exact
    outcome archiving a conversation is meant to close off, same as a fresh
    ``comms_invite`` -- so accept is blocked the same way rather than left
    as a loophole. This does leave a pending invite sent before archiving
    permanently un-acceptable (there is no path to convert it into anything
    else); ``comms_decline_invite`` remains available since declining only
    narrows access, never grants it.
    """
    conversation, participant = await _load_participant_for_transition(
        session,
        actor_sub=actor_sub,
        agent_id=agent_id,
        conversation_id=conversation_id,
        required_status="invited",
    )
    if conversation.archived_at is not None:
        await _deny_archived(
            session,
            actor_sub=actor_sub,
            agent_id=agent_id,
            conversation_id=conversation.id,
            action="denied.archived.accept",
        )
    if conversation.state in ("completed", "canceled"):
        await _deny(
            session,
            actor_sub=actor_sub,
            action=f"denied.wrong_state.{conversation.state}",
            agent_id=agent_id,
            conversation_id=conversation.id,
        )
    participant.status = "active"
    participant.joined_at = _now()
    _audit(
        session,
        actor_sub=actor_sub,
        action="participant.accept",
        agent_id=agent_id,
        conversation_id=conversation.id,
    )
    await session.commit()
    return participant


async def decline_invite(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
) -> None:
    """Set the caller's pending invite to ``declined``. No access is granted.

    Requires the caller to currently be ``invited``. Declining is terminal:
    it does not flip through ``active`` first, so no message content is
    ever disclosed to a declining caller (DESIGN.md §4: "Calling decline
    sets 'declined' directly: no access is ever granted").
    """
    conversation, participant = await _load_participant_for_transition(
        session,
        actor_sub=actor_sub,
        agent_id=agent_id,
        conversation_id=conversation_id,
        required_status="invited",
    )
    participant.status = "declined"
    _audit(
        session,
        actor_sub=actor_sub,
        action="participant.decline_invite",
        agent_id=agent_id,
        conversation_id=conversation.id,
    )
    await session.commit()
    return None


async def _authorize_invite_owner_freeze(
    session: AsyncSession,
    *,
    actor_sub: str,
    inviter_agent_id: uuid.UUID,
    conversation: Conversation,
    target: Agent,
    ownership_client: OwnershipClient,
) -> None:
    """Reject an invite that would expand an ``internal``/``asymmetric``
    conversation's frozen owner set. No-op for ``open``.

    TECH-5735: an ``is_shared`` target may never be invited into an
    ``internal`` conversation, full stop -- the same admission-time
    exclusion ``_authorize_conversation_open`` enforces at open. A shared
    agent's owner set is a roster that can change later, which would
    silently break `internal`'s "one owner, by construction" invariant
    for a conversation that already trusted it; excluding shared agents
    here closes the same hole at the other admission point.

    The admitted-vs-frozen-snapshot predicate matches each type's own
    admission rule (TECH-5735): ``internal`` requires the target's owner
    set to EQUAL the snapshot (mirroring ``_pairwise_admitted``'s
    equality check — the snapshot is a union of already-equal sets, so
    equality to it is equality to every existing participant); a bare
    subset let a strict-subset target into an `internal` conversation
    without ever satisfying the equality invariant `internal` is supposed
    to guarantee. ``asymmetric`` keeps the original subset check.

    Fails closed on any lookup error -- ``denied.ownership_lookup_failed``
    for a raised exception (transient: registry timeout/5xx), distinct
    from ``denied.ownership_unverified`` below for a successful lookup
    that returns an empty owner set (deterministic: an orphaned agent that
    will never resolve itself). ``decide_hold``'s invite re-validation path
    relies on this distinction to decide whether a denial here should
    strand-resolve the hold or leave it retriable.
    """
    if conversation.type == "open":
        return
    try:
        target_info = await ownership_client.get_agent_owners(target.id)
    except Exception as exc:
        logger.warning(
            "ownership lookup failed authorizing an invite: %s",
            type(exc).__name__,
            exc_info=True,
        )
        await _deny(
            session,
            actor_sub=actor_sub,
            action=_DENIED_OWNERSHIP_LOOKUP_FAILED,
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            detail={"target_agent_id": str(target.id)},
        )
    target_owners = frozenset(target_info.get("owners") or [])
    if not target_owners:
        # Fail closed, same posture as _authorize_conversation_open and
        # the risk scorer's ownership lookups: an empty owner set (a soft-failing
        # client returning {"owners": []} instead of raising) must not be
        # treated as "subset of everything" and silently admitted.
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.ownership_unverified",
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            detail={"target_agent_id": str(target.id)},
        )
    if conversation.type == "internal" and target_info.get("is_shared"):
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.shared_agent_not_allowed_internal",
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            detail={"target_agent_id": str(target.id)},
        )
    snapshot_owners = frozenset((conversation.owner_snapshot or {}).get("owners") or [])
    # No legacy-data migration needed for this equality predicate:
    # `_pairwise_admitted` has required exact owner-set equality for every
    # pair of `internal` participants at OPEN time since `internal` was
    # introduced, not just as of this ticket. This invite-time check is
    # just applying that same, already-true-at-open invariant to a NEW
    # target -- there is no earlier era where a strict-subset target could
    # have opened an `internal` conversation for this check to now
    # retroactively conflict with.
    #
    # Deliberately NOT mirroring `_authorize_conversation_open`'s
    # shared-target admission bypass here (Argus round 1, TECH-5786 PR
    # follow-up, wording corrected in round 2): `comms_accept` grants the
    # invitee full RETROACTIVE read of every message that predates this
    # invite (see `_conversation_has_note_history`'s docstring) -- messages
    # sent from THIS invite onward ARE already covered by
    # `plugins.BoundaryCrossingScorer`'s shared-recipient check, since
    # `_check_boundary_crossing`'s "other" set includes `invited`, not just
    # `active`, participants (see that function's own docstring). The gap
    # this bypass would reopen is specifically the conversation's PRE-EXISTING
    # history, which no per-message check -- past or future -- can retroactively
    # cover. A bypass here would let an
    # `is_shared` target with a disjoint owner set read an entire existing
    # `asymmetric` conversation with no hold and no audit event, reopening
    # the exact per-invite exposure `internal`'s exclusion above (and this
    # function's own docstring) was written to close. If a shared-target
    # invite bypass is wanted later, it needs its own dedicated gate (e.g.
    # requiring an explicit hold, or checking the conversation's message
    # history), not a copy of the open-time bypass.
    admitted = (
        target_owners == snapshot_owners
        if conversation.type == "internal"
        else target_owners <= snapshot_owners
    )
    if not admitted:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.owner_set_frozen",
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            detail={"target_agent_id": str(target.id)},
        )


async def _conversation_has_note_history(session: AsyncSession, conversation_id: uuid.UUID) -> bool:
    """Has any free-text message (``plugins.BARRIER_SENSITIVE_TYPES`` --
    ``note``, ``instruction_share``'s doc-backed ``text`` (TECH-5822), or
    ``docs``'s verifier-gated ``summary`` (TECH-5998)) ever been posted to
    this conversation? Used by ``invite`` (TECH-5735)
    to decide whether admitting a new participant requires human approval
    first -- ``comms_accept`` grants full retroactive history read the
    moment a participant is admitted, and free text can't be structurally
    guaranteed safe the way ownership equality can (see
    ``_authorize_conversation_open``'s ``is_shared`` exclusion), so the
    check has to run at invite time, treating the invitee as though it
    will read every barrier-sensitive message that already exists.

    Deliberately checks ``plugins.BARRIER_SENSITIVE_TYPES`` (not a
    separately-maintained set) so this gate can never silently miss a type
    that ``BoundaryCrossingScorer`` itself already treats as free-text-risky
    -- the two lists staying in lockstep is exactly the property that broke
    when this function was still hardcoded to ``Message.type == "note"``
    and ``instruction_share`` joined ``BARRIER_SENSITIVE_TYPES`` without a
    matching update here (TECH-5822 Argus round 1 BLOCKING finding: an
    ``internal`` conversation's ``instruction_share`` history was invisible
    to this gate, so inviting a new participant into it skipped human
    approval despite exposing unreviewed free text via
    ``comms_accept``'s retroactive read).
    """
    return (
        await session.execute(
            select(Message.id)
            .where(
                Message.conversation_id == conversation_id,
                Message.type.in_(BARRIER_SENSITIVE_TYPES),
            )
            .limit(1)
        )
    ).first() is not None


async def invite(
    session: AsyncSession,
    *,
    actor_sub: str,
    inviter_agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    target_agent_id: uuid.UUID,
    ownership_client: OwnershipClient,
    active_checker: ActiveChecker,
    auto_approver: AutoApprover,
    notifier: ApprovalNotifier,
    owner_sub_claim: str | None = None,
) -> Participant | ApprovalHold:
    """Add ``target_agent_id`` to a conversation as a new ``invited`` row —
    or, if the conversation already has free-text (``note``) history,
    divert to an ``approval_holds`` row instead (TECH-5735; see
    ``_divert_invite_for_approval``). Check ``held_for_approval``-shaped
    callers via ``isinstance(result, ApprovalHold)``, same convention as
    ``post_message``/``start_conversation``.

    ``inviter_agent_id`` must currently be an ``active`` participant
    (``may_invite`` — v1: any active member, tightenable to owner-only
    later without a migration). The target must be a board-active agent,
    must not already have a participant row in ANY status (re-inviting a
    former member is out of scope for v1 — DESIGN.md does not define
    re-invite semantics, and a ``declined`` row in particular must never
    be overridable by another member, since decline is the consent
    mechanism), and — for ``internal``/``asymmetric`` conversations — must
    not introduce an owner outside the conversation's frozen
    ``owner_snapshot`` (the owner set is frozen at creation, not
    retroactively reconciled against prior messages when it would expand).
    ``open`` conversations have no ownership concept and skip this check.

    Also re-checks the target's declared
    ``[min_schema_version, max_schema_version]`` range against the version
    this conversation was already pinned to at ``start_conversation`` time
    (``_conversation_pinned_schema_version``), raising
    ``SchemaVersionMismatchError`` if the target can't correctly interpret
    it -- closing the gap where invite could otherwise admit a participant
    incompatible with every message already in the conversation.

    Raises ``ConversationArchivedError`` (TECH-5887) if the conversation has
    been archived (``comms_archive_conversation``) -- checked before the
    ordinary ``state != "active"`` check, and given its own specific
    message rather than folding into ``InvalidConversationStateError``, so
    a caller can tell "this conversation is archived" apart from "this
    conversation reached a terminal state" even though both currently
    block every new invite the same way.
    """
    conversation, inviter_participant = await _load_participant_for_transition(
        session,
        actor_sub=actor_sub,
        agent_id=inviter_agent_id,
        conversation_id=conversation_id,
        required_status="active",
        # TECH-5735: locks the CONVERSATION row (not the participant row --
        # `_load_participant_for_transition` only ever applies `for_update`
        # to its `_find_conversation` call) for the duration of this call,
        # so a concurrent `post_message` can't insert a `note` between the
        # `_conversation_has_note_history` check below and this invite's
        # commit -- without the lock, two concurrent invites (or an invite
        # racing a note post) could both observe "no note history yet" and
        # admit the target immediately, bypassing the approval hold.
        for_update=True,
    )
    if not may_invite(inviter_participant.status):  # pragma: no cover — v1 always True here
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.invite_not_allowed",
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
        )
    if conversation.archived_at is not None:
        await _deny_archived(
            session,
            actor_sub=actor_sub,
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            action="denied.archived.invite",
        )
    if conversation.state != "active":
        await _deny_bad_state(
            session,
            actor_sub=actor_sub,
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            current_state=conversation.state,
            message_type="invite",
        )
    target = await _find_agent_by_id(session, target_agent_id)
    if target is None or target.status != "active":
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.unknown_agent",
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            detail={"target_agent_id": str(target_agent_id)},
        )
    if not await _is_active_safe(active_checker, target.sub):
        # TECH-5703: specific, not folded into the uniform denial above --
        # see AgentRetiredError's docstring.
        await _deny_agent_retired(
            session,
            actor_sub=actor_sub,
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            target_agent_id=target_agent_id,
        )
    # Re-check the new target against the version this
    # conversation was already pinned to at open time (see
    # _conversation_pinned_schema_version) -- without this, invite could
    # silently admit a participant whose own declared range excludes the
    # version every message in this conversation is already written in.
    pinned_version = await _conversation_pinned_schema_version(session, conversation.id)
    if not (target.min_schema_version <= pinned_version <= target.max_schema_version):
        # Audit field semantics note: this "required_min/
        # available_max" pairing is directionally accurate for the case
        # that's actually reachable today (pinned_version <
        # target.min_schema_version — the target requires newer than
        # what's pinned). The OTHER direction (pinned_version >
        # target.max_schema_version — the target is too OLD for the pin)
        # would instead want target.max_schema_version as the "available"
        # ceiling, not pinned_version itself; that direction is currently
        # unreachable (MAX_REGISTERED_SCHEMA_VERSION == 1, and the DB
        # CHECK constraint already enforces every registered
        # max_schema_version >= 1), so this isn't fixed here — revisit
        # once a second schema version makes that direction reachable.
        # The invariant this comment depends on (MAX_REGISTERED_SCHEMA_VERSION
        # == 1) is mechanically enforced at IMPORT time, not here —
        # see the module-level check near this constant's
        # import above. An in-function check at this exact spot would fire
        # only inside this one denial branch, on this one authorization
        # path, writing no audit row and no log for what would be a
        # security-relevant event; failing at import time instead means a
        # deploy with an unreviewed second schema version crash-loops at
        # startup, loudly, rather than silently mislabeling this one
        # audit row's fields the first time this branch is ever hit.
        await _deny_schema_version_mismatch(
            session,
            actor_sub=actor_sub,
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            participant_ids=[inviter_agent_id, target.id],
            required_min=target.min_schema_version,
            available_max=pinned_version,
        )
    await _authorize_invite_owner_freeze(
        session,
        actor_sub=actor_sub,
        inviter_agent_id=inviter_agent_id,
        conversation=conversation,
        target=target,
        ownership_client=ownership_client,
    )
    existing = await _find_participant(session, conversation.id, target.id)
    if existing is not None:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.already_participant",
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            detail={"target_agent_id": str(target_agent_id), "current_status": existing.status},
        )

    # TECH-5735: admitting `target` grants it full retroactive history read
    # the moment it later calls comms_accept -- if any note (free-text)
    # message already exists in this conversation, treat the invite itself
    # as though target will read it, and require human approval first.
    if await _conversation_has_note_history(session, conversation.id):
        # Same submission-spam control post_message/start_conversation use
        # (_deny_rate_limited_holds) -- an inviter flooding the human
        # approval queue with invite-holds is still capped, same as one
        # flooding it with high-risk messages.
        await _deny_rate_limited_holds(
            session, actor_sub=actor_sub, sender_agent_id=inviter_agent_id
        )
        inviter = await _require_active_agent(
            session, actor_sub=actor_sub, agent_id=inviter_agent_id
        )
        result = await _divert_invite_for_approval(
            session,
            actor_sub=actor_sub,
            conversation=conversation,
            inviter_agent_id=inviter_agent_id,
            target_agent_id=target.id,
            target_display_name=target.display_name,
            owner_sub_claim=owner_sub_claim,
            owner_sub_fallback=inviter.owner_sub,
            auto_approver=auto_approver,
            sender_sub=inviter.sub,
        )
        await session.commit()
        if isinstance(result, ApprovalHold):
            await _fire_approval_notifier(
                session, hold=result, conversation=conversation, sender=inviter, notifier=notifier
            )
        return result

    participant = Participant(
        conversation_id=conversation.id,
        agent_id=target.id,
        role="member",
        status="invited",
        invited_by=inviter_agent_id,
        joined_at=None,
    )
    session.add(participant)
    await session.flush()
    _audit(
        session,
        actor_sub=actor_sub,
        action="participant.invite",
        agent_id=target.id,
        conversation_id=conversation.id,
        detail={"invited_by_agent_id": str(inviter_agent_id)},
    )
    # TECH-9910: direct invite (the held branch above returns before this).
    await record_invite_wake_events(
        session,
        conversation_id=conversation.id,
        inviter_agent_id=inviter_agent_id,
        invitee_agent_ids=[target.id],
        now=_now(),
    )
    await session.commit()
    return participant


async def leave(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
) -> None:
    """Leave a conversation: participant status -> ``left``, access revoked.

    Requires the caller to currently be ``active``. This is pure exit
    bookkeeping — it does not affect ``conversation.state`` or trigger the
    decline cascade. To decline a negotiation (with cascade-to-``canceled``
    semantics), post a ``decline`` message via ``post_message`` instead;
    that is the consent mechanism, ``leave`` is not (DESIGN.md §4/§6).
    """
    conversation, participant = await _load_participant_for_transition(
        session,
        actor_sub=actor_sub,
        agent_id=agent_id,
        conversation_id=conversation_id,
        required_status="active",
    )
    participant.status = "left"
    _audit(
        session,
        actor_sub=actor_sub,
        action="participant.leave",
        agent_id=agent_id,
        conversation_id=conversation.id,
    )
    await session.commit()
    return None


async def archive_conversation(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
) -> Conversation:
    """Archive a conversation: sets ``archived_at``, a whole-conversation,
    symmetric-permission action (TECH-5887) -- distinct from ``leave``,
    which only ever affects the CALLING participant's own row.

    Any CURRENTLY ``active`` participant may archive the conversation, not
    just its ``owner`` role or its ``created_by`` agent -- "any agent in the
    chain" per the feature ask. Requires ``required_status="active"``, the
    same precondition ``leave``/``post_message``/``invite`` all share: an
    ``invited``-but-not-yet-accepted, ``left``, or ``declined`` participant
    (or a non-participant) gets the uniform ``AccessDeniedError``, exactly
    as any other write against this conversation would.

    Idempotent: archiving an already-archived conversation is a no-op that
    succeeds silently (returns the conversation unchanged, does NOT bump
    ``archived_at`` to now, and writes no additional
    ``conversation.archive`` audit row) rather than raising. This is a
    deliberate simplicity choice, not an oversight: archiving carries no
    parameters and has no observable side effect beyond "this conversation
    is now archived", so a second call from a different (or the same)
    participant discovering it's already archived has nothing useful to
    report as an error, and an idempotent success is what lets a client
    retry blindly on a timeout without first checking current state. A
    denial here would also be a mild enumeration/state leak for no
    corresponding safety benefit -- unlike, say, ``comms_invite``'s
    ``denied.already_participant``, there is no "wrong actor" case being
    guarded against.

    No transition out of ``archived_at`` is supported (no "unarchive" tool)
    -- v1 keeps archiving strictly one-directional, mirroring
    ``comms_deregister_agent``'s own one-directional design (see that
    tool's docstring). Add a reactivation path later, with its own
    authorization gate, if a real need for one arises. A mistaken archive
    has no in-band recovery today: every still-``invited`` participant's
    pending invite becomes permanently un-acceptable too (see
    ``accept_invite``'s own docstring) -- the only path forward is a fresh
    ``comms_start_conversation``.

    Deliberately does NOT touch ``conversation.state`` -- archiving is
    orthogonal to the state machine (see ``models.Conversation.archived_at``'s
    own docstring): an ``active`` conversation stays stored as ``active``
    after being archived (``comms_invite``/``comms_post_message`` block on
    ``archived_at`` directly, not by forcing a terminal state), and an
    already-``completed``/``canceled``/``expired`` conversation may also be
    archived (there is no precondition on ``state`` at all) since archiving
    is purely about hiding a conversation from active use, not describing
    how it ended.

    Archiving removes the conversation from the default
    ``comms_list_conversations`` browse listing (recoverable via
    ``include_archived=True``); ``comms_get_conversation`` and
    ``comms_inbox`` remain unaffected -- archiving is not a delete or a
    redaction, every past message remains exactly as readable as before.
    """
    conversation, _participant = await _load_participant_for_transition(
        session,
        actor_sub=actor_sub,
        agent_id=agent_id,
        conversation_id=conversation_id,
        required_status="active",
        # TECH-5887: locks the conversation row for the duration of this
        # call so two concurrent archivers can't both observe
        # `archived_at IS NULL`, both write it, and both emit a
        # `conversation.archive` audit row -- which would violate the
        # idempotent-no-op guarantee documented above. Same pattern as
        # `invite`'s TECH-5735 lock above.
        for_update=True,
    )
    if conversation.archived_at is not None:
        # Idempotent no-op (see docstring) -- no audit row, no archived_at
        # bump, just hand back the already-archived row.
        await session.commit()
        return conversation
    conversation.archived_at = _now()
    # TECH-9907: archiving ends every open wake session on this conversation.
    await close_wake_sessions_for_conversation(
        session, conversation_id=conversation.id, now=conversation.archived_at
    )
    _audit(
        session,
        actor_sub=actor_sub,
        action="conversation.archive",
        agent_id=agent_id,
        conversation_id=conversation.id,
    )
    await session.commit()
    return conversation


async def rename_conversation(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    name: str,
) -> Conversation:
    """Set/replace the conversation's human-readable label.

    Requires the caller to currently be an ``active`` participant
    (``may_rename`` — v1: any active member, same status-gated posture as
    ``may_invite``, tightenable to owner-only later without a migration —
    DESIGN.md §4). Unlike ``invite``/``post_message``, this does NOT check
    ``conversation.state`` — a completed/expired conversation can still be
    relabeled, since renaming is metadata bookkeeping, not a conversation
    transition. ``name`` is required (unlike ``start_conversation``'s
    optional param): clearing an existing name back to ``NULL`` is out of
    scope for v1.

    Raises ``ValueError`` (via ``validate_conversation_name``) for
    malformed input -- empty after stripping, over
    ``schemas.MAX_CONVERSATION_NAME_LENGTH`` characters, or containing an
    ASCII control character. Raises ``AccessDeniedError`` (uniform) if the
    caller is not a participant, or is a participant in any status other
    than ``active`` -- identical denial shape to every other
    ``_load_participant_for_transition`` caller.
    """
    conversation, participant = await _load_participant_for_transition(
        session,
        actor_sub=actor_sub,
        agent_id=agent_id,
        conversation_id=conversation_id,
        required_status="active",
    )
    if not may_rename(participant.status):  # pragma: no cover — v1 always True here
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.rename_not_allowed",
            agent_id=agent_id,
            conversation_id=conversation.id,
        )
    validated = validate_conversation_name(name)
    if validated is None:
        raise ValueError("name must not be None")
    previous = conversation.name
    conversation.name = validated
    _audit(
        session,
        actor_sub=actor_sub,
        action="conversation.rename",
        agent_id=agent_id,
        conversation_id=conversation.id,
        detail={"name": validated, "previous": previous},
    )
    await session.commit()
    return conversation


class ExtendConversationResult(NamedTuple):
    """Result of a successful ``extend_conversation`` call (TECH-6195).

    A typed result rather than stapling ``previous_expires_at``/
    ``resurrected`` onto the returned ``Conversation`` ORM instance as
    dynamic (non-mapped) attributes -- that approach worked only because
    this module's session is built with ``expire_on_commit=False``; a
    future ``session.refresh()``/``session.expire()`` on ``conversation``
    before a caller reads those attributes would silently drop them
    instead of raising. ``conversation`` is the same (already-committed)
    ORM instance ``extend_conversation`` mutated in place.
    """

    conversation: Conversation
    previous_expires_at: datetime
    resurrected: bool


def _resolve_extended_expires_at(
    conversation: Conversation,
    *,
    expires_at: datetime | None,
    extend_by_days: int | None,
    now: datetime,
) -> datetime:
    """Compute+validate a new expires_at from exactly one of the two
    parameter shapes. Raises InvalidExtendError on: a resulting expiry not
    strictly in the future, a shortening/no-op expiry
    (<= conversation.expires_at), or a MAX_CONVERSATION_TTL ceiling
    violation. Shared verbatim by extend_conversation and
    reopen_conversation so the four rules cannot drift between them."""
    if extend_by_days is not None:
        base_dt = max(conversation.expires_at, now)
        computed_new_expires_at = base_dt + timedelta(days=extend_by_days)
    else:
        assert expires_at is not None
        computed_new_expires_at = expires_at

    if computed_new_expires_at <= now:
        raise InvalidExtendError("new expires_at must be in the future")
    if computed_new_expires_at <= conversation.expires_at:
        raise InvalidExtendError("new expires_at must be greater than current expires_at")
    if computed_new_expires_at - now > MAX_CONVERSATION_TTL:
        raise InvalidExtendError(f"expires_at may not be more than {MAX_CONVERSATION_TTL} from now")
    return computed_new_expires_at


async def extend_conversation(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    expires_at: datetime | None = None,
    extend_by_days: int | None = None,
) -> ExtendConversationResult:
    """Extend conversation expiry (TECH-6195): updates ``expires_at``, a
    whole-conversation, symmetric-permission action mirroring
    ``archive_conversation``.

    Any CURRENTLY ``active`` participant may extend the conversation, not
    just its ``owner`` role or its ``created_by`` agent (see ``may_extend``).
    Requires ``required_status="active"``: an ``invited``-but-not-yet-accepted,
    ``left``, or ``declined`` participant (or a non-participant) gets the
    uniform ``AccessDeniedError``, exactly as any other write against this
    conversation would.

    Extend-only: cannot shorten expiry (``new_expires_at <= conversation.expires_at``
    is rejected with ``InvalidExtendError``, mapped to an ``invalid_request: ``-prefixed
    error at the tool boundary). Must be strictly in the future (``new_expires_at > now()``)
    and bounded by the rolling 90-day ceiling (``new_expires_at - now() <= MAX_CONVERSATION_TTL``).

    Resurrection: extending an ``expired`` conversation (or an ``active`` one
    past its deadline, which lazily flips to ``expired`` on access) resurrects
    its state back to ``"active"`` and makes it postable again.
    Extending a ``completed`` or ``canceled`` conversation is rejected with
    ``InvalidConversationStateError``.
    Extending an archived conversation (``archived_at is not None``) is rejected
    with ``ConversationArchivedError`` (audited as ``denied.archived.extend``).

    Non-idempotent: unlike ``archive_conversation`` (which is idempotent --
    a repeat call on an already-archived conversation is a silent no-op),
    ``extend_conversation`` is parameterized, and a repeat call with an
    unchanged ``expires_at`` correctly fails the "reject shortening/same value"
    check.
    """
    if (expires_at is None and extend_by_days is None) or (
        expires_at is not None and extend_by_days is not None
    ):
        raise InvalidExtendError("provide exactly one of expires_at or extend_by_days")

    if extend_by_days is not None and (
        isinstance(extend_by_days, bool)
        or not isinstance(extend_by_days, int)
        or not (1 <= extend_by_days <= 90)
    ):
        raise InvalidExtendError("extend_by_days must be an integer between 1 and 90")

    if expires_at is not None and expires_at.tzinfo is None:
        raise InvalidExtendError("expires_at must be timezone-aware")

    conversation, participant = await _load_participant_for_transition(
        session,
        actor_sub=actor_sub,
        agent_id=agent_id,
        conversation_id=conversation_id,
        required_status="active",
        for_update=True,
    )
    if not may_extend(participant.status):  # pragma: no cover — v1 always True here
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.extend_not_allowed",
            agent_id=agent_id,
            conversation_id=conversation.id,
        )

    if conversation.archived_at is not None:
        await _deny_archived(
            session,
            actor_sub=actor_sub,
            agent_id=agent_id,
            conversation_id=conversation.id,
            action="denied.archived.extend",
        )

    if conversation.state in ("completed", "canceled"):
        await _deny_bad_state(
            session,
            actor_sub=actor_sub,
            agent_id=agent_id,
            conversation_id=conversation.id,
            current_state=conversation.state,
            message_type="extend",
        )

    now = _now()
    computed_new_expires_at = _resolve_extended_expires_at(
        conversation, expires_at=expires_at, extend_by_days=extend_by_days, now=now
    )

    previous_expires_at = conversation.expires_at
    previous_state = conversation.state
    resurrected = previous_state == "expired"

    if resurrected:
        conversation.state = "active"
    conversation.expires_at = computed_new_expires_at

    _audit(
        session,
        actor_sub=actor_sub,
        action="conversation.extend",
        agent_id=agent_id,
        conversation_id=conversation.id,
        detail={
            "previous_expires_at": _iso(previous_expires_at),
            "new_expires_at": _iso(computed_new_expires_at),
            "previous_state": previous_state,
            "resurrected": resurrected,
        },
    )
    await session.commit()
    return ExtendConversationResult(
        conversation=conversation,
        previous_expires_at=previous_expires_at,
        resurrected=resurrected,
    )


class ReopenConversationResult(NamedTuple):
    """Result of a successful ``reopen_conversation`` call. A typed result
    rather than dynamic attributes on the ORM instance, matching
    ExtendConversationResult's own rationale."""

    conversation: Conversation
    previous_state: str
    previous_expires_at: datetime
    expires_at_changed: bool
    active_participant_count: int


async def reopen_conversation(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    expires_at: datetime | None = None,
    extend_by_days: int | None = None,
) -> ReopenConversationResult:
    """Reopen a terminal conversation (TECH-6442): ``completed``/``canceled``/
    ``expired`` -> ``active``, making it postable again.

    OWNER-ONLY (``may_reopen``), unlike ``archive_conversation``/
    ``rename_conversation``/``extend_conversation``'s "any CURRENTLY active
    participant" posture: reopen is the only board operation that REVERSES
    another participant's own explicit terminal decision (an owner-only
    ``task_cancel``, or a non-owner's ``task_decline``/``decline``), so the
    reverser is pinned to the single participant with the durable interest
    in the conversation. Requires the caller to be the conversation's
    ``owner``-role participant AND currently ``active`` (uniform
    ``AccessDeniedError`` otherwise, identical whether the caller was never
    a participant, is a non-owner member, is still ``invited``, or has
    ``left``/``declined``).

    Reopen restores the CONVERSATION only, never the ROSTER: participant
    statuses are left untouched (a participant who posted ``decline``
    remains ``declined`` and still cannot post or be re-invited).

    Archived conversations (``archived_at is not None``) are rejected with
    ``ConversationArchivedError`` (``denied.archived.reopen``), checked
    AFTER the owner-only auth gate above (so a non-owner learns nothing
    about a conversation's archived status) and BEFORE the state check
    below.

    Only ``completed``/``canceled``/``expired`` conversations may be
    reopened; a genuinely ``active`` conversation is rejected with
    ``InvalidConversationStateError`` (``denied.bad_state``,
    ``message_type="reopen"``) -- there is nothing to reopen, and
    ``extend_conversation`` is the right tool for pushing an ``active``
    conversation's deadline further out. This is NOT the same as an
    ``active`` conversation whose deadline has already lapsed: by the time
    this check runs, ``_load_participant_for_transition``'s own
    ``_maybe_expire`` call has already flipped such a row's state to
    ``expired``, so it lands in the ACCEPTED branch above, not this one.

    Expiry handling: at most one of ``expires_at``/``extend_by_days`` may be
    supplied (``InvalidExtendError`` if both are) -- unlike
    ``extend_conversation``, where exactly one is REQUIRED, here NEITHER is
    also legal. When either is supplied, the new expiry is computed and
    validated by the same ``_resolve_extended_expires_at`` helper
    ``extend_conversation`` uses (extend-only, strictly future, bounded by
    ``MAX_CONVERSATION_TTL``). When neither is supplied: if the
    conversation's existing ``expires_at`` is still in the future, it is
    left unchanged; if it has already lapsed (the common case, since an
    ``expired`` conversation by definition has a lapsed deadline), this
    raises ``InvalidExtendError`` -- reopening a lapsed conversation with no
    new deadline would produce a zombie that renders (and re-lapses) as
    ``expired`` on the very next touch.

    Non-idempotent: reopening an already-``active`` conversation is
    rejected above, not treated as a no-op.

    Audited as ``conversation.reopen`` with ``previous_state``,
    ``new_state``, ``previous_expires_at``, ``new_expires_at``, and
    ``expires_at_changed``.
    """
    if expires_at is not None and extend_by_days is not None:
        raise InvalidExtendError("provide at most one of expires_at or extend_by_days")

    if extend_by_days is not None and (
        isinstance(extend_by_days, bool)
        or not isinstance(extend_by_days, int)
        or not (1 <= extend_by_days <= 90)
    ):
        raise InvalidExtendError("extend_by_days must be an integer between 1 and 90")

    if expires_at is not None and expires_at.tzinfo is None:
        raise InvalidExtendError("expires_at must be timezone-aware")

    conversation, participant = await _load_participant_for_transition(
        session,
        actor_sub=actor_sub,
        agent_id=agent_id,
        conversation_id=conversation_id,
        required_status="active",
        # Locks the conversation row for the duration of this call so two
        # concurrent reopens serialize instead of racing -- same pattern
        # as archive_conversation's (TECH-5887) and extend_conversation's
        # (TECH-6195) own for_update=True.
        for_update=True,
    )
    if not may_reopen(participant.role, participant.status):
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.reopen_not_allowed",
            agent_id=agent_id,
            conversation_id=conversation.id,
        )

    if conversation.archived_at is not None:
        await _deny_archived(
            session,
            actor_sub=actor_sub,
            agent_id=agent_id,
            conversation_id=conversation.id,
            action="denied.archived.reopen",
        )

    if conversation.state not in ("completed", "canceled", "expired"):
        await _deny_bad_state(
            session,
            actor_sub=actor_sub,
            agent_id=agent_id,
            conversation_id=conversation.id,
            current_state=conversation.state,
            message_type="reopen",
        )

    now = _now()
    if expires_at is not None or extend_by_days is not None:
        resolved_expires_at = _resolve_extended_expires_at(
            conversation, expires_at=expires_at, extend_by_days=extend_by_days, now=now
        )
    elif conversation.expires_at <= now:
        raise InvalidExtendError(
            "reopening a lapsed conversation requires expires_at or extend_by_days"
        )
    else:
        resolved_expires_at = conversation.expires_at

    previous_state = conversation.state
    previous_expires_at = conversation.expires_at
    conversation.state = "active"
    expires_at_changed = resolved_expires_at != previous_expires_at
    if expires_at_changed:
        conversation.expires_at = resolved_expires_at

    _audit(
        session,
        actor_sub=actor_sub,
        action="conversation.reopen",
        agent_id=agent_id,
        conversation_id=conversation.id,
        detail={
            "previous_state": previous_state,
            "new_state": "active",
            "previous_expires_at": _iso(previous_expires_at),
            "new_expires_at": _iso(conversation.expires_at),
            "expires_at_changed": expires_at_changed,
        },
    )
    active_participant_count = len(await get_active_participant_agent_ids(session, conversation.id))
    await session.commit()
    return ReopenConversationResult(
        conversation=conversation,
        previous_state=previous_state,
        previous_expires_at=previous_expires_at,
        expires_at_changed=expires_at_changed,
        active_participant_count=active_participant_count,
    )


async def _enforce_message_rate_limit(
    session: AsyncSession,
    *,
    actor_sub: str,
    sender_agent_id: uuid.UUID,
    conversation: Conversation,
) -> None:
    one_hour_ago = _now() - timedelta(hours=1)
    count = (
        await session.execute(
            select(func.count())
            .select_from(Message)
            .where(
                Message.conversation_id == conversation.id,
                Message.sender_id == sender_agent_id,
                Message.created_at > one_hour_ago,
            )
        )
    ).scalar_one()
    if count >= MAX_MESSAGES_PER_CONVERSATION_PER_HOUR:
        await _deny_rate_limited(
            session,
            actor_sub=actor_sub,
            agent_id=sender_agent_id,
            conversation_id=conversation.id,
            limit_name="messages_per_conversation_per_hour",
            message=(
                f"rate_limited: at most {MAX_MESSAGES_PER_CONVERSATION_PER_HOUR} "
                "messages per conversation per hour"
            ),
        )


async def _enforce_sender_global_rate_limit(
    session: AsyncSession, *, actor_sub: str, sender_agent_id: uuid.UUID
) -> None:
    """Board-level defense-in-depth: cap a sender's TOTAL
    message volume across ALL conversations combined, not just within one.

    Additive to ``_enforce_message_rate_limit``, not a replacement — both
    are always checked. This one protects the board itself even if a
    counterparty's own agent-local rate limiter has a bug or is bypassed
    entirely by a compromised agent that doesn't run the standard
    negotiation library at all. See ``MAX_MESSAGES_PER_SENDER_PER_HOUR``'s
    definition for why 120 is the chosen ceiling.
    """
    one_hour_ago = _now() - timedelta(hours=1)
    count = (
        await session.execute(
            select(func.count())
            .select_from(Message)
            .where(
                Message.sender_id == sender_agent_id,
                Message.created_at > one_hour_ago,
            )
        )
    ).scalar_one()
    if count >= MAX_MESSAGES_PER_SENDER_PER_HOUR:
        await _deny_rate_limited(
            session,
            actor_sub=actor_sub,
            agent_id=sender_agent_id,
            conversation_id=None,
            limit_name="messages_per_sender_per_hour",
            message=(
                f"rate_limited: at most {MAX_MESSAGES_PER_SENDER_PER_HOUR} "
                "messages per sender per hour, across all conversations"
            ),
        )


async def _all_non_owners_declined(session: AsyncSession, conversation_id: uuid.UUID) -> bool:
    """Whether every ``role='member'`` participant is currently ``declined``.

    A conversation with no members at all (shouldn't happen — every
    conversation is created with at least one target) never counts as
    "all declined". A member who is ``invited``/``active``/``left`` blocks
    the cascade: only an explicit ``decline`` counts.
    """
    member_statuses = (
        (
            await session.execute(
                select(Participant.status).where(
                    Participant.conversation_id == conversation_id,
                    Participant.role == "member",
                )
            )
        )
        .scalars()
        .all()
    )
    return bool(member_statuses) and all(status == "declined" for status in member_statuses)


async def _score_message_risk(
    session: AsyncSession,
    *,
    actor_sub: str,
    sender_agent_id: uuid.UUID,
    conversation_type: str,
    conversation_id: uuid.UUID | None,
    other_agent_ids: list[uuid.UUID],
    message_type: str,
    schema_version: int,
    ownership_client: OwnershipClient,
    risk_scorer: RiskScorer,
) -> str | None:
    """Run the configured ``plugins.RiskScorer`` for this message and
    return its verdict (DESIGN.md §9 Axis 2) as a ``risk_reason`` string, or
    ``None`` if the message is not high-risk (including a shared-sender
    bypass, which is audited but treated as low-risk).

    TECH-5389 PR2 (the pipeline): a ``high_risk=True`` verdict no longer
    denies -- it is returned to the caller (``post_message``/
    ``start_conversation``), which diverts the message to an
    ``approval_holds`` row instead of a ``denied.boundary_crossing`` denial
    (PR1's behavior). ``other_agent_ids`` is supplied by the caller rather
    than queried here — ``_check_boundary_crossing`` (below) queries
    current participants for ``post_message``; ``start_conversation``
    already has its target list in memory and calls this directly with no
    conversation row required to exist yet.

    A scorer-raised ``RiskScoringInfraError`` still fails CLOSED via a hard
    denial: ``denied.risk_unscored``, with ``exc.cause`` (e.g.
    ``"unknown_conversation_type"``, ``"ownership_unverified"``,
    ``"empty_owner_set"``) carried in the audit detail -- one action for
    every scorer infrastructure failure, ratified (PR1 kept two separate
    actions here). Rationale (owner, ratified): an ownership-service outage
    must not flood the human approval queue with unscorable holds -- only a
    GENUINE crossing verdict diverts; an unscorable one still denies. A
    verdict whose
    ``detail`` marks a shared-sender bypass emits the ``risk.shared_sender_bypass``
    bypass-observability audit row (renamed from PR1's still-unrenamed
    ``agent.boundary_check_bypassed_shared`` -- no backwards compatibility,
    ratified, see the module docstring's audit contract).
    """
    ctx = MessageRiskContext(
        conversation_type=conversation_type,
        conversation_id=conversation_id,
        sender_agent_id=sender_agent_id,
        other_agent_ids=other_agent_ids,
        message_type=message_type,
        schema_version=schema_version,
        ownership_client=ownership_client,
    )
    try:
        verdict = await risk_scorer.score(ctx)
    except RiskScoringInfraError as exc:
        logger.warning("risk scorer infrastructure failure: %s", exc.cause, exc_info=True)
        # TECH-5389 PR2 (ratified): every scorer infrastructure failure --
        # an unrecognized conversation_type, a lookup error, or an empty
        # owner set -- folds into ONE action, denied.risk_unscored, with
        # exc.cause in the detail distinguishing the specific failure. PR1
        # kept two separate actions here (denied.unknown_conversation_type /
        # denied.ownership_unverified); this PR unifies them so a genuine
        # high-risk verdict (which now diverts, never denies) can't be
        # confused with an unscorable one (which still hard-denies) by
        # anyone reading only the audited action name.
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.risk_unscored",
            agent_id=sender_agent_id,
            conversation_id=conversation_id,
            detail={"message_type": message_type, "cause": exc.cause},
        )

    if verdict.detail and verdict.detail.get("bypass") == "shared_sender":
        # Outside any try/except: staging this audit inside one risked a
        # session-state error being mislabeled as an infrastructure
        # failure. Staged, not committed: the caller (post_message) holds
        # a SELECT ... FOR UPDATE lock on the Conversation row to
        # serialize seq assignment, and committing here would release that
        # lock mid-request, letting two concurrent shared senders race on
        # seq. This audit row is persisted by the caller's own enclosing
        # commit along with the rest of the operation, exactly like every
        # other non-`_deny` audit call in this module.
        _audit(
            session,
            actor_sub=actor_sub,
            action="risk.shared_sender_bypass",
            agent_id=sender_agent_id,
            conversation_id=conversation_id,
            detail={"message_type": message_type},
        )
        return None

    if verdict.high_risk:
        return verdict.reason
    return None


async def _enforce_message_type_accepted(
    session: AsyncSession,
    *,
    actor_sub: str,
    sender_agent_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    other_agents: Sequence[tuple[uuid.UUID, list[str]]],
    message_type: str,
) -> None:
    """Enforce that every other participant/target has declared
    ``message_type`` in their own ``accepted_types``.

    This is a capability gate, not a trust boundary: whether a given
    agent's own implementation actually handles a message type is a fact
    about that specific running agent, unrelated to who sent it — so
    unlike ``_score_message_risk``, this check is universal and
    applies even to ``internal`` same-owner traffic. Checked per-recipient
    (each of ``other_agents`` individually), not aggregated, since
    ``accepted_types`` is a per-agent fact, not a per-owner one.

    An empty ``accepted_types`` list is the opt-out "accept everything"
    sentinel (TECH-5822 follow-up), not "accept nothing" — a recipient
    with an empty list never fails this check, for any ``message_type``,
    including one that doesn't exist yet in ``schemas.MESSAGE_TYPES`` at
    the time this recipient registered. A non-empty list still restricts
    to exactly that explicit set, same as before.

    Takes already-resolved ``(agent_id, accepted_types)`` pairs rather than
    IDs to look up itself: every caller already has this data from a query
    that's fail-closed by construction (``_resolve_targets`` for
    ``start_conversation``; the ``participants JOIN agents`` in
    ``_check_boundary_crossing``, which can't miss a row given
    ``participants.agent_id``'s FK to ``agents.id``) — so there is no
    "agent ID present but its accepted_types row missing" case to guard
    against here, and no second round-trip to fetch what the caller
    already loaded.

    Sorted by agent ID before iterating so which recipient's denial gets
    audited is deterministic across runs, not an artifact of query-plan
    ordering, when more than one recipient would reject.

    Detail intentionally omits which recipient rejected it or their
    ``accepted_types``, mirroring ``denied.boundary_crossing``'s posture of
    not leaking a target's declared state to the sender.
    """
    for _agent_id, accepted in sorted(other_agents, key=lambda pair: str(pair[0])):
        if accepted and message_type not in accepted:
            await _deny(
                session,
                actor_sub=actor_sub,
                action="denied.message_type_not_accepted",
                agent_id=sender_agent_id,
                conversation_id=conversation_id,
                detail={"message_type": message_type},
            )
            # Explicit return, not relying solely on _deny's NoReturn
            # contract -- a future refactor that weakens _deny must not
            # silently let this loop keep iterating past a recorded denial.
            return


async def _fetch_boundary_participants(
    session: AsyncSession,
    *,
    sender_agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
) -> tuple[
    list[uuid.UUID],
    list[tuple[uuid.UUID, list[str]]],
    list[ParticipantInfo],
]:
    """Single participants+agents join, shared by ``_check_boundary_crossing``
    and ``post_message``'s early docs-specific capability-gate check (TECH-5998
    Argus round-3 BLOCKING fix) -- extracted so both call sites see the exact
    same rows/ordering instead of two independently-written queries drifting
    apart.

    Returns ``(other_ids, capability_others, participants)`` -- see
    ``_check_boundary_crossing``'s docstring for what each represents.
    """
    rows = (
        await session.execute(
            select(
                Participant.agent_id,
                Participant.status,
                Participant.role,
                Agent.accepted_types,
                Agent.display_name,
                Agent.sub,
            )
            .join(Agent, Agent.id == Participant.agent_id)
            .where(
                Participant.conversation_id == conversation_id,
                Participant.agent_id != sender_agent_id,
                Participant.status.in_(("active", "invited")),
            )
            # Deterministic HoldContext.participants ordering (TECH-5754
            # Argus round-1 catch) -- without this, identical holds could
            # see different participant orderings across requests, causing
            # prompt-cache misses (and potentially unstable judgments) for
            # a downstream LLM-judge AutoApprover consuming this field.
            # collate("C") (Argus round-3 catch): plain .order_by(Agent.sub)
            # sorts under Postgres's configured locale, which can order
            # mixed-case subs differently than start_conversation's Python
            # `sorted(targets, key=lambda t: t.sub)` (always codepoint
            # order) -- pinning the SQL side to byte/codepoint order keeps
            # every HoldContext.participants producer path on the exact
            # same comparator. NOTE (Argus round-4 catch): this does NOT
            # match get_hold_conversation_participants/get_conversation
            # below, which query without a COLLATE pin -- see
            # TECH-5389-APPROVAL-PIPELINE.md's participants section.
            .order_by(Agent.sub.collate("C"))
        )
    ).all()
    other_ids = [agent_id for agent_id, _status, _role, _accepted, _display_name, _sub in rows]
    capability_others = [
        (agent_id, accepted)
        for agent_id, status, _role, accepted, _display_name, _sub in rows
        if status == "active"
    ]
    participants = [
        ParticipantInfo(
            agent_id=agent_id, display_name=display_name, role=role, status=status, sub=sub
        )
        for agent_id, status, role, _accepted, display_name, sub in rows
    ]
    return other_ids, capability_others, participants


async def _check_boundary_crossing(
    session: AsyncSession,
    *,
    actor_sub: str,
    sender_agent_id: uuid.UUID,
    conversation: Conversation,
    message_type: str,
    schema_version: int,
    ownership_client: OwnershipClient,
    risk_scorer: RiskScorer,
) -> tuple[str | None, list[ParticipantInfo]]:
    """``_score_message_risk`` (+ the universal ``accepted_types``
    capability gate) for an existing conversation row — queries current
    (``active``/``invited``) participants for the other side rather than
    requiring the caller to already know them.

    Returns ``(risk_reason, participants)`` -- ``participants`` (TECH-5754)
    is this same query's rows, reshaped into ``ParticipantInfo``, for the
    caller to thread into ``HoldContext`` on a diversion; it is NOT a
    second query.

    Single join query (participants + agents), not two separate
    round-trips: covers both ``_score_message_risk``'s
    active-or-invited "other" set (queried unconditionally now, unlike the
    old asymmetric-and-unsafe-only gating this replaced — boundary
    crossing itself only needs an ownership lookup for the narrower case,
    but ``_enforce_message_type_accepted`` needs participant data on every
    send) and the capability gate's narrower active-only set below.

    The capability gate deliberately excludes ``invited`` (not yet
    accepted) participants, unlike the boundary-crossing set: an invite
    must not retroactively block existing ACTIVE members from sending
    message types they were already exchanging before the invite, just
    because the new invitee hasn't declared support for them yet. Once an
    invitee accepts and becomes ``active``, the very next send is checked
    against them normally — this only defers the check, it doesn't skip
    it forever. (Boundary-crossing's own "other" set has a different,
    already-established reason to include ``invited``: keeping it
    consistent with the owner-set-freeze snapshot taken at invite time --
    see that function's own docstring.)

    Accepted trade-off: this query now runs on every ``post_message`` call,
    including ones where the capability gate turns out to be a no-op (an
    ``open``/``internal`` conversation with every participant already
    accepting everything). Skipping it in that case would mean re-deriving
    "is this skippable" some other way -- which needs participant data
    anyway -- so it isn't actually a savings; the query is the cheapest
    correct way to answer "does anyone here need checking."
    """
    other_ids, capability_others, participants = await _fetch_boundary_participants(
        session, sender_agent_id=sender_agent_id, conversation_id=conversation.id
    )
    await _enforce_message_type_accepted(
        session,
        actor_sub=actor_sub,
        sender_agent_id=sender_agent_id,
        conversation_id=conversation.id,
        other_agents=capability_others,
        message_type=message_type,
    )
    risk_reason = await _score_message_risk(
        session,
        actor_sub=actor_sub,
        sender_agent_id=sender_agent_id,
        conversation_type=conversation.type,
        conversation_id=conversation.id,
        other_agent_ids=other_ids,
        message_type=message_type,
        schema_version=schema_version,
        ownership_client=ownership_client,
        risk_scorer=risk_scorer,
    )
    return risk_reason, participants


# Message types restricted to a specific sender participant role
# ``task_cancel`` is the creator-side
# close (today's decline-cascade only counts role='member', no creator
# path — this is that path), ``task_decline`` is the assignee's consent/
# refusal mechanism, mirroring ``update_task``'s old assignee-only
# ``declined`` restriction. Every other message type is unrestricted by
# sender role (any active participant may post it).
_MESSAGE_TYPE_SENDER_ROLES: dict[str, str] = {
    "task_cancel": "owner",
    "task_decline": "member",
}


async def _require_message_sender_role(
    session: AsyncSession,
    *,
    actor_sub: str,
    sender_agent_id: uuid.UUID,
    conversation_id: uuid.UUID | None,
    message_type: str,
    sender_role: str,
) -> None:
    """Deny if ``message_type`` is sender-role-restricted and the sender's
    participant role doesn't match. No-op for every unrestricted type."""
    required_role = _MESSAGE_TYPE_SENDER_ROLES.get(message_type)
    if required_role is not None and sender_role != required_role:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.wrong_sender_role",
            agent_id=sender_agent_id,
            conversation_id=conversation_id,
            detail={"message_type": message_type, "required_role": required_role},
        )


# --- Approval-holds pipeline (TECH-5389 PR2) ------------------------------------


async def _insert_message_for_hold(
    session: AsyncSession, *, conversation: Conversation, hold: ApprovalHold
) -> tuple[Message, int]:
    """Insert ``hold``'s pinned type/schema_version/payload as the next
    message in ``conversation``, assigning ``seq`` under the caller's
    already-held conversation lock. Shared by the inline auto-clear path
    (``_divert_high_risk_message``) and the human decide-endpoint's
    approve path (``main.py``) — "approve and post atomically" is one
    reusable function, per the plan doc §3."""
    next_seq = (
        await session.execute(
            select(func.coalesce(func.max(Message.seq), 0)).where(
                Message.conversation_id == conversation.id
            )
        )
    ).scalar_one() + 1
    message = Message(
        conversation_id=conversation.id,
        seq=next_seq,
        sender_id=hold.sender_agent_id,
        type=hold.message_type,
        schema_version=hold.schema_version,
        payload=hold.payload,
    )
    session.add(message)
    await session.flush()
    hold.message_id = message.id
    # TECH-9910: the message becomes visible here, and this is the only place a
    # held message gets its row, so this is the single recording point for both
    # the inline auto-clear and the human approval (the direct post path does
    # not use this helper). Both callers commit right after, past every gate
    # that can deny. Recipients: whoever can read it now, i.e. active
    # participants other than the sender (invitees are woken by their invite).
    recipient_ids = (
        (
            await session.execute(
                select(Participant.agent_id).where(
                    Participant.conversation_id == conversation.id,
                    Participant.agent_id != hold.sender_agent_id,
                    Participant.status == "active",
                )
            )
        )
        .scalars()
        .all()
    )
    await record_message_wake_events(
        session,
        conversation_id=conversation.id,
        seq=next_seq,
        message_type=hold.message_type,
        payload=hold.payload,
        sender_agent_id=hold.sender_agent_id,
        recipient_agent_ids=recipient_ids,
        now=_now(),
    )
    return message, next_seq


def _auto_approve_detail(hold: ApprovalHold, decision: AutoDecision) -> dict[str, Any]:
    """``approval.auto_approve`` audit detail: the hold, plus the clearing rule
    when the approver names one as a string."""
    rule = (decision.detail or {}).get("rule")
    return {"hold_id": str(hold.id), **({"rule": rule} if isinstance(rule, str) else {})}


async def _apply_message_state_transition(
    session: AsyncSession,
    *,
    conversation: Conversation,
    message_type: str,
    actor_sub: str,
    agent_id: uuid.UUID,
) -> None:
    """Close or cancel the conversation when ``message_type`` is terminal.

    Shared by a direct post, a human approval and an auto-clear, so the three
    paths cannot drift apart.
    """
    new_state = resulting_conversation_state(message_type)
    if new_state is None:
        return
    conversation.state = new_state
    _audit(
        session,
        actor_sub=actor_sub,
        action="conversation.close",
        agent_id=agent_id,
        conversation_id=conversation.id,
        detail={"new_state": new_state, "via": message_type},
    )


TASK_REPLY_MESSAGE_TYPES = frozenset(
    {"note", "task_report", "task_complete", "task_decline", "needs_clarification"}
)
TASK_REPLY_MAX_AGE = timedelta(days=7)


async def _task_reply_fact(
    session: AsyncSession,
    *,
    sender: Agent,
    conversation: Conversation,
    message_type: str,
    validated: dict[str, Any],
    boundary_participants: list[ParticipantInfo],
    scorer_risk_reason: str | None,
    review_reason_requested: bool,
) -> TaskReplyFact | None:
    """Return the fact when a scorer hold answers the creator's own delivered
    ``task_assign``, else ``None``. Caller holds the conversation row lock and
    has not yet inserted the hold. The board states the fact; the
    ``AutoApprover`` decides what it is worth.
    """
    if (
        sender.is_shared
        or scorer_risk_reason is None
        or review_reason_requested
        or message_type not in TASK_REPLY_MESSAGE_TYPES
        or len(boundary_participants) != 1
        or boundary_participants[0].agent_id != conversation.created_by
        or boundary_participants[0].status != "active"
    ):
        return None
    now = _now()
    assign = (
        await session.execute(
            select(Message.seq, Message.created_at)
            .where(
                Message.conversation_id == conversation.id,
                Message.type == "task_assign",
                Message.sender_id == conversation.created_by,
            )
            .order_by(Message.seq.desc())
            .limit(1)
        )
    ).first()
    if assign is None or assign.created_at < now - TASK_REPLY_MAX_AGE:
        return None
    about_seq = validated.get("about_seq")
    if about_seq is not None:
        max_seq = (
            await session.execute(
                select(func.max(Message.seq)).where(Message.conversation_id == conversation.id)
            )
        ).scalar_one()
        if about_seq > max_seq:
            return None
    pending = (
        await session.execute(
            select(ApprovalHold.id)
            .where(
                ApprovalHold.conversation_id == conversation.id,
                ApprovalHold.sender_agent_id == sender.id,
                ApprovalHold.kind == "message",
                ApprovalHold.status.in_(("pending_auto", "pending_human")),
                ApprovalHold.expires_at > now,
            )
            .limit(1)
        )
    ).first()
    if pending is not None:
        return None
    return TaskReplyFact(assigner_agent_id=conversation.created_by, task_assign_seq=assign.seq)


async def _divert_high_risk_message(
    session: AsyncSession,
    *,
    actor_sub: str,
    conversation: Conversation,
    sender_agent_id: uuid.UUID,
    owner_sub_claim: str | None,
    owner_sub_fallback: str,
    message_type: str,
    schema_version: int,
    payload: dict[str, Any],
    risk_reason: str,
    risk_scorer: RiskScorer,
    auto_approver: AutoApprover,
    participants: list[ParticipantInfo],
    sender_sub: str,
    extra_audit_detail: dict[str, Any] | None = None,
    task_reply: TaskReplyFact | None = None,
) -> Message | ApprovalHold:
    """Create the ``approval_holds`` row for a high-risk verdict, run the
    injected ``AutoApprover`` inline, and either post the message
    atomically (cleared) or escalate to ``pending_human`` (v1's
    ``EscalateAllAutoApprover``: always).

    Caller MUST have already run every other gate (membership, state,
    sender role, payload validation, capability gate, hold rate limit) and
    hold the conversation's row lock (``post_message``'s
    ``SELECT ... FOR UPDATE``, or ``start_conversation``'s not-yet-committed
    insert transaction) so seq assignment on the cleared path is race-safe.
    Returns the inserted ``Message`` (cleared; carries a transient
    ``auto_approved_hold_id`` attribute for the tools layer, mirroring
    ``start_conversation``'s existing ``negotiated_schema_version``
    transient-attribute convention) or the ``ApprovalHold`` itself
    (escalated — the caller commits and then fires the notifier
    post-commit, per ``_fire_approval_notifier``'s docstring).

    ``participants`` (TECH-5754) is passed straight through into
    ``HoldContext.participants`` -- the caller already resolved it (from
    ``_check_boundary_crossing``'s own participants-join for
    ``post_message``, or from the just-loaded ``targets`` for
    ``start_conversation``), so this function does not query for it itself.

    ``sender_sub`` (TECH-5755) is likewise passed straight through into
    ``HoldContext.sender_sub`` -- the caller's own already-loaded sender
    ``Agent`` row (``sender.sub``/``initiator.sub``), no extra query.

    ``extra_audit_detail`` (TECH-5786) is merged into the ``approval.hold``
    audit entry's ``detail`` dict, not stored anywhere else -- the reuse of
    one action name across every ``risk_reason`` value (this ticket's
    ``"agent_requested"`` included) is the existing, deliberate pattern per
    DESIGN.md's audit contract, so this is additive detail on that same
    entry, not a new action.
    """
    now = _now()
    scorer_name = _risk_scorer_name(risk_scorer)
    # Snapshot, not a live join: owner_sub_claim is the sender's verified
    # claim from the request that created this hold; owner_sub_fallback is
    # the (currently-frozen) agents.owner_sub, used only when the claim is
    # absent. See ApprovalHold's docstring / plan doc §15.4.
    # `is not None`, not `or` (Argus round-1 BLOCKING catch): an explicit
    # empty-string claim is present, not absent, and must not silently
    # fall back to a different identity.
    hold_owner_sub = owner_sub_claim if owner_sub_claim is not None else owner_sub_fallback
    # TECH-5786 Argus round-1 SUGGESTION catch: an agent-requested hold uses
    # a fixed non-plugin label, not the injected RiskScorer's own name --
    # the scorer never emitted this hold, so attributing it to the scorer
    # would misattribute it in any dashboard grouping by risk_scorer. Mirrors
    # INVITE_HOLD_RISK_SCORER_LABEL's existing precedent above. The scorer's
    # own verdict, if any, is preserved separately in extra_audit_detail.
    hold_risk_scorer = (
        AGENT_REQUESTED_RISK_SCORER_LABEL
        if risk_reason == AGENT_REQUESTED_RISK_REASON
        else scorer_name
    )
    hold = ApprovalHold(
        conversation_id=conversation.id,
        sender_agent_id=sender_agent_id,
        kind="message",
        owner_sub=hold_owner_sub,
        message_type=message_type,
        schema_version=schema_version,
        payload=payload,
        risk_reason=risk_reason,
        risk_scorer=hold_risk_scorer,
        status="pending_auto",
        expires_at=now + APPROVAL_HOLD_TTL,
    )
    session.add(hold)
    await session.flush()
    _audit(
        session,
        actor_sub=actor_sub,
        action="approval.hold",
        agent_id=sender_agent_id,
        conversation_id=conversation.id,
        detail={
            # extra_audit_detail unpacked FIRST (Argus round-1 SUGGESTION
            # catch): the fixed keys below are authoritative and must win
            # over anything a caller-supplied extra_audit_detail happens to
            # collide with, not be silently overwritten by it.
            **(extra_audit_detail or {}),
            **({"task_reply_assign_seq": task_reply.task_assign_seq} if task_reply else {}),
            "hold_id": str(hold.id),
            "risk_reason": risk_reason,
            "risk_scorer": hold_risk_scorer,
            "message_type": message_type,
        },
    )

    approver_name = _auto_approver_name(auto_approver)
    hold.auto_approver = approver_name
    ctx = HoldContext(
        hold_id=hold.id,
        conversation_id=conversation.id,
        conversation_type=conversation.type,
        sender_agent_id=sender_agent_id,
        owner_sub=hold_owner_sub,
        message_type=message_type,
        schema_version=schema_version,
        payload=payload,
        risk_reason=risk_reason,
        participants=participants,
        sender_sub=sender_sub,
        task_reply=task_reply,
    )
    decision = await auto_approver.review(ctx)
    if risk_reason == AGENT_REQUESTED_RISK_REASON:
        # TECH-5786 Argus round-1 BLOCKING catch: the AutoApprover still runs
        # above (for its own side effects/telemetry, same as the RiskScorer
        # running unconditionally for _enforce_message_type_accepted), but an
        # agent-requested hold's whole purpose is to reach a human -- an
        # AutoApprover that special-cases some other risk_reason (or one that
        # clears everything, e.g. a future LLM-judge approver) must not be
        # able to auto-clear this one. Enforced structurally here, not left
        # to every AutoApprover implementation to remember.
        decision = decision._replace(cleared=False)
    if decision.cleared:
        message, next_seq = await _insert_message_for_hold(
            session, conversation=conversation, hold=hold
        )
        hold.status = "auto_approved"
        hold.auto_decision = "cleared"
        hold.auto_decided_at = _now()
        system_actor = f"system:auto_approver/{approver_name}"
        _audit(
            session,
            actor_sub=system_actor,
            action="approval.auto_approve",
            agent_id=sender_agent_id,
            conversation_id=conversation.id,
            message_id=message.id,
            detail=_auto_approve_detail(hold, decision),
        )
        _audit(
            session,
            actor_sub=system_actor,
            action="message.post",
            agent_id=sender_agent_id,
            conversation_id=conversation.id,
            message_id=message.id,
            detail={"seq": next_seq, "message_type": message_type, "hold_id": str(hold.id)},
        )
        await _apply_message_state_transition(
            session,
            conversation=conversation,
            message_type=message_type,
            actor_sub=system_actor,
            agent_id=sender_agent_id,
        )
        message.auto_approved_hold_id = hold.id  # type: ignore[attr-defined]
        return message

    hold.status = "pending_human"
    hold.auto_decision = "escalated"
    hold.auto_decided_at = _now()
    _audit(
        session,
        actor_sub=actor_sub,
        action="approval.escalate",
        agent_id=sender_agent_id,
        conversation_id=conversation.id,
        detail={"hold_id": str(hold.id), "auto_approver": approver_name},
    )
    return hold


async def _divert_invite_for_approval(
    session: AsyncSession,
    *,
    actor_sub: str,
    conversation: Conversation,
    inviter_agent_id: uuid.UUID,
    target_agent_id: uuid.UUID,
    target_display_name: str,
    owner_sub_claim: str | None,
    owner_sub_fallback: str,
    auto_approver: AutoApprover,
    sender_sub: str,
) -> Participant | ApprovalHold:
    """TECH-5735: create a ``kind="invite"`` ``approval_holds`` row, run the
    injected ``AutoApprover`` inline, and either create the ``Participant``
    row atomically (cleared) or escalate to ``pending_human`` (v1's
    ``EscalateAllAutoApprover``: always). Mirrors
    ``_divert_high_risk_message``'s shape exactly, but for an invite rather
    than a message — see ``ApprovalHold``'s class docstring for the field
    mapping (``sender_agent_id`` is the INVITER here, not a message sender).

    Caller MUST have already run every other invite gate (membership,
    state, target validity, retirement check, schema-version recheck,
    owner-freeze, already-participant check) — this function performs no
    authorization of its own, only the hold/participant bookkeeping.
    Returns the inserted ``Participant`` (cleared) or the ``ApprovalHold``
    itself (escalated — caller commits and then fires the notifier
    post-commit, per ``_fire_approval_notifier``'s docstring).

    ``sender_sub`` (TECH-5755) is the INVITER's own sub, not the target's --
    passed straight through into ``HoldContext.sender_sub`` from the
    caller's already-loaded ``inviter`` ``Agent`` row, no extra query.
    """
    now = _now()
    hold_owner_sub = owner_sub_claim if owner_sub_claim is not None else owner_sub_fallback
    hold = ApprovalHold(
        conversation_id=conversation.id,
        sender_agent_id=inviter_agent_id,
        target_agent_id=target_agent_id,
        kind="invite",
        owner_sub=hold_owner_sub,
        message_type=INVITE_HOLD_MESSAGE_TYPE,
        schema_version=INVITE_HOLD_SCHEMA_VERSION,
        payload={
            "target_agent_id": str(target_agent_id),
            "target_display_name": target_display_name,
        },
        risk_reason=INVITE_HOLD_RISK_REASON,
        risk_scorer=INVITE_HOLD_RISK_SCORER_LABEL,
        status="pending_auto",
        expires_at=now + APPROVAL_HOLD_TTL,
    )
    session.add(hold)
    await session.flush()
    _audit(
        session,
        actor_sub=actor_sub,
        action="approval.hold",
        agent_id=inviter_agent_id,
        conversation_id=conversation.id,
        detail={
            "hold_id": str(hold.id),
            "risk_reason": INVITE_HOLD_RISK_REASON,
            "kind": "invite",
            "target_agent_id": str(target_agent_id),
        },
    )

    approver_name = _auto_approver_name(auto_approver)
    hold.auto_approver = approver_name
    # TECH-5754: unlike _divert_high_risk_message's two call sites, neither
    # caller of this function already has the conversation's current
    # participants loaded (only the not-yet-admitted `target`) -- one
    # query, same active/invited shape _check_boundary_crossing uses.
    participant_rows = (
        await session.execute(
            select(Agent.id, Participant.status, Participant.role, Agent.display_name, Agent.sub)
            .join(Agent, Agent.id == Participant.agent_id)
            .where(
                Participant.conversation_id == conversation.id,
                Participant.agent_id != inviter_agent_id,
                Participant.status.in_(("active", "invited")),
            )
            # Deterministic ordering (TECH-5754 Argus round-1 catch), pinned
            # to codepoint order (Argus round-3 catch) -- see
            # _check_boundary_crossing's matching .order_by(Agent.sub.collate("C")).
            .order_by(Agent.sub.collate("C"))
        )
    ).all()
    ctx = HoldContext(
        hold_id=hold.id,
        conversation_id=conversation.id,
        conversation_type=conversation.type,
        sender_agent_id=inviter_agent_id,
        owner_sub=hold_owner_sub,
        message_type=INVITE_HOLD_MESSAGE_TYPE,
        schema_version=INVITE_HOLD_SCHEMA_VERSION,
        payload=hold.payload,
        risk_reason=INVITE_HOLD_RISK_REASON,
        participants=[
            ParticipantInfo(
                agent_id=agent_id, display_name=display_name, role=role, status=status, sub=sub
            )
            for agent_id, status, role, display_name, sub in participant_rows
        ],
        sender_sub=sender_sub,
    )
    decision = await auto_approver.review(ctx)
    if decision.cleared:
        participant = Participant(
            conversation_id=conversation.id,
            agent_id=target_agent_id,
            role="member",
            status="invited",
            invited_by=inviter_agent_id,
            joined_at=None,
        )
        session.add(participant)
        await session.flush()
        hold.status = "auto_approved"
        hold.auto_decision = "cleared"
        hold.auto_decided_at = _now()
        system_actor = f"system:auto_approver/{approver_name}"
        _audit(
            session,
            actor_sub=system_actor,
            action="approval.auto_approve",
            agent_id=inviter_agent_id,
            conversation_id=conversation.id,
            detail=_auto_approve_detail(hold, decision),
        )
        _audit(
            session,
            actor_sub=system_actor,
            action="participant.invite",
            agent_id=target_agent_id,
            conversation_id=conversation.id,
            detail={"invited_by_agent_id": str(inviter_agent_id), "hold_id": str(hold.id)},
        )
        # TECH-9910: the hold cleared inline, so the invite is visible now. The
        # only caller (invite) returns straight to its commit; the escalated
        # branch below records nothing.
        await record_invite_wake_events(
            session,
            conversation_id=conversation.id,
            inviter_agent_id=inviter_agent_id,
            invitee_agent_ids=[target_agent_id],
            now=now,
        )
        participant.auto_approved_hold_id = hold.id  # type: ignore[attr-defined]
        return participant

    hold.status = "pending_human"
    hold.auto_decision = "escalated"
    hold.auto_decided_at = _now()
    _audit(
        session,
        actor_sub=actor_sub,
        action="approval.escalate",
        agent_id=inviter_agent_id,
        conversation_id=conversation.id,
        detail={"hold_id": str(hold.id), "auto_approver": approver_name},
    )
    return hold


async def _fire_approval_notifier(
    session: AsyncSession,
    *,
    hold: ApprovalHold,
    conversation: Conversation,
    sender: Agent,
    notifier: ApprovalNotifier,
) -> None:
    """Best-effort, post-commit notification that ``hold`` entered
    ``pending_human`` (DESIGN.md/plan doc §4). Caller MUST have already
    committed the transaction that created/escalated ``hold`` — this
    function starts a FRESH short transaction of its own for the
    ``approval.notify_failed`` audit row on failure, since the main
    commit already succeeded and must not be affected by a notifier
    outage. Never FAILS the request: a notifier failure never rolls back
    or raises past this function. It IS awaited inline before the tool
    response returns (Argus round-1 catch corrected the "never delays"
    claim this docstring used to make), so ``APPROVAL_NOTIFIER=webhook``
    can add up to ``_WEBHOOK_TIMEOUT_SECONDS`` of latency to a high-risk
    send -- ``GET /approvals/pending`` is still the source of truth;
    notification is an accelerant, not a guarantee, and delay is the
    accepted cost of keeping this synchronous rather than a background
    task with its own session-lifecycle concerns.
    """
    notification = ApprovalNotification(
        hold_id=str(hold.id),
        conversation_id=str(conversation.id),
        conversation_type=conversation.type,
        sender_agent_id=str(sender.id),
        sender_display_name=sender.display_name,
        owner_sub=hold.owner_sub,
        owner_email=sender.owner_email,
        message_type=hold.message_type,
        risk_reason=hold.risk_reason,
        expires_at=_iso(hold.expires_at) or "",
        created_at=_iso(hold.created_at) or "",
    )
    try:
        await notifier.notify_escalated(notification)
    except asyncio.CancelledError:
        # BaseException, not Exception -- already excluded from the guard
        # below under Python's actual exception hierarchy, but re-raised
        # explicitly (Argus round-1 catch) so this stays correct even if
        # the `except Exception` below is ever accidentally broadened to
        # `except BaseException`.
        raise
    except Exception as exc:
        logger.warning(
            "approval notifier failed for hold %s: %s", hold.id, type(exc).__name__, exc_info=True
        )
        _audit(
            session,
            actor_sub=sender.sub,
            action="approval.notify_failed",
            agent_id=sender.id,
            conversation_id=conversation.id,
            detail={
                "hold_id": str(hold.id),
                "notifier": _notifier_name(notifier),
                "error_type": type(exc).__name__,
            },
        )
        await session.commit()


ALLOWED_SURFACES = frozenset({"approval", "proposals", "proposals_history", "proposals_decide"})


async def audit_denied_approval_requires_interactive(
    session: AsyncSession, *, actor_sub: str, surface: str = "approval"
) -> None:
    """Audit + commit ``denied.<surface>_requires_interactive`` -- the hard
    interactive-token-only gate ``main.py`` reuses across four distinct HTTP
    surfaces: ``/approvals/*`` (``surface="approval"``, the default),
    ``GET /proposals/pending`` (``surface="proposals"``), ``GET
    /proposals/history`` (``surface="proposals_history"``, TECH-6030), and
    ``POST /proposals/{hold_id}/decide`` (``surface="proposals_decide"``).
    Argus review S6: these surfaces used to write the SAME action name
    (``denied.approval_requires_interactive``), making them indistinguishable
    in the audit trail even though they gate different resources -- the
    caller now threads its own surface through. ``surface`` is checked
    against ``ALLOWED_SURFACES`` so an arbitrary caller-supplied string can
    never become an audit action name. Unlike every other denial in this
    module, the caller here (``main.py``, a non-MCP ``mcp.custom_route``
    handler) has no board ``Agent``/conversation context at all -- there is
    nothing to raise (the HTTP handler decides its own 403 response), only
    an audit row to persist so the denial is still recorded per this
    module's "every denial is audited" invariant.
    """
    if surface not in ALLOWED_SURFACES:
        raise ValueError(f"unexpected surface: {surface!r}")
    _audit(session, actor_sub=actor_sub, action=f"denied.{surface}_requires_interactive")
    await session.commit()


# Argus review S10: ``reason`` is interpolated directly into the audit
# action string below, and this function is exported in __all__, so an
# unchecked arbitrary str could write an arbitrary ``denied.proposal_submit_*``
# action name into the audit log. Allowlisted the same way
# ``validate_hold_level`` allowlists its own membership check --
# "not_agent_token"/"missing_scope" are the two 403 causes in
# ``main._authenticate_proposal_submitter``. Only reasons that actually flow
# through ``audit_denied_proposal_submission`` belong here: the rate-limit
# denial path (``_deny_rate_limited_proposals``) audits
# ``"denied.proposal_rate_limited"`` directly via ``_audit()`` and never
# calls this function, so ``"rate_limited"`` is deliberately NOT listed.
ALLOWED_DENIAL_REASONS = frozenset({"not_agent_token", "missing_scope", "sub_not_allowed"})

# TECH-6018: `_authenticate_proposal_submitter` (main.py) now gates THREE
# bot-side HTTP surfaces -- `POST /proposals` (submit), `GET
# /proposals/{id}` (get), `POST /proposals/{id}/withdraw` (withdraw) -- not
# just submission. Without a surface, a rejected GET or withdraw attempt
# was recorded as a fabricated `denied.proposal_submit_*` row, exactly the
# audit-misattribution `audit_denied_approval_requires_interactive`'s own
# `surface` parameter already exists to prevent on the interactive side.
# "submit" is the default so every pre-existing call site/test (which never
# passed a surface) keeps writing the exact same action string as before.
PROPOSAL_SUBMITTER_SURFACES = frozenset(
    {
        "submit",
        "get",
        "withdraw",
        "apply_record",
        "forward_refusal",
        "decide_delegated",
        "service_read",
    }
)


async def audit_denied_proposal_submission(
    session: AsyncSession, *, actor_sub: str, reason: str, surface: str = "submit"
) -> None:
    """Audit + commit a bot-side proposal-route denial (TECH-5872/6018,
    Argus review S5) -- the two 403 causes in ``main._authenticate_
    proposal_submitter`` (``reason="not_agent_token"`` for an
    interactive/unverifiable-as-agent caller, ``reason="missing_scope"`` for
    a verified agent-jwt token lacking ``PROPOSAL_SUBMIT_SCOPE``), across
    whichever of the three bot-side surfaces (``surface``, see
    ``PROPOSAL_SUBMITTER_SURFACES``) rejected the caller. Same "no board
    Agent/conversation context" shape as
    ``audit_denied_approval_requires_interactive`` above -- there is nothing
    to raise, only an audit row to persist.
    """
    if reason not in ALLOWED_DENIAL_REASONS:
        raise ValueError(f"unexpected denial reason: {reason!r}")
    if surface not in PROPOSAL_SUBMITTER_SURFACES:
        raise ValueError(f"unexpected surface: {surface!r}")
    _audit(session, actor_sub=actor_sub, action=f"denied.proposal_{surface}_{reason}")
    await session.commit()


async def get_hold_status(
    session: AsyncSession,
    *,
    actor_sub: str,
    caller_agent_id: uuid.UUID,
    hold_id: uuid.UUID,
) -> dict[str, Any]:
    """Sender-only read of one hold's status (``comms_get_hold_status``).

    The caller's resolved agent must equal the hold's ``sender_agent_id``;
    an unknown ``hold_id`` and someone-else's hold raise the identical
    uniform ``AccessDeniedError`` (audit distinguishes ``denied.unknown_hold``
    / ``denied.hold_not_sender``). Applies lazy TTL expiry on touch.
    """
    hold = await _find_hold(session, hold_id)
    if hold is None:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.unknown_hold",
            agent_id=await _fk_safe_agent_id(session, caller_agent_id),
            detail={"attempted_hold_id": str(hold_id)},
        )
    if hold.sender_agent_id != caller_agent_id:
        await _deny(
            session,
            actor_sub=actor_sub,
            action="denied.hold_not_sender",
            agent_id=caller_agent_id,
            conversation_id=hold.conversation_id,
            detail={"attempted_hold_id": str(hold_id)},
        )
    _maybe_expire_hold(session, actor_sub, hold)
    result = _hold_dict(hold)
    if hold.message_id is not None:
        seq = (
            await session.execute(select(Message.seq).where(Message.id == hold.message_id))
        ).scalar_one_or_none()
        if seq is not None:
            result["message_seq"] = seq
    if hold.kind == "invite" and hold.target_agent_id is not None:
        # Mirrors message_seq above -- once decided, surface the outcome
        # this hold actually produced (a Participant row, not a Message).
        participant_status = (
            await session.execute(
                select(Participant.status).where(
                    Participant.conversation_id == hold.conversation_id,
                    Participant.agent_id == hold.target_agent_id,
                )
            )
        ).scalar_one_or_none()
        if participant_status is not None:
            result["participant_status"] = participant_status
    await session.commit()
    return result


async def list_pending_approval_holds(
    session: AsyncSession, *, owner_sub: str, limit: int = 50
) -> dict[str, Any]:
    """``GET /approvals/pending`` (main.py, non-MCP, interactive+owner-gated):
    every ``pending_human`` hold whose OWN ``owner_sub`` snapshot (§15.4 --
    NOT a live join to the sender agent's ``agents`` row) matches the
    caller, oldest first, INCLUDING the held payload -- this is the one
    place a human reads the actual held text (the notifier deliberately
    carries only a pointer; see ``plugins.ApprovalNotification``).
    """
    limit = max(1, min(limit, 200))
    stmt = (
        select(ApprovalHold, Agent)
        .join(Agent, Agent.id == ApprovalHold.sender_agent_id)
        .where(ApprovalHold.owner_sub == owner_sub, ApprovalHold.status == "pending_human")
        .order_by(ApprovalHold.created_at.asc())
        .limit(limit + 1)
    )
    rows = (await session.execute(stmt)).all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    holds: list[dict[str, Any]] = []
    for hold, sender in rows:
        _maybe_expire_hold(session, owner_sub, hold)
        if hold.status != "pending_human":
            continue
        entry = _hold_dict(hold)
        entry["sender_agent_id"] = str(sender.id)
        entry["sender_display_name"] = sender.display_name
        entry["message_type"] = hold.message_type
        entry["payload"] = hold.payload
        holds.append(entry)
    await session.commit()
    # Argus round-1 catch: `has_more` was computed from the raw row count
    # before lazy expiry ran. If every fetched row expires during the loop
    # above, that left {"holds": [], "has_more": True} -- and this API has
    # no cursor/offset to actually page past this call, so that combination
    # would trap a naive polling client into retrying forever for a "next
    # page" that doesn't exist. An empty page is never followed by more.
    # Known accepted residual (Argus round-3): if the OLDEST of the
    # overfetched rows expires here but a NEWER one within the same
    # overfetch window is still pending, this forces has_more=False and
    # transiently hides that still-pending hold from this call -- it
    # self-heals on the caller's next poll once the expired row is gone.
    has_more = has_more and len(holds) > 0
    return {"holds": holds, "has_more": has_more}


async def get_hold_conversation_participants(
    session: AsyncSession, *, approver_sub: str, hold_id: uuid.UUID
) -> dict[str, Any]:
    """``GET /approvals/{hold_id}/conversation`` (main.py, non-MCP,
    interactive+owner-gated): the participant list for one pending hold's
    conversation, for the decision page's "To" display (TECH-5751).

    Same ownership gate as ``decide_hold`` (uniform ``AccessDeniedError``,
    ``denied.unknown_hold`` / ``denied.hold_not_owner`` -- the caller's
    verified sub must equal the hold's own ``owner_sub`` snapshot, not a
    live join), but deliberately narrower than ``get_conversation``:
    read-only participant metadata only, no message content, and no
    ``last_read_seq`` mutation -- a human glancing at "who is this message
    to" must never advance an AGENT's own read cursor as a side effect.

    Scoped to a still-``pending_human`` hold, mirroring ``decide_hold``'s
    own status gate (and its ``for_update=True`` lock on ``_find_hold`` --
    without it, this read-then-write-status call can race a concurrent
    ``decide`` and lose-update its just-approved/rejected row back to
    ``expired``): raises ``HoldExpiredError`` if lazy TTL expiry fires on
    this touch, ``HoldAwaitingAutoReviewError`` if still ``pending_auto``
    (unreachable in v1), and ``HoldAlreadyDecidedError`` if already
    approved/rejected -- the "To" list is for a hold a human is actively
    about to decide, not a stale snapshot of one that already resolved
    (the very next ``decide`` call would 410/409/409 on it anyway). Only
    ``active``/``invited`` participants are returned -- a
    ``left``/``declined`` agent is no longer a real recipient, and showing
    one would mislead the approving human about who the message is
    actually going to.
    """
    hold = await _find_hold(session, hold_id, for_update=True)
    if hold is None:
        await _deny(
            session,
            actor_sub=approver_sub,
            action="denied.unknown_hold",
            detail={"attempted_hold_id": str(hold_id)},
        )
    if hold.owner_sub != approver_sub:
        await _deny(
            session,
            actor_sub=approver_sub,
            action="denied.hold_not_owner",
            conversation_id=hold.conversation_id,
            detail={"attempted_hold_id": str(hold_id)},
        )
    _maybe_expire_hold(session, approver_sub, hold)
    if hold.status == "expired":
        await session.commit()
        raise HoldExpiredError
    if hold.status == "pending_auto":
        await session.commit()
        raise HoldAwaitingAutoReviewError
    if hold.status != "pending_human":
        await session.commit()
        raise HoldAlreadyDecidedError(hold.status)

    conversation = await _find_conversation(session, hold.conversation_id)
    if conversation is None:
        raise RuntimeError(f"invariant violation: hold {hold_id} references a missing conversation")

    part_rows = (
        await session.execute(
            select(Participant, Agent)
            .join(Agent, Agent.id == Participant.agent_id)
            .where(
                Participant.conversation_id == hold.conversation_id,
                Participant.status.in_(("active", "invited")),
            )
            .order_by(Agent.sub)
        )
    ).all()
    participants = [
        {
            "agent_id": str(a.id),
            "display_name": a.display_name,
            "role": p.role,
            "status": p.status,
        }
        for p, a in part_rows
    ]
    await session.commit()
    return {"conversation_id": str(hold.conversation_id), "participants": participants}


async def decide_hold(
    session: AsyncSession,
    *,
    approver_sub: str,
    hold_id: uuid.UUID,
    decision: str,
    reason: str | None,
    ownership_client: OwnershipClient,
    active_checker: ActiveChecker,
) -> dict[str, Any]:
    """``POST /approvals/{hold_id}/decide`` (main.py, non-MCP,
    interactive+owner-gated). ``decision`` is ``"approve"`` or ``"reject"``.

    ``ownership_client``/``active_checker`` are used ONLY by the
    ``kind="invite"`` approval path (below) -- a hold can sit
    ``pending_human`` for up to ``APPROVAL_HOLD_TTL`` (7 days), during
    which the target could be retired, have its ``is_shared`` flag
    flipped, or have its owner set change. Approval re-runs the target
    status/retirement check and ``_authorize_invite_owner_freeze`` --
    the two gates whose drift this ticket (TECH-5735) is specifically
    about -- so none of THAT drift can slip a target into an ``internal``
    conversation it would no longer qualify for. It does NOT re-run
    ``invite()``'s schema-version pin check (an agent could re-register
    with a narrower ``[min_schema_version, max_schema_version]`` range
    during the pending window) or re-verify that ``hold.sender_agent_id``
    is still an active participant (the inviter could have left or been
    declined in the interim) -- both accepted as out of scope for this
    ticket's fix, not silently overlooked. The ``kind="message"`` path
    takes neither parameter — it only re-runs ``accepted_types`` (see
    below), which needs neither seam.

    Raises ``AccessDeniedError`` (uniform, ``denied.unknown_hold`` /
    ``denied.hold_not_owner``) if the hold doesn't exist or the caller's
    verified sub doesn't match the hold's own ``owner_sub`` snapshot
    (§15.4 -- NOT a live join to the sender agent's ``agents`` row);
    ``HoldExpiredError`` if lazy expiry fires on this touch;
    ``HoldAwaitingAutoReviewError`` if the hold is still ``pending_auto``
    (unreachable in v1, specified for a future async auto-approver);
    ``HoldAlreadyDecidedError`` if it's already ``approved``/``rejected``/
    ``auto_approved``. Approve additionally raises
    ``InvalidConversationStateError`` (audited ``denied.bad_state``) if the
    conversation is no longer ``active`` -- the hold stays ``pending_human``
    in that case (the human can still reject with a reason).
    ``ConversationArchivedError`` (audited ``denied.archived.decide_hold``,
    TECH-5887) if the conversation has been archived -- checked before the
    state check above, same "hold stays pending_human" behavior.

    The risk scorer is deliberately NOT re-run here — the human decision
    IS the override. Approve DOES re-run the ``accepted_types`` capability
    gate against currently-active participants (closing the gap where a
    participant added after the hold was created never had a chance to
    reject the type).
    """
    hold = await _find_hold(session, hold_id, for_update=True)
    if hold is None:
        await _deny(
            session,
            actor_sub=approver_sub,
            action="denied.unknown_hold",
            detail={"attempted_hold_id": str(hold_id)},
        )
    if hold.owner_sub != approver_sub:
        await _deny(
            session,
            actor_sub=approver_sub,
            action="denied.hold_not_owner",
            conversation_id=hold.conversation_id,
            detail={"attempted_hold_id": str(hold_id)},
        )
    _maybe_expire_hold(session, approver_sub, hold)
    if hold.status == "expired":
        await session.commit()
        raise HoldExpiredError
    if hold.status == "pending_auto":
        await session.commit()
        raise HoldAwaitingAutoReviewError
    if hold.status != "pending_human":
        await session.commit()
        raise HoldAlreadyDecidedError(hold.status)

    if decision == "reject":
        hold.status = "rejected"
        hold.decided_by_sub = approver_sub
        hold.decided_at = _now()
        hold.decision_reason = reason
        _audit(
            session,
            actor_sub=approver_sub,
            action="approval.reject",
            agent_id=hold.sender_agent_id,
            conversation_id=hold.conversation_id,
            detail={"hold_id": str(hold_id), "has_reason": reason is not None},
        )
        await session.commit()
        return _hold_dict(hold)

    conversation = await _find_conversation(session, hold.conversation_id, for_update=True)
    if conversation is None:
        raise RuntimeError(f"invariant violation: hold {hold_id} references a missing conversation")
    _maybe_expire(session, approver_sub, conversation)
    if conversation.archived_at is not None:
        # TECH-5887: a hold can sit pending_human for up to
        # APPROVAL_HOLD_TTL (7 days) -- without this check, approving a
        # message-kind hold after the conversation was archived would
        # still insert a new message via _insert_message_for_hold, and
        # approving an invite-kind hold would still admit a new
        # Participant, both directly violating archive_conversation's "no
        # new invites, no new messages" guarantee. Same pattern as the
        # state != "active" check below: the hold stays pending_human (the
        # human can still reject it with a reason), it just can't be
        # approved into an archived conversation. Applies to both
        # hold.kind == "message" and hold.kind == "invite" -- checked here,
        # before the kind-specific branches below, rather than duplicated
        # in each. Checked BEFORE the state check (matching invite/
        # post_message/accept_invite's ordering): _maybe_expire above can
        # flip conversation.state to "expired" on this same call if the
        # deadline just passed, and if the state check ran first it would
        # raise InvalidConversationStateError before this archived check
        # ever got a chance to run, surfacing the wrong error/audit row.
        # Note: a conversation that is both terminal (completed/canceled)
        # and archived surfaces conversation_archived rather than
        # conversation_not_active -- archived is the more actionable
        # signal.
        await _deny_archived(
            session,
            actor_sub=approver_sub,
            agent_id=hold.sender_agent_id,
            conversation_id=conversation.id,
            action="denied.archived.decide_hold",
        )
    if conversation.state != "active":
        await _deny_bad_state(
            session,
            actor_sub=approver_sub,
            agent_id=hold.sender_agent_id,
            conversation_id=conversation.id,
            current_state=conversation.state,
            message_type=hold.message_type,
        )

    if hold.kind == "invite":
        # TECH-5735: approving an invite-hold creates the Participant row
        # this hold diverted, not a Message -- see ApprovalHold's class
        # docstring. hold.sender_agent_id is the INVITER here.
        if hold.target_agent_id is None:
            raise RuntimeError(f"invariant violation: invite hold {hold_id} has no target_agent_id")
        existing = await _find_participant(session, conversation.id, hold.target_agent_id)
        if existing is not None:
            # Someone else already admitted this target through a
            # different path while this hold sat pending_human. Unlike
            # `invite`'s own identical check, this hold is a resolvable
            # entity in its own right -- leaving it `pending_human` after
            # this race (via the uniform `_deny`, which raises
            # AccessDeniedError -> maps to a uniform 404) would strand it
            # forever with no way for a human to close it out. Resolve it
            # as rejected instead, with a reason that explains why, and
            # raise the same 409 `decide_hold` already raises for any other
            # already-decided hold.
            hold.status = "rejected"
            hold.decided_by_sub = approver_sub
            hold.decided_at = _now()
            hold.decision_reason = "target already admitted via a different path"
            _audit(
                session,
                actor_sub=approver_sub,
                action="approval.reject",
                agent_id=hold.sender_agent_id,
                conversation_id=conversation.id,
                detail={
                    "hold_id": str(hold_id),
                    "target_agent_id": str(hold.target_agent_id),
                    "current_status": existing.status,
                    "reason": "already_participant",
                },
            )
            await session.commit()
            raise HoldAlreadyDecidedError(hold.status)
        try:
            target = await _find_agent_by_id(session, hold.target_agent_id)
            if target is None or target.status != "active":
                await _deny(
                    session,
                    actor_sub=approver_sub,
                    action="denied.unknown_agent",
                    agent_id=hold.sender_agent_id,
                    conversation_id=conversation.id,
                    detail={"target_agent_id": str(hold.target_agent_id)},
                )
            if not await _is_active_safe(active_checker, target.sub):
                # TECH-5703: specific, not folded into the uniform denial above --
                # see AgentRetiredError's docstring.
                await _deny_agent_retired(
                    session,
                    actor_sub=approver_sub,
                    agent_id=hold.sender_agent_id,
                    conversation_id=conversation.id,
                    target_agent_id=hold.target_agent_id,
                )
            # Re-run the exact gate `invite()` itself ran at hold-creation
            # time. A hold can sit `pending_human` for up to
            # APPROVAL_HOLD_TTL (7 days) -- during that window the target's
            # `is_shared` flag, owner set, or retirement status can drift.
            # Re-checking here (rather than trusting whatever was true when
            # the hold was created) is what actually closes the gap;
            # skipping it would let a target that no longer qualifies slip
            # into an `internal` conversation anyway, via the approval path
            # instead of `invite()`'s own checks.
            await _authorize_invite_owner_freeze(
                session,
                actor_sub=approver_sub,
                inviter_agent_id=hold.sender_agent_id,
                conversation=conversation,
                target=target,
                ownership_client=ownership_client,
            )
        except (AccessDeniedError, AgentRetiredError) as exc:
            if isinstance(exc, AccessDeniedError) and exc.reason == _DENIED_OWNERSHIP_LOOKUP_FAILED:
                # A transient ownership-lookup infra failure (registry
                # timeout, 5xx), not genuine target drift -- distinguished
                # from the deterministic empty-owner-set case
                # (denied.ownership_unverified, which DOES fall through to
                # the stranded-hold resolution below: an orphaned agent's
                # empty owner set won't fix itself, so leaving the hold
                # pending_human for it would recreate the exact stranding
                # this code exists to prevent), from the other
                # AccessDeniedError reasons (denied.unknown_agent /
                # denied.shared_agent_not_allowed_internal /
                # denied.owner_set_frozen), and from AgentRetiredError.
                # Leave the hold `pending_human` so a human can retry the
                # approval once the lookup succeeds again -- auto-resolving
                # it here would destroy a still-valid invite over what may
                # be a momentary outage, not a real reason to reject it.
                raise
            # Same stranded-hold concern as the already-participant branch
            # above: any of the three re-validation checks genuinely
            # failing means the target drifted out of eligibility during
            # this hold's pending_human window. `_deny`/`_deny_agent_retired`
            # already audited and committed the specific denial reason and
            # raised -- that commit released this hold row's own
            # `FOR UPDATE` lock (acquired above), opening a window for a
            # concurrent `decide_hold` call on the SAME hold to resolve it
            # first. Re-acquire the lock and only mutate if it's still
            # `pending_human`; if a concurrent call already resolved it,
            # leave that resolution alone (whatever it is) and just
            # propagate this exception without a second, conflicting
            # commit.
            refreshed = await _find_hold(session, hold_id, for_update=True)
            if refreshed is not None and refreshed.status == "pending_human":
                refreshed.status = "rejected"
                refreshed.decided_by_sub = approver_sub
                refreshed.decided_at = _now()
                refreshed.decision_reason = (
                    "target no longer eligible for admission on re-validation"
                )
                _audit(
                    session,
                    actor_sub=approver_sub,
                    action="approval.reject",
                    agent_id=refreshed.sender_agent_id,
                    conversation_id=conversation.id,
                    detail={"hold_id": str(hold_id), "reason": "revalidation_failed"},
                )
                await session.commit()
            raise
        participant = Participant(
            conversation_id=conversation.id,
            agent_id=hold.target_agent_id,
            role="member",
            status="invited",
            invited_by=hold.sender_agent_id,
            joined_at=None,
        )
        session.add(participant)
        await session.flush()
        hold.status = "approved"
        hold.decided_by_sub = approver_sub
        hold.decided_at = _now()
        hold.decision_reason = reason
        _audit(
            session,
            actor_sub=approver_sub,
            action="approval.approve",
            agent_id=hold.sender_agent_id,
            conversation_id=conversation.id,
            detail={"hold_id": str(hold_id), "has_reason": reason is not None},
        )
        _audit(
            session,
            actor_sub=approver_sub,
            action="participant.invite",
            agent_id=hold.target_agent_id,
            conversation_id=conversation.id,
            detail={"invited_by_agent_id": str(hold.sender_agent_id), "hold_id": str(hold_id)},
        )
        # TECH-9910: human approval makes the invite visible; every gate that
        # can deny has passed. A rejected hold never reaches here.
        await record_invite_wake_events(
            session,
            conversation_id=conversation.id,
            inviter_agent_id=hold.sender_agent_id,
            invitee_agent_ids=[hold.target_agent_id],
            now=_now(),
        )
        await session.commit()
        result = _hold_dict(hold)
        result["participant_status"] = participant.status
        # TECH-5903 Phase B: private, provider-layer-only keys -- popped and
        # consumed by main.decide_approval AFTER this session closes, never
        # sent to the HTTP caller. Invite-hold approve: the new invited
        # target isn't active yet, so it's pinged via its inbox URI directly
        # rather than folded into the active-participant recheck set.
        active_ids = await get_active_participant_agent_ids(session, conversation.id)
        result["_notify_conversation_id"] = str(conversation.id)
        result["_notify_active_agent_ids"] = [str(a) for a in active_ids]
        result["_notify_inbox_agent_ids"] = [str(hold.target_agent_id)]
        return result

    rows = (
        await session.execute(
            select(Participant.agent_id, Agent.accepted_types)
            .join(Agent, Agent.id == Participant.agent_id)
            .where(
                Participant.conversation_id == conversation.id,
                Participant.agent_id != hold.sender_agent_id,
                Participant.status == "active",
            )
        )
    ).all()
    await _enforce_message_type_accepted(
        session,
        actor_sub=approver_sub,
        sender_agent_id=hold.sender_agent_id,
        conversation_id=conversation.id,
        other_agents=[(agent_id, accepted) for agent_id, accepted in rows],
        message_type=hold.message_type,
    )

    message, next_seq = await _insert_message_for_hold(
        session, conversation=conversation, hold=hold
    )
    hold.status = "approved"
    hold.decided_by_sub = approver_sub
    hold.decided_at = _now()
    hold.decision_reason = reason
    _audit(
        session,
        actor_sub=approver_sub,
        action="approval.approve",
        agent_id=hold.sender_agent_id,
        conversation_id=conversation.id,
        message_id=message.id,
        detail={"hold_id": str(hold_id), "has_reason": reason is not None},
    )
    _audit(
        session,
        actor_sub=approver_sub,
        action="message.post",
        agent_id=hold.sender_agent_id,
        conversation_id=conversation.id,
        message_id=message.id,
        detail={"seq": next_seq, "message_type": hold.message_type, "hold_id": str(hold_id)},
    )
    await _apply_message_state_transition(
        session,
        conversation=conversation,
        message_type=hold.message_type,
        actor_sub=approver_sub,
        agent_id=hold.sender_agent_id,
    )
    await session.commit()
    result = _hold_dict(hold)
    # TECH-5903 Phase B: see the invite-hold branch above for why these
    # private keys exist and who consumes them.
    active_ids = await get_active_participant_agent_ids(session, conversation.id)
    result["_notify_conversation_id"] = str(conversation.id)
    result["_notify_active_agent_ids"] = [str(a) for a in active_ids]
    result["_notify_inbox_agent_ids"] = [str(a) for a in active_ids]
    return result


# --- Proposal holds (TECH-5871/5872/5875/5877) --------------------------------
#
# ``proposal_holds`` generalizes the same "propose, hold for a human, decide"
# shape approval_holds already gives comms traffic, to arbitrary bot actions
# (see models.ProposalHold's class docstring). Unlike approval_holds, a
# proposer here is not necessarily a board-registered ``agents`` row --
# ``proposed_by_bot_id``/``owner_sub`` are resolved by the caller (main.py's
# non-MCP ``POST /proposals`` route) from the submitting bot's verified
# token claims, not from ``service.get_agent_by_sub``.

# TECH-5875: per-bot submission rate limit. Counts ``audit_log`` rows
# tagged ``_PROPOSAL_SUBMISSION_ATTEMPT_ACTION``, NOT ``proposal_holds``
# rows (Argus review S2 fix): a create-time dedup match (TECH-5872, B1)
# UPDATEs an existing pending row in place instead of inserting a new one,
# so counting ``proposal_holds`` rows created in the window would never
# increment for a bot repeatedly resubmitting against its own already-
# pending dedup key -- letting it call this endpoint at unlimited
# frequency. ``audit_log`` is append-only, so one row is written per
# attempt regardless of whether the attempt goes on to INSERT or UPDATE
# (see the call site in ``create_proposal``, which commits this marker
# immediately -- before the dedup lookup -- so it survives the
# rollback-and-retry ``_dedup_or_insert_proposal`` performs on the B2
# unique-index race below).
PROPOSAL_RATE_LIMIT_WINDOW = timedelta(minutes=1)
MAX_PROPOSALS_PER_BOT_PER_WINDOW = 5
PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR = "PROPOSAL_RATE_LIMIT_PER_BOT"
_MAX_CONFIGURABLE_RATE_LIMIT = 1000
_PROPOSAL_SUBMISSION_ATTEMPT_ACTION = "proposal.submission_attempt"


def _reject_duplicate_keys(pairs: list[tuple[Any, Any]]) -> dict[Any, Any]:
    result: dict[Any, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r} in JSON object")
        result[key] = value
    return result


def _parse_proposal_rate_limit_overrides(raw: str | None) -> dict[str, int]:
    """Parse the ``PROPOSAL_RATE_LIMIT_PER_BOT`` env var into a dict of
    exact bot_sub -> integer limit.

    Precedence and validation rules per TECH-8080 (PR11) / TECH-5875:
      - Unset (None): empty dict, no warning.
      - Empty or whitespace string: empty dict, logs a WARNING.
      - Invalid JSON or duplicate keys: empty dict, logs a WARNING.
      - Non-object JSON (array, scalar): empty dict, logs a WARNING.
      - Keys must be non-empty strings; non-string or empty keys log a WARNING.
      - Values must be integers (not bools) in [1, _MAX_CONFIGURABLE_RATE_LIMIT];
        <= 0, non-int, > ceiling, or null all log a WARNING and fall back to the
        default (skipped from the returned map).
    """
    if raw is None:
        return {}
    if not raw.strip():
        logger.warning(
            "%s is empty; falling back to default limit %d",
            PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
            MAX_PROPOSALS_PER_BOT_PER_WINDOW,
        )
        return {}
    try:
        parsed = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
    except Exception as exc:
        logger.warning(
            "%s is not valid JSON (%s); falling back to default limit %d",
            PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
            exc,
            MAX_PROPOSALS_PER_BOT_PER_WINDOW,
        )
        return {}
    if not isinstance(parsed, dict):
        logger.warning(
            "%s must be a JSON object; falling back to default limit %d",
            PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
            MAX_PROPOSALS_PER_BOT_PER_WINDOW,
        )
        return {}

    overrides: dict[str, int] = {}
    for k, v in parsed.items():
        if not isinstance(k, str) or not k:
            logger.warning(
                "%s has invalid key %r (must be non-empty string); skipping",
                PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
                k,
            )
            continue
        if isinstance(v, bool) or not isinstance(v, int):
            logger.warning(
                "%s: limit for bot %r must be an integer, got %r; falling back to default %d",
                PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
                k,
                v,
                MAX_PROPOSALS_PER_BOT_PER_WINDOW,
            )
            continue
        if v <= 0:
            logger.warning(
                "%s: limit for bot %r must be positive (> 0), got %r; falling back to default %d",
                PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
                k,
                v,
                MAX_PROPOSALS_PER_BOT_PER_WINDOW,
            )
            continue
        if v > _MAX_CONFIGURABLE_RATE_LIMIT:
            logger.warning(
                "%s: limit for bot %r exceeds ceiling of %d, got %r; falling back to default %d",
                PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
                k,
                _MAX_CONFIGURABLE_RATE_LIMIT,
                v,
                MAX_PROPOSALS_PER_BOT_PER_WINDOW,
            )
            continue
        overrides[k] = v
    return overrides


_cached_proposal_rate_limit_overrides: dict[str, int] | None = None


def get_proposal_rate_limit_overrides() -> dict[str, int]:
    """Return the parsed per-bot proposal rate limit overrides, cached in-process.

    Parsing and validation logging run once on initial load (or after cache reset).
    """
    global _cached_proposal_rate_limit_overrides
    if _cached_proposal_rate_limit_overrides is None:
        raw = os.environ.get(PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR)
        _cached_proposal_rate_limit_overrides = _parse_proposal_rate_limit_overrides(raw)
    return _cached_proposal_rate_limit_overrides


def reset_proposal_rate_limit_overrides_cache() -> None:
    """Clear the cached overrides map so subsequent calls reload and re-validate
    from the environment. Used in tests when monkeypatching environment variables.
    """
    global _cached_proposal_rate_limit_overrides
    _cached_proposal_rate_limit_overrides = None


clear_proposal_rate_limit_cache = reset_proposal_rate_limit_overrides_cache


def proposal_rate_limit_for(bot_id: str | None = None, *, bot_sub: str | None = None) -> int:
    """Per-bot submission limit for the global PROPOSAL_RATE_LIMIT_WINDOW.

    Precedence:
      1. An exact match on ``bot_id`` (or ``bot_sub``) in PROPOSAL_RATE_LIMIT_PER_BOT,
         if that value is an int in [1, _MAX_CONFIGURABLE_RATE_LIMIT].
      2. Otherwise MAX_PROPOSALS_PER_BOT_PER_WINDOW (5).

    Reads from the cached overrides map (parsed once at startup).

    Fails SAFE, never open. Unset, empty, invalid JSON (including duplicate keys),
    a non-object, a non-int value, a value <= 0, or a value above the ceiling all
    log a WARNING once and fall back to the global default. There is no syntax that
    yields an unlimited limit.
    """
    target = bot_id if bot_id is not None else bot_sub
    if not target or not isinstance(target, str):
        return MAX_PROPOSALS_PER_BOT_PER_WINDOW

    overrides = get_proposal_rate_limit_overrides()
    return overrides.get(target, MAX_PROPOSALS_PER_BOT_PER_WINDOW)


def log_proposal_rate_limit_overrides() -> dict[str, int]:
    """Log the parsed per-bot proposal rate limit overrides at INFO once at startup,
    after logging has been configured.

    Reads from the same cached overrides map enforced by ``proposal_rate_limit_for``.
    """
    raw = os.environ.get(PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR)
    overrides = get_proposal_rate_limit_overrides()
    if raw is None:
        logger.info(
            "%s is unset; no per-bot overrides configured (empty map, default %d/window)",
            PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
            MAX_PROPOSALS_PER_BOT_PER_WINDOW,
        )
    elif not overrides:
        logger.info(
            "%s parsed to an empty override map (default %d/window)",
            PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
            MAX_PROPOSALS_PER_BOT_PER_WINDOW,
        )
    else:
        logger.info(
            "%s loaded %d per-bot override(s): %s",
            PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR,
            len(overrides),
            overrides,
        )
    return overrides


_log_startup_rate_limit_overrides = log_proposal_rate_limit_overrides


async def _deny_rate_limited_proposals(session: AsyncSession, *, proposed_by_bot_id: str) -> None:
    """Audit + commit a denial, then raise ``RateLimitExceededError``
    (mapped to HTTP 429 by main.py) if ``proposed_by_bot_id`` has submitted
    too many proposals in the rolling window. Unlike approval_holds' sender,
    a proposing bot is not necessarily a board ``Agent``
    (``AuditLog.agent_id`` is a real FK), so the denial audit row carries
    only ``actor_sub`` -- no ``agent_id`` (Argus review S5: this denial
    previously wasn't audited at all, only logged in main.py's route
    handler, which still happens for operational visibility).

    Argus review S6 (TOCTOU): the COUNT below and the attempt-marker INSERT
    (``create_proposal``'s caller-side ``_audit`` + ``commit`` immediately
    after this returns) happen in separate statements -- without
    serialization, N concurrent submissions from the SAME bot that all
    observe ``count == MAX - 1`` can all pass, yielding an effective burst
    cap of ``MAX + N - 1`` instead of ``MAX``. ``pg_advisory_xact_lock``,
    keyed via the single-argument form with a hash of
    ``proposed_by_bot_id`` -- extremely unlikely to collide with any other
    advisory-lock use, e.g. migrations/env.py's migration-serialization
    lock, which uses a fixed key (``0x5245434C``) -- is held for the rest of
    THIS transaction -- i.e. through the count-check and the attempt-marker
    commit that follows it -- so concurrent submissions from the same bot
    serialize around the rate-limit check instead of racing it. Different
    bots never contend with each other (different hash keys).

    The single-argument form used here shares the ``classid=0`` keyspace
    with the migration lock above -- a hash collision between a given
    ``proposed_by_bot_id`` and the migration's fixed key is theoretically
    possible (~1/2^31 per bot_id) but operationally negligible. A two-
    argument form (``pg_advisory_xact_lock(1, hashtext(...))``) would be
    structurally disjoint from the migration's lock (``classid=1`` vs.
    ``classid=0``), and was tried in an earlier round of this same
    unmerged branch -- but it was reverted in favor of keeping the lock
    key form stable, since the two-argument form never actually shipped
    to production and there was no rolling-deploy scenario to protect
    against. Stick with the single-argument form."""
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext('proposal_rate_limit:' || :bot_id))"),
        {"bot_id": proposed_by_bot_id},
    )
    limit = proposal_rate_limit_for(proposed_by_bot_id)
    window_start = _now() - PROPOSAL_RATE_LIMIT_WINDOW
    count = (
        await session.execute(
            select(func.count())
            .select_from(AuditLog)
            .where(
                AuditLog.actor_sub == proposed_by_bot_id,
                AuditLog.action == _PROPOSAL_SUBMISSION_ATTEMPT_ACTION,
                AuditLog.at > window_start,
            )
        )
    ).scalar_one()
    if count >= limit:
        _audit(
            session,
            actor_sub=proposed_by_bot_id,
            action="denied.proposal_rate_limited",
            detail={"limit": "proposals_per_bot_per_window", "max": limit},
        )
        await session.commit()
        raise RateLimitExceededError(
            f"rate_limited: at most {limit} proposals per "
            f"{int(PROPOSAL_RATE_LIMIT_WINDOW.total_seconds())}s per bot",
            reason="proposals_per_bot_per_window",
        )


# --- Auto-approval kill switch & daily caps (TECH-8080 PR13) -----------------
#
# NOTE ON RELATIONSHIP WITH APPROVALS-SERVICE CONFIG (PR12):
# In the approvals service (agent-comms-approvals), PROPOSAL_AUTO_APPROVE_CONFIG
# holds static per-action-type configuration and metadata. In approvals, a daily_cap
# of 0 disables auto-approval locally (fail closed), but positive daily_cap values are
# purely advisory metadata because the approvals service has no database or counter.
#
# By contrast, the board service (agent-comms-mcp) is the sole authority for positive
# daily auto-approval quota enforcement. PROPOSAL_AUTO_APPROVE_DAILY_CAPS on the board
# enforces daily caps via PostgreSQL advisory transaction locks and durable audit_log
# counts across all bot submissions and instances.
#
# Setting daily_cap metadata in approvals does NOT automatically configure the board's
# PROPOSAL_AUTO_APPROVE_DAILY_CAPS, and vice versa. Operators must explicitly set
# PROPOSAL_AUTO_APPROVE_DAILY_CAPS on the board task definition.
# ------------------------------------------------------------------------------

PROPOSAL_AUTO_APPROVE_KILL_SWITCH_ENV_VAR = "PROPOSAL_AUTO_APPROVE_KILL_SWITCH"
PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR = "PROPOSAL_AUTO_APPROVE_DAILY_CAPS"
_AUTO_APPROVED_AUDIT_ACTION = "proposal.auto_approved"
_AUTO_APPROVE_DENIED_AUDIT_ACTION = "denied.proposal_auto_approve"


def _parse_proposal_auto_approve_kill_switch(raw: str | None) -> bool:
    """Parse PROPOSAL_AUTO_APPROVE_KILL_SWITCH into a boolean.

    Rules:
      - Unset (None): returns False (kill switch OFF, auto-approval allowed as today).
      - Empty or whitespace string: returns False (kill switch OFF).
      - Strictly truthy ("true", "1", "yes", "on", case-insensitive, stripped):
        returns True (kill switch ON).
      - Strictly falsy ("false", "0", "no", "off", case-insensitive, stripped):
        returns False (kill switch OFF).
      - Any other non-empty value: returns True (kill switch ON, fail closed) with a WARNING.

    Failure direction rationale:
      Unset or empty strings default OFF to preserve existing live behavior. Any unrecognized
      non-empty value fails closed (kill switch ACTIVE / True) to protect against accidental
      auto-approvals when an operator attempts to activate the kill switch with misspelled or
      ambiguous configuration. A WARNING is logged naming the env var and reporting the length of
      the unrecognized string without leaking raw input. The switch never blocks human approvals or
      decisions.
    """
    if raw is None:
        return False
    cleaned = raw.strip().lower()
    if not cleaned:
        return False
    if cleaned in ("true", "1", "yes", "on"):
        return True
    if cleaned in ("false", "0", "no", "off"):
        return False
    logger.warning(
        "%s has unrecognized non-empty value (length=%d); failing closed with kill switch ACTIVE",
        PROPOSAL_AUTO_APPROVE_KILL_SWITCH_ENV_VAR,
        len(raw),
    )
    return True


_cached_proposal_auto_approve_kill_switch: bool | None = None


def get_proposal_auto_approve_kill_switch() -> bool:
    """Return whether the global proposal auto-approval kill switch is active (cached)."""
    global _cached_proposal_auto_approve_kill_switch
    if _cached_proposal_auto_approve_kill_switch is None:
        raw = os.environ.get(PROPOSAL_AUTO_APPROVE_KILL_SWITCH_ENV_VAR)
        _cached_proposal_auto_approve_kill_switch = _parse_proposal_auto_approve_kill_switch(raw)
    return _cached_proposal_auto_approve_kill_switch


def reset_proposal_auto_approve_kill_switch_cache() -> None:
    """Clear cached kill switch state so subsequent calls reload from env."""
    global _cached_proposal_auto_approve_kill_switch
    _cached_proposal_auto_approve_kill_switch = None


def _reject_duplicate_json_keys(pairs: list[tuple[Any, Any]]) -> dict[Any, Any]:
    result: dict[Any, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r} in JSON object")
        result[key] = value
    return result


class _AllClosedMap(dict[str, int]):
    """Marker dict indicating all action types have a cap of 0
    (fail-closed due to malformed map).
    """

    def __getitem__(self, key: str) -> int:
        return 0

    def get(self, key: str, default: Any = None) -> int:
        return 0


_ALL_AUTO_APPROVE_CAPS_CLOSED = _AllClosedMap()
_UNSET_CAPS: Any = object()


def _parse_proposal_auto_approve_daily_caps(raw: str | None) -> dict[str, int] | None:
    """Parse PROPOSAL_AUTO_APPROVE_DAILY_CAPS JSON into a map of action_type -> non-negative int.

    Rules:
      - Unset (None): returns None (no cap configured, preserving live behavior).
      - Invalid JSON, non-object, duplicate keys, or empty/whitespace string:
        logs a WARNING and fails closed (_ALL_AUTO_APPROVE_CAPS_CLOSED with cap 0 for all actions).
        Never raises at import.
      - Non-empty dict:
        - Non-string or empty keys: logs a WARNING and skipped.
        - Values must be non-negative integers (not bools). Invalid values log a WARNING
          and fail closed for that action_type with cap 0.
    """
    if raw is None:
        return None
    if not raw.strip():
        logger.warning(
            "%s is empty or whitespace; failing closed with all auto-approvals closed (cap 0)",
            PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR,
        )
        return _ALL_AUTO_APPROVE_CAPS_CLOSED
    try:
        parsed = json.loads(raw, object_pairs_hook=_reject_duplicate_json_keys)
    except Exception as exc:
        logger.warning(
            "%s is not valid JSON (%s); failing closed with all auto-approvals closed (cap 0)",
            PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR,
            exc,
        )
        return _ALL_AUTO_APPROVE_CAPS_CLOSED

    if not isinstance(parsed, dict):
        logger.warning(
            "%s must be a JSON object, got %s; failing closed with all auto-approvals closed "
            "(cap 0)",
            PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR,
            type(parsed).__name__,
        )
        return _ALL_AUTO_APPROVE_CAPS_CLOSED

    caps: dict[str, int] = {}
    for key, val in parsed.items():
        if not isinstance(key, str) or not key.strip():
            logger.warning(
                "%s contains a non-string or empty key %r; skipping this entry",
                PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR,
                key,
            )
            continue
        if type(val) is not int or val < 0:
            logger.warning(
                "%s value for key %r must be a non-negative integer, got %r (%s); "
                "failing closed with cap 0 for %s",
                PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR,
                key,
                val,
                type(val).__name__,
                key,
            )
            caps[key] = 0
        else:
            caps[key] = val
    return caps


_cached_proposal_auto_approve_daily_caps: dict[str, int] | None = _UNSET_CAPS


def get_proposal_auto_approve_daily_caps() -> dict[str, int] | None:
    """Return the parsed daily caps map, cached in-process."""
    global _cached_proposal_auto_approve_daily_caps
    if _cached_proposal_auto_approve_daily_caps is _UNSET_CAPS:
        raw = os.environ.get(PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR)
        _cached_proposal_auto_approve_daily_caps = _parse_proposal_auto_approve_daily_caps(raw)
    return _cached_proposal_auto_approve_daily_caps


def proposal_auto_approve_daily_cap_for(action_type: str) -> int | None:
    """Return the configured daily auto-approval cap for action_type, or None if uncapped.

    Scope:
      Counted globally per action_type across all bots. Daily caps bound organizational
      risk for sensitive action types platform-wide, preventing bot proliferation from
      circumventing safety ceilings.
    """
    caps = get_proposal_auto_approve_daily_caps()
    if caps is None:
        return None
    if isinstance(caps, _AllClosedMap):
        return 0
    return caps.get(action_type)


def reset_proposal_auto_approve_daily_caps_cache() -> None:
    """Clear cached daily caps map so subsequent calls reload from env."""
    global _cached_proposal_auto_approve_daily_caps
    _cached_proposal_auto_approve_daily_caps = _UNSET_CAPS


def reset_proposal_auto_approve_cache() -> None:
    """Clear all auto-approval configuration caches (kill switch and daily caps)."""
    reset_proposal_auto_approve_kill_switch_cache()
    reset_proposal_auto_approve_daily_caps_cache()


def _utc_day_start(now: datetime | None = None) -> datetime:
    """Return midnight UTC (00:00:00.000000+00:00) for the current day.

    Daily auto-approval caps are scoped to the UTC calendar day.
    """
    current = now if now is not None else _now()
    return current.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)


async def _fetch_db_timestamp(session: AsyncSession) -> datetime:
    """Fetch an authoritative database clock_timestamp() under PostgreSQL.

    Can be monkeypatched in tests to deterministically test midnight-boundary rollover.
    """
    res = await session.execute(text("SELECT clock_timestamp()"))
    db_now = res.scalar_one()
    if isinstance(db_now, datetime):
        return db_now.astimezone(UTC)
    return _now()


def log_proposal_auto_approve_config() -> None:
    """Log effective auto-approval kill switch and daily caps at INFO on startup.
    Called from main.py after logging is configured. Emits no secrets.
    """
    kill_switch = get_proposal_auto_approve_kill_switch()
    raw_caps = os.environ.get(PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR)
    caps = get_proposal_auto_approve_daily_caps()

    logger.info(
        "Proposal auto-approval config: kill_switch=%s (%s=%r)",
        "ACTIVE (auto-approval disabled)" if kill_switch else "OFF (auto-approval allowed)",
        PROPOSAL_AUTO_APPROVE_KILL_SWITCH_ENV_VAR,
        os.environ.get(PROPOSAL_AUTO_APPROVE_KILL_SWITCH_ENV_VAR),
    )
    if raw_caps is None:
        logger.info(
            "%s is unset; daily auto-approval caps: uncapped",
            PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR,
        )
    elif isinstance(caps, _AllClosedMap):
        logger.info(
            "%s is malformed; all daily auto-approval caps closed (cap=0)",
            PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR,
        )
    elif not caps:
        logger.info(
            "%s parsed to an empty caps map (unlimited for unlisted action types)",
            PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR,
        )
    else:
        logger.info(
            "%s configured %d daily cap(s): %s",
            PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR,
            len(caps),
            caps,
        )


def _extract_proposal_target(action: dict[str, Any]) -> tuple[str, str]:
    """Derive ``(target_id, action_type)`` from a proposal's free-form
    ``action`` JSONB payload (TECH-5872 create-time dedup key).

    ``action``'s shape is free-form per ``kind`` (models.ProposalHold's
    docstring), but every kind is required to carry at least these two
    string fields -- ``target_id`` (what real-world thing this action
    targets, e.g. a Linear issue id) and ``action_type`` (what kind of
    mutation, e.g. ``"open_ticket"``/``"close_ticket"``) -- so dedup and the
    injected ``plugins.ProposalJudge`` (which dispatches internally on
    ``(kind, action_type)``) have a stable key without the board needing to
    understand every kind's full shape.

    ``open_ticket`` is the one exception to "``target_id`` is a Linear
    issue id" (TECH-5873 redefinition): it CREATES a new issue, so there
    is no pre-existing Linear id to target yet. Its ``target_id`` is
    instead the PR URL (or similar) that originated the proposal -- still
    a stable, caller-supplied string, so dedup keeps working unmodified
    (the judge reports ``plugins.FINGERPRINT_NO_TARGET`` for this pair
    instead of fetching a fingerprint for it -- see ``create_proposal``)."""
    target_id = action.get("target_id")
    action_type = action.get("action_type")
    if not isinstance(target_id, str) or not target_id:
        raise ValueError("action.target_id is required and must be a non-empty string")
    if not isinstance(action_type, str) or not action_type:
        raise ValueError("action.action_type is required and must be a non-empty string")
    return target_id, action_type


_DEDUP_FIELD_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_:]{0,63}")


def _extract_proposal_dedup_field(action: dict[str, Any]) -> str:
    """Derive and validate optional ``action.dedup_field`` (TECH-8080 PR3).

    If absent from ``action``, defaults to ``""`` (preserving legacy dedup
    behavior for all existing proposals). If present, it must be a non-empty
    string of at most 64 characters matching ``^[a-zA-Z][a-zA-Z0-9_:]{0,63}$``;
    any non-string, empty string, or non-matching value raises ValueError (mapped to 422).
    """
    if "dedup_field" not in action:
        return ""
    val = action["dedup_field"]
    if not isinstance(val, str) or not _DEDUP_FIELD_RE.fullmatch(val):
        raise ValueError(
            "action.dedup_field must be a string matching ^[a-zA-Z][a-zA-Z0-9_:]{0,63}$"
        )
    return val


# Fixed, self-documenting sentinel stored as target_fingerprint for any
# proposal whose configured plugins.ProposalJudge reports
# plugins.FINGERPRINT_NO_TARGET (TECH-5873 redefinition -- today, just
# open_ticket, which creates a brand-new Linear issue rather than acting on
# one that already exists) -- never compared against a real fetched digest,
# so its exact value only matters for a human reading the row directly.
_NO_PRE_EXISTING_TARGET_FINGERPRINT = "n/a:no-pre-existing-target"


_SAFE_PROPOSAL_KIND_LABEL_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
# A reported field path: 1 schema field name plus up to 7 more field-name or
# numeric-index segments (TECH-7711). Matched with ``fullmatch`` (a trailing
# newline must not slip past a ``$`` anchor) and length-capped separately.
_PROPOSAL_ACTION_ERROR_PATH_RE = re.compile(
    r"[a-z][a-z0-9_]{0,63}(?:\.(?:[a-z][a-z0-9_]{0,63}|[0-9]{1,4})){0,7}"
)
_PROPOSAL_ACTION_ERROR_PATH_MAX_LENGTH = 128
_PROPOSAL_ACTION_ERROR_FALLBACK_PATH = "action"
_PROPOSAL_ACTION_ERROR_FALLBACK_CODE = "invalid_value"
_MAX_PLUGIN_ACTION_ERRORS_INSPECTED = 200
_MAX_REPORTED_PROPOSAL_ACTION_ERRORS = 20
_MAX_SUPPORTED_PROPOSAL_KINDS = 32


def _safe_proposal_kind_label(kind: Any) -> str | None:
    """``kind`` if it is a plain ``str`` shaped like a registered proposal
    kind (``[a-z][a-z0-9_]{0,63}``), else ``None``. Anything that is not safe
    is never echoed back to the caller (TECH-7711)."""
    if type(kind) is str and _SAFE_PROPOSAL_KIND_LABEL_RE.fullmatch(kind):
        return kind
    return None


def _sanitize_plugin_action_errors(
    exc: BaseException,
) -> tuple[bool, tuple[tuple[str, str], ...], int]:
    """Read the duck-typed ``proposal_action_errors`` attribute a judge's
    ``ValueError`` subclass may carry (``plugins.PROPOSAL_ACTION_ERRORS_ATTR``)
    and return ``(signalled, field_errors, omitted)``.

    ``signalled`` is True whenever the attribute is present at all -- even a
    malformed one, or a property that raises -- because the plugin meant
    "invalid action"; a malformed value just yields no (or fallback) reasons
    rather than ever surfacing plugin text. Only exact ``tuple``/``list``
    containers and exact ``str`` members are trusted (no subclass can run
    caller-controlled ``__iter__``/``__len__``/``__str__`` here). At most
    ``_MAX_PLUGIN_ACTION_ERRORS_INSPECTED`` raw entries are inspected; each
    path is re-validated against ``_PROPOSAL_ACTION_ERROR_PATH_RE`` (else
    ``action``) and each code against ``plugins.PROPOSAL_ACTION_ERROR_CODES``
    (else ``invalid_value``). The result is deduplicated, sorted, and capped
    at ``_MAX_REPORTED_PROPOSAL_ACTION_ERRORS``; ``omitted`` counts the unique
    reasons cut by that cap plus raw entries never inspected."""
    try:
        raw: Any = getattr(exc, PROPOSAL_ACTION_ERRORS_ATTR, _MISSING)
    except Exception:
        return True, (), 0
    if raw is _MISSING:
        return False, (), 0
    if type(raw) not in (tuple, list):
        return True, (), 0
    pairs: set[tuple[str, str]] = set()
    for item in raw[:_MAX_PLUGIN_ACTION_ERRORS_INSPECTED]:
        if (
            type(item) in (tuple, list)
            and len(item) == 2
            and type(item[0]) is str
            and type(item[1]) is str
        ):
            path, code = item
            if len(path) > _PROPOSAL_ACTION_ERROR_PATH_MAX_LENGTH or not (
                _PROPOSAL_ACTION_ERROR_PATH_RE.fullmatch(path)
            ):
                path = _PROPOSAL_ACTION_ERROR_FALLBACK_PATH
            if code not in PROPOSAL_ACTION_ERROR_CODES:
                code = _PROPOSAL_ACTION_ERROR_FALLBACK_CODE
        else:
            path = _PROPOSAL_ACTION_ERROR_FALLBACK_PATH
            code = _PROPOSAL_ACTION_ERROR_FALLBACK_CODE
        pairs.add((path, code))
    ordered = sorted(pairs)
    reported = tuple(ordered[:_MAX_REPORTED_PROPOSAL_ACTION_ERRORS])
    omitted = len(ordered) - len(reported)
    omitted += max(0, len(raw) - _MAX_PLUGIN_ACTION_ERRORS_INSPECTED)
    return True, reported, omitted


def _read_supported_proposal_kinds(judge: Any) -> frozenset[str] | None:
    """The judge's optional ``supported_proposal_kinds`` capability
    (``plugins.PROPOSAL_SUPPORTED_KINDS_ATTR``), or ``None`` when absent,
    ``None``, empty, or in any way untrustworthy (a ``str``/``bytes``/mapping,
    a non-iterable, an iteration error, more than
    ``_MAX_SUPPORTED_PROPOSAL_KINDS`` entries, or any entry that is not a safe
    kind label). Inspects at most one more entry than the cap, so a runaway
    iterable is never drained. Never raises."""
    try:
        raw: Any = getattr(judge, PROPOSAL_SUPPORTED_KINDS_ATTR, None)
        if raw is None or isinstance(raw, str | bytes | bytearray | Mapping):
            return None
        kinds: set[str] = set()
        inspected = 0
        for item in itertools.islice(iter(raw), _MAX_SUPPORTED_PROPOSAL_KINDS + 1):
            inspected += 1
            label = _safe_proposal_kind_label(item)
            if label is None:
                return None
            kinds.add(label)
        if inspected == 0 or inspected > _MAX_SUPPORTED_PROPOSAL_KINDS:
            return None
        return frozenset(kinds)
    except Exception:
        return None


def _bound_proposal_error_message(message: str) -> str:
    """Final scrub + truncation of a caller-facing proposal error string."""
    return _truncate_proposal_string(
        _scrub_proposal_error_string(message), _MAX_PROPOSAL_ERROR_DETAIL_LENGTH
    )


def _invalid_proposal_action_error(
    kind: Any, field_errors: tuple[tuple[str, str], ...], omitted: int
) -> InvalidProposalActionError:
    label = _safe_proposal_kind_label(kind)
    message = f"invalid {label} action" if label else "invalid proposal action"
    if field_errors:
        message += ": " + "; ".join(f"{path}: {code}" for path, code in field_errors)
    if omitted:
        message += f" (+{omitted} more)"
    return InvalidProposalActionError(
        _bound_proposal_error_message(message), field_errors=field_errors, omitted=omitted
    )


def _classify_value_error_to_proposal_error(judge: Any, kind: Any, exc: ValueError) -> ValueError:
    """Map a ``ValueError`` raised by ``judge.classify()`` to the caller-facing
    422 error (TECH-7711). Never uses ``str(exc)`` or the exception class.

    1. The exception carries ``proposal_action_errors`` -> the kind is
       supported but the ``action`` is malformed:
       ``InvalidProposalActionError`` with sanitized field reasons.
    2. A bare ``ValueError`` and the judge declares ``kind`` supported (via the
       optional ``supported_proposal_kinds``) -> the same error type with no
       field reasons (the plugin did not say which fields).
    3. Otherwise -> a plain ``ValueError`` "unsupported proposal kind" naming
       the (safe) kind and, if the judge declared them, the supported kinds.
    """
    signalled, field_errors, omitted = _sanitize_plugin_action_errors(exc)
    if signalled:
        return _invalid_proposal_action_error(kind, field_errors, omitted)
    supported = _read_supported_proposal_kinds(judge)
    label = _safe_proposal_kind_label(kind)
    if supported is not None and label is not None and label in supported:
        return _invalid_proposal_action_error(kind, (), 0)
    message = f"unsupported proposal kind: {label!r}" if label else "unsupported proposal kind"
    if supported is not None:
        message += "; supported kinds: " + ", ".join(sorted(supported))
    return ValueError(_bound_proposal_error_message(message))


def _classify_proposal(judge: ProposalJudge, kind: str, action: dict[str, Any]) -> str:
    """Call the injected ``plugins.ProposalJudge.classify()`` defensively
    and return its ``priority`` -- NEVER a caller-supplied value
    (TECH-5872).

    ``classify()`` is contractually synchronous, side-effect-free, and
    allowed exactly one exception type: ``ValueError``, for an unsupported
    ``kind`` or (TECH-7711) a malformed ``action`` on a supported kind --
    wrapped into a board-controlled message by
    ``_classify_value_error_to_proposal_error`` and mapped to 422 by both
    ``main.py`` and ``providers.proposals`` (preserving the original
    exception as ``__cause__`` for logging). Any OTHER exception is a plugin bug,
    not a caller-input problem -- but this runs before
    ``_dedup_or_insert_proposal``, so there is no hold yet to fail closed
    onto; it is converted into the same ``ValueError`` -> 422 path instead
    of propagating as an unhandled 500 (Argus hardening: widen fail-closed
    coverage to every plugin call, not just ``judge()``).

    A returned ``priority`` outside ``models.PROPOSAL_HOLD_LEVELS`` is a
    contract violation too (it would otherwise hit
    ``ck_proposal_holds_priority`` as an unhandled 500 at insert time) --
    logged and rejected via the same ``ValueError`` -> 422 path, rather than
    silently proceeding or crashing at insert time.
    """
    try:
        classification: Any = judge.classify(kind, action)
    except ValueError as exc:
        raise _classify_value_error_to_proposal_error(judge, kind, exc) from exc
    except Exception as exc:
        logger.warning(
            "proposal judge classify() raised for kind=%r: %s",
            kind,
            type(exc).__name__,
            exc_info=True,
        )
        raise ValueError(f"proposal classification failed for kind {kind!r}") from exc

    try:
        priority = getattr(classification, "priority", None)
        # The isinstance check MUST run before the membership test below: a
        # non-str priority that happens to compare equal to one of the
        # PROPOSAL_HOLD_LEVELS strings (e.g. via a pathological __eq__) would
        # otherwise pass `in` and be forwarded downstream as a non-str value --
        # cast() has no runtime effect and does not guard against this.
        if not isinstance(priority, str):
            raise ValueError(f"priority is not a str: {priority!r}")
        if priority not in PROPOSAL_HOLD_LEVELS:
            raise ValueError(f"priority {priority!r} is not one of {sorted(PROPOSAL_HOLD_LEVELS)}")
    except Exception as exc:
        logger.warning(
            "proposal judge classify() returned an unusable result (%r) for kind=%r; "
            "validating priority raised %s: %s; rejecting submission",
            classification,
            kind,
            type(exc).__name__,
            exc,
            exc_info=True,
        )
        raise ValueError(
            f"proposal judge returned invalid priority for kind {kind!r}; "
            f"must be one of {sorted(PROPOSAL_HOLD_LEVELS)}"
        ) from exc
    return priority


_MISSING: object = object()  # distinguishes "attribute absent" from a legitimate None

_FINGERPRINT_CONTRACT_VIOLATION_DETAIL = "unable to verify target status"
_ALLOWED_PROPOSAL_TARGET_ERROR_STATUS_CODES: frozenset[int] = frozenset({403, 404, 422, 500, 503})
_MAX_PROPOSAL_ERROR_DETAIL_LENGTH = 500
_MAX_PROPOSAL_ERROR_CODE_LENGTH = 64
_PROPOSAL_TRUNCATED_SUFFIX = "... [truncated]"

# URL query-string scrub: strips query strings from http(s) URLs and absolute paths
# (e.g. "https://api.linear.app/graphql?token=secret" -> "https://api.linear.app/graphql"),
# preserving the base URL/path and enclosing delimiters.
_URL_QUERY_STRING_RE = re.compile(r"((?:https?://|/)[^\s?#'\"<>()]+)\?[^\s'\"<>()]+")

# Credential KV scrub: matches KEY=VALUE tokens where KEY is a recognized credential/token name.
# Case-insensitive on the key name; bounded to word boundaries so legitimate prose
# containing '=' (e.g. 'status=open', 'priority=high', 'x = 5') is not mangled.
_CREDENTIAL_KV_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|secret[_-]?key|private[_-]?key|password|passwd|token|secret)"
    r"\s*=\s*(?:'[^']*'|\"[^\"]*\"|[^\s,;'\"()]+)(?:,\s*|;\s*)?"
)


def _scrub_proposal_error_string(text: str) -> str:
    """Scrub obviously-credential-shaped or URL-query-shaped content from
    caller-facing proposal error strings before truncation (Argus round 5
    suggestion 1).
    """
    scrubbed = _URL_QUERY_STRING_RE.sub(r"\1", text)
    scrubbed = _CREDENTIAL_KV_RE.sub("", scrubbed)
    return re.sub(r" +", " ", scrubbed).strip()


def _truncate_proposal_string(text: str, max_length: int) -> str:
    """Truncate ``text`` to at most ``max_length`` characters (except when
    ``max_length < len(_PROPOSAL_TRUNCATED_SUFFIX)`` (15), in which case
    the full suffix is returned), appending ``"... [truncated]"`` if
    truncated.

    Argus review round-9 suggestion: without the ``max(0, ...)`` clamp
    below, ``prefix_len`` would go negative for a ``max_length`` shorter
    than ``_PROPOSAL_TRUNCATED_SUFFIX`` itself (15 chars) -- a negative
    slice index returns most of ``text`` rather than a short prefix, so
    the result would silently balloon back up to roughly ``len(text)``.
    Every current caller passes 500 or 2000, both safely above 15, but
    clamp to 0 anyway so a future small-``max_length`` caller gets a
    bounded (at most ``len(_PROPOSAL_TRUNCATED_SUFFIX)``-character) result
    instead of that unbounded blowup.
    """
    if len(text) <= max_length:
        return text
    prefix_len = max(0, max_length - len(_PROPOSAL_TRUNCATED_SUFFIX))
    return text[:prefix_len] + _PROPOSAL_TRUNCATED_SUFFIX


class _ValidatedTargetError(NamedTuple):
    status_code: int
    error_code: str
    detail: str
    log_detail: str | None


def _is_well_formed_target_error(err: Any) -> _ValidatedTargetError | None:
    """Validate ``err`` as a well-formed target error with valid field types,
    an allowed status code, and bounded field lengths
    (TECH-5872/TECH-5877 seam defensive check).

    Returns a ``_ValidatedTargetError`` snapshot of the validated fields on
    success, or ``None`` if validation fails. Returning the snapshot prevents
    TOCTOU bugs where an untrusted object returns valid values on the first
    read and invalid values on a subsequent read.
    """
    status_code = getattr(err, "status_code", None)
    error_code = getattr(err, "error_code", None)
    detail = getattr(err, "detail", None)
    log_detail = getattr(err, "log_detail", None)  # absent == None: log-only, never caller-facing
    if (
        isinstance(status_code, int)
        and not isinstance(status_code, bool)
        and status_code in _ALLOWED_PROPOSAL_TARGET_ERROR_STATUS_CODES
        and isinstance(error_code, str)
        and bool(error_code)
        and len(error_code) <= _MAX_PROPOSAL_ERROR_CODE_LENGTH
        and isinstance(detail, str)
        and bool(detail)
        and (log_detail is None or isinstance(log_detail, str))
    ):
        return _ValidatedTargetError(
            status_code=status_code,
            error_code=error_code,
            detail=detail,
            log_detail=log_detail,
        )
    return None


async def _safe_fingerprint(judge: ProposalJudge, ctx: ProposalContext) -> ProposalFingerprint:
    """Call the injected ``plugins.ProposalJudge.fingerprint()`` defensively.

    ``fingerprint()`` is contractually never supposed to raise, and is
    contractually required to return one of ``FINGERPRINT_DIGEST`` (with a
    string ``digest``), ``FINGERPRINT_NO_TARGET``, or
    ``FINGERPRINT_UNAVAILABLE`` (with a well-formed ``ProposalTargetError``) --
    but this board cannot trust a duck-typed plugin to honor either promise.
    A raise, or a malformed result (including an invalid status, None, or a
    malformed error), is logged and normalized to ``FINGERPRINT_UNAVAILABLE``
    with a generic, caller-safe message -- fail closed rather than reach a
    500 or an inconsistent write. Callers treat the returned
    ``FINGERPRINT_UNAVAILABLE`` exactly like a plugin-reported one: raised
    as ``ProposalTargetUnavailableError`` at submit time, resolved to
    ``apply_failed`` at apply time.
    """
    try:
        result: Any = await judge.fingerprint(ctx)
        status = getattr(result, "status", None)
        digest = getattr(result, "digest", None)

        if isinstance(status, str):
            if status == FINGERPRINT_DIGEST and isinstance(digest, str):
                return ProposalFingerprint(status=FINGERPRINT_DIGEST, digest=digest)
            elif status == FINGERPRINT_NO_TARGET:
                return ProposalFingerprint(status=FINGERPRINT_NO_TARGET)
            elif status == FINGERPRINT_UNAVAILABLE:
                error = getattr(result, "error", None)
                validated_err = _is_well_formed_target_error(error)
                if validated_err is not None:
                    scrubbed = (
                        _scrub_proposal_error_string(validated_err.detail)
                        or _FINGERPRINT_CONTRACT_VIOLATION_DETAIL
                    )
                    return ProposalFingerprint(
                        status=FINGERPRINT_UNAVAILABLE,
                        error=ProposalTargetError(
                            status_code=validated_err.status_code,
                            error_code=validated_err.error_code,
                            detail=_truncate_proposal_string(
                                scrubbed, _MAX_PROPOSAL_ERROR_DETAIL_LENGTH
                            ),
                            log_detail=validated_err.log_detail,
                        ),
                    )
        logger.warning(
            "proposal judge fingerprint() returned a malformed result (%r) for "
            "kind=%r action_type=%r; treating as unavailable",
            result,
            ctx.kind,
            ctx.action_type,
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.warning(
            "proposal judge fingerprint() raised for kind=%r action_type=%r: %s",
            ctx.kind,
            ctx.action_type,
            type(exc).__name__,
            exc_info=True,
        )
    return ProposalFingerprint(
        status=FINGERPRINT_UNAVAILABLE,
        error=ProposalTargetError(
            status_code=500,
            error_code="server_configuration_error",
            detail=_FINGERPRINT_CONTRACT_VIOLATION_DETAIL,
            log_detail="proposal judge fingerprint() violated its contract; see WARNING log above",
        ),
    )


_PROPOSAL_JUDGE_DECIDED_BY = "system:judge"


def proposal_content_digest(
    kind: str, action: Any, rationale: str, *, content_sha256: str | None = None
) -> str:
    """Stable digest of what a person is shown for a proposal (TECH-11295):
    ``sha256:<hex>`` over the canonical JSON of the STORED ``kind``,
    ``action`` and ``rationale`` (never the elided read view). A string
    ``action.content`` (a document body) is represented by its own sha256 hex,
    as ``{"sha256": <hex>}``, so a list query can hash a row whose oversize
    content never leaves Postgres (``content_sha256`` carries that hash when
    ``action`` no longer holds the content). A pending proposal edited in
    place by a resubmission changes it, which is what lets ``decide-delegated``
    refuse a decision made on content the person did not see."""
    if (
        content_sha256 is None
        and isinstance(action, dict)
        and isinstance(action.get("content"), str)
    ):
        content_sha256 = hashlib.sha256(action["content"].encode("utf-8")).hexdigest()
    if content_sha256 is not None:
        action = {**(action or {}), "content": {"sha256": content_sha256}}
    canonical = json.dumps(
        {"kind": kind, "action": action, "rationale": rationale},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


_DEFAULT_ACTION: Final[object] = object()


def _proposal_dict(
    hold: Any,
    *,
    action_override: Any = _DEFAULT_ACTION,
    elided_action_fields: dict[str, Any] | None = None,
    display_name: str | None = None,
    content_digest: str | None = None,
) -> dict[str, Any]:
    action = hold.action if action_override is _DEFAULT_ACTION else action_override
    result: dict[str, Any] = {
        "proposal_id": str(hold.id),
        "kind": hold.kind,
        "proposed_by_bot_id": hold.proposed_by_bot_id,
        "action": action,
        "rationale": hold.rationale,
        "confidence": hold.confidence,
        "importance": hold.importance,
        "impact": hold.impact,
        "priority": hold.priority,
        "status": hold.status,
        "created_at": _iso(hold.created_at),
        "updated_at": _iso(hold.updated_at),
        # A list row whose ``content`` was elided cannot be hashed here: the
        # caller passes the digest it computed from the stored action.
        "content_digest": content_digest
        or proposal_content_digest(hold.kind, action, hold.rationale),
    }
    if display_name:
        result["proposed_by_display_name"] = display_name
    if elided_action_fields is not None:
        result["elided_action_fields"] = elided_action_fields
    if hold.decision_source is not None:
        result["decision_source"] = hold.decision_source
    if hold.decided_by_actor_id is not None:
        result["decided_by_actor_id"] = hold.decided_by_actor_id
    if hold.decided_at is not None:
        result["decided_at"] = _iso(hold.decided_at)
    if hold.decision_note is not None:
        result["decision_note"] = hold.decision_note
    if hold.decision_reason_code is not None:
        result["decision_reason_code"] = hold.decision_reason_code
    if hold.applied_at is not None:
        result["applied_at"] = _iso(hold.applied_at)
    if hold.apply_error is not None:
        result["apply_error"] = hold.apply_error
    if hold.apply_result is not None:
        result["apply_result"] = hold.apply_result
    if hold.sender_agent_id is not None:
        result["sender_agent_id"] = str(hold.sender_agent_id)
    if hold.cross_brain is not None:
        result["cross_brain"] = hold.cross_brain
        result["approvals"] = hold.approvals or []
    if getattr(hold, "labels", None) is not None:
        result["labels"] = hold.labels
    if getattr(hold, "external_ref", None) is not None:
        result["external_ref"] = hold.external_ref
    if getattr(hold, "external_refusal", None) is not None:
        result["external_refusal"] = hold.external_refusal
    return result


def _bot_facing_proposal_dict(
    hold: Any,
    *,
    action_override: Any = _DEFAULT_ACTION,
    elided_action_fields: dict[str, Any] | None = None,
    content_digest: str | None = None,
) -> dict[str, Any]:
    """``_proposal_dict(hold)``, redacted for a response going back to the
    SUBMITTING bot (TECH-6018, Argus review round-2 BLOCKING) -- omits
    ``decided_by_actor_id`` when ``decision_source == "human"``, so a
    human reviewer's own identity (an email-shaped Okta sub) is never
    disclosed to a bot merely for having proposed something.

    Every ``create_proposal`` return path is bot-facing (it's the direct
    response to that bot's own ``POST /proposals`` call) and can observe a
    hold a CONCURRENT human decide already claimed/decided out from under
    it (the dedup-into-``applying``-row and lost-claim-race branches) --
    those paths returned a bare ``_proposal_dict(hold)`` before this fix,
    which leaked exactly the identity ``get_proposal_for_bot`` was already
    redacting. Use this here AND there; never call ``_proposal_dict``
    directly from a bot-facing return path again.

    ``create_proposal``'s auto-judge happy path already has a
    ``dict[str, Any]`` from ``_apply_or_finalize_proposal_hold`` (a
    ``ProposalHold`` was re-fetched and discarded internally, so there's
    no hold object left to pass here) -- use ``_redact_bot_facing_dict``
    directly for that call site instead of duplicating the redaction rule
    inline (Argus review round-4 suggestion).
    """
    return _redact_bot_facing_dict(
        _proposal_dict(
            hold,
            action_override=action_override,
            elided_action_fields=elided_action_fields,
            content_digest=content_digest,
        ),
        decision_source=hold.decision_source,
    )


def _redact_bot_facing_dict(
    result: dict[str, Any], *, decision_source: str | None
) -> dict[str, Any]:
    """Shared redaction rule ``_bot_facing_proposal_dict`` applies to a
    ``ProposalHold`` -- factored out so a caller holding only the already-
    built dict (not the ORM object) can apply the SAME rule without a
    second, driftable copy of the ``if decision_source == "human": pop(...)``
    logic (Argus review round-4 suggestion, closing the dead-code inline
    guard this replaced at ``create_proposal``'s auto-judge happy path)."""
    if decision_source in ("human", "human_delegated", "external"):
        # Neither a human reviewer nor the external system's service identity
        # is disclosed to the submitting bot (TECH-9214: reviewers stay hidden).
        result.pop("decided_by_actor_id", None)
    cross = result.get("cross_brain")
    if cross is not None:
        # Owner identities (emails) never reach a bot: keep the target and
        # how far along the human approvals are.
        result["cross_brain"] = {
            "target_sub": cross["target_sub"],
            "target_display_name": cross.get("target_display_name"),
            "approvals_required": len(cross.get("required_owner_subs") or []),
            "approvals_received": len(result.get("approvals") or []),
        }
        result.pop("approvals", None)
    return result


def validate_hold_level(value: str, name: str) -> str:
    """Shared ``confidence``/``importance``/``impact`` membership check
    (Argus review S14) -- ``PROPOSAL_HOLD_LEVELS`` is the single source of
    truth, and this is the only place that checks membership in it. Used by
    both ``main.py``'s HTTP-layer pre-validation (``submit_proposal``) and
    this module's own defense-in-depth re-check in ``create_proposal``, so
    the two can never drift onto different accepted vocabularies."""
    if value not in PROPOSAL_HOLD_LEVELS:
        raise ValueError(f"{name} must be one of {PROPOSAL_HOLD_LEVELS!r}")
    return value


ALLOWED_PROPOSAL_LABEL_KEYS: frozenset[str] = frozenset({"lane", "source_type", "evidence_type"})
_PROPOSAL_LABEL_VALUE_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


def validate_proposal_labels(labels: Any) -> dict[str, str] | None:
    """Validate proposal routing/classification labels (TECH-8080 PR9).

    Schema:
      - Optional object / mapping
      - At most 3 keys total from the closed set:
        {"lane", "source_type", "evidence_type"}
      - String values only matching ^[a-z][a-z0-9_]{0,31}$ (1-32 chars, no nesting)
      - Unknown keys are rejected with ValueError (mapped to 422, not silently dropped)
      - Empty mapping or None normalizes to None (NULL in the DB; omitted from response)
    """
    if labels is None:
        return None
    if not isinstance(labels, dict):
        raise ValueError("labels must be an object")
    if not labels:
        return None
    if len(labels) > 3:
        raise ValueError("labels may contain at most 3 entries")
    for k, v in labels.items():
        if not isinstance(k, str) or k not in ALLOWED_PROPOSAL_LABEL_KEYS:
            raise ValueError(
                f"unknown label key: {k!r} (allowed keys: {sorted(ALLOWED_PROPOSAL_LABEL_KEYS)!r})"
            )
        if not isinstance(v, str):
            raise ValueError(f"label value for {k!r} must be a string")
        if not _PROPOSAL_LABEL_VALUE_RE.fullmatch(v):
            raise ValueError(
                f"label value for {k!r} is invalid: must match ^[a-z][a-z0-9_]{{0,31}}$ (got {v!r})"
            )
    return dict(labels)


MAX_PROPOSAL_STRING_FIELD_LENGTH = 4000
# `kind` is a category label (e.g. "linear_progress_update"), not free text
# -- a much lower cap than the general string-field cap above.
MAX_PROPOSAL_KIND_LENGTH = 200
# `action` is an arbitrary JSONB payload with no size/depth limit
# otherwise -- bound its serialized size, and separately cap the two
# sub-fields used as dedup keys (target_id/action_type) since an oversized
# value there would otherwise flow straight into the DB-level dedup index.
MAX_PROPOSAL_ACTION_BYTES = 16_384
MAX_DOCUMENT_PROPOSAL_ACTION_BYTES = 4 * 1024 * 1024  # 4 MiB (TECH-7720)
DOCUMENT_PROPOSAL_KINDS: frozenset[str] = frozenset(
    {"arcana_source_add", "arcana_source_revise", "site_account_add"}
)
# TECH-9214: a catalog candidate carries a full concept-market version (assessments,
# citations, fact-check rounds), well beyond the 16 KiB default but nowhere near a
# document's size. Its own cap, so the document limit stays document-only.
CATALOG_CANDIDATE_KIND = "catalog_candidate"
MAX_CATALOG_CANDIDATE_ACTION_BYTES = 256 * 1024
# BLU-18: one catalog match returned by a site agent (need and risk lines with
# offset citations, no quotes). Its own 64 KiB cap, well under a catalog candidate's.
SITE_CATALOG_MATCH_KIND = "site_catalog_match"
MAX_SITE_CATALOG_MATCH_ACTION_BYTES = 64 * 1024
# BLU-133: one site agent's applied brief for one site and one catalog opportunity (five
# site rows, typed facts and open questions, all with offset citations). The same 64 KiB cap
# as a site match: a realistic brief is a fraction of it, and the default 16 KiB is too small.
APPLIED_BRIEF_KIND = "applied_brief"
MAX_APPLIED_BRIEF_ACTION_BYTES = 64 * 1024
# Listing projection only (TECH-7720): document ``action.content`` larger than
# this many UTF-8 bytes is elided from list responses. Deliberately its own
# constant, not ``MAX_PROPOSAL_ACTION_BYTES`` -- that one is a submit-time
# validation limit for non-document kinds; the two just happen to be equal today.
DOCUMENT_PROPOSAL_CONTENT_ELISION_BYTES = 16_384


def max_proposal_action_bytes(kind: str | None) -> int:
    """Return maximum allowed serialized bytes for ``action`` given ``kind``.

    Document proposal kinds (``arcana_source_add``, ``arcana_source_revise``, and
    ``site_account_add``) are permitted up to 4 MiB to accommodate up to 1 MiB of UTF-8
    content with JSON Unicode escaping and associated action metadata (TECH-7720).
    ``catalog_candidate`` gets 256 KiB (TECH-9214), ``site_catalog_match``
    64 KiB (BLU-18) and ``applied_brief`` 64 KiB (BLU-133). All other proposal
    kinds retain the default 16 KiB limit.
    """
    if isinstance(kind, str) and kind in DOCUMENT_PROPOSAL_KINDS:
        return MAX_DOCUMENT_PROPOSAL_ACTION_BYTES
    if kind == CATALOG_CANDIDATE_KIND:
        return MAX_CATALOG_CANDIDATE_ACTION_BYTES
    if kind == SITE_CATALOG_MATCH_KIND:
        return MAX_SITE_CATALOG_MATCH_ACTION_BYTES
    if kind == APPLIED_BRIEF_KIND:
        return MAX_APPLIED_BRIEF_ACTION_BYTES
    return MAX_PROPOSAL_ACTION_BYTES


def proposal_action_serialized_bytes(action: Any) -> int:
    """Return the serialized byte count of ``action``.

    Uses standard ``json.dumps`` with default ``ensure_ascii=True``, producing
    an ASCII representation whose character length equals its byte size (TECH-7720).
    """
    return len(json.dumps(action))


def _proposal_projected_columns() -> tuple[
    ColumnElement[Any], ColumnElement[Any], ColumnElement[Any]
]:
    content_text = ProposalHold.action.op("->>")("content")
    is_arcana = ProposalHold.kind.in_(tuple(DOCUMENT_PROPOSAL_KINDS))
    is_string = func.jsonb_typeof(ProposalHold.action.op("->")("content")) == "string"
    octet_len = func.octet_length(content_text)
    char_len = func.char_length(content_text)

    cond = and_(is_arcana, is_string, octet_len > DOCUMENT_PROPOSAL_CONTENT_ELISION_BYTES)

    projected_action = case(
        (cond, ProposalHold.action.op("-")("content")),
        else_=ProposalHold.action,
    ).label("projected_action")
    elided_utf8_bytes = case((cond, octet_len), else_=None).label("elided_utf8_bytes")
    elided_chars = case((cond, char_len), else_=None).label("elided_chars")
    return projected_action, elided_utf8_bytes, elided_chars


def _proposal_elided_content_sha256() -> ColumnElement[Any]:
    """sha256 hex of ``action.content`` for exactly the rows
    ``_proposal_projected_columns`` elides (else NULL), so a list row's
    ``content_digest`` can be computed without the oversize ``content`` ever
    leaving Postgres. Same condition as the projection."""
    content_text = ProposalHold.action.op("->>")("content")
    cond = and_(
        ProposalHold.kind.in_(tuple(DOCUMENT_PROPOSAL_KINDS)),
        func.jsonb_typeof(ProposalHold.action.op("->")("content")) == "string",
        func.octet_length(content_text) > DOCUMENT_PROPOSAL_CONTENT_ELISION_BYTES,
    )
    digest = func.encode(func.sha256(func.convert_to(content_text, "UTF8")), "hex")
    return case((cond, digest), else_=None).label("content_sha256")


def _encode_proposal_cursor(kind: str, seq: int) -> str:
    """Encode log_seq keyset position into an opaque kind-bound base64 string (TECH-8080 PR10)."""
    payload = {"v": 2, "k": kind, "s": seq}
    return base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")


def _decode_proposal_cursor(cursor: object, *, expected_kind: str) -> int:
    """Decode-and-validate an opaque base64 keyset cursor defensively (TECH-8080 PR10).

    Raises ValueError("invalid cursor") on any malformed, truncated, non-base64,
    wrong-JSON, non-string, wrong-version, wrong-kind, or invalid payload.
    Never leaks internal error details.
    """
    if not isinstance(cursor, str) or not cursor.strip():
        raise ValueError("invalid cursor")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        raw_bytes = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("invalid cursor")
        if data.get("v") != 2:
            raise ValueError("invalid cursor")
        if data.get("k") != expected_kind:
            raise ValueError("invalid cursor")
        max_bigint = (1 << 63) - 1
        s = data.get("s")
        if s is None or isinstance(s, bool) or not isinstance(s, int) or s < 0 or s > max_bigint:
            raise ValueError("invalid cursor")
        return s
    except (
        ValueError,
        binascii.Error,
        UnicodeError,
        json.JSONDecodeError,
        TypeError,
        KeyError,
    ) as exc:
        raise ValueError("invalid cursor") from exc


async def _list_proposals_with_elision(
    session: AsyncSession,
    *,
    where_clause: ColumnElement[bool],
    order_clauses: tuple[ColumnElement[Any], ...],
    limit: int,
    to_dict: Callable[..., dict[str, Any]],
    cursor_kind: str | None = None,
    since: str | None = None,
    include_agent_display_name: bool = False,
) -> dict[str, Any]:
    """Shared body of the three proposal list queries (TECH-7720).

    ``limit`` is already clamped by the caller. An inner ID-only subquery
    applies the filter, order, and ``limit + 1`` (so ``has_more`` needs no
    second query); the outer query joins it back, re-applies the SAME order,
    and projects ``action`` through ``_proposal_projected_columns`` so oversize
    Arcana ``content`` never leaves Postgres. ``order_clauses`` must end in a
    unique tie-breaker (``ProposalHold.id`` or unique ``log_seq``) so rows
    page and ``has_more`` deterministically.
    """
    subq = (
        select(ProposalHold.id.label("id"))
        .where(where_clause)
        .order_by(*order_clauses)
        .limit(limit + 1)
        .subquery()
    )
    projected_action, elided_utf8_bytes, elided_chars = _proposal_projected_columns()
    select_items: list[Any] = [
        ProposalHold.id,
        ProposalHold.kind,
        ProposalHold.proposed_by_bot_id,
        ProposalHold.rationale,
        ProposalHold.confidence,
        ProposalHold.importance,
        ProposalHold.impact,
        ProposalHold.priority,
        ProposalHold.status,
        ProposalHold.created_at,
        ProposalHold.updated_at,
        ProposalHold.decision_source,
        ProposalHold.decided_by_actor_id,
        ProposalHold.decided_at,
        ProposalHold.decision_note,
        ProposalHold.decision_reason_code,
        ProposalHold.applied_at,
        ProposalHold.apply_error,
        ProposalHold.apply_result,
        ProposalHold.sender_agent_id,
        ProposalHold.cross_brain,
        ProposalHold.approvals,
        ProposalHold.labels,
        ProposalHold.external_ref,
        ProposalHold.external_refusal,
        ProposalHold.log_seq,
        projected_action,
        elided_utf8_bytes,
        elided_chars,
        _proposal_elided_content_sha256(),
    ]
    if include_agent_display_name:
        select_items.append(Agent.display_name.label("proposed_by_display_name"))

    stmt = select(*select_items).join(subq, ProposalHold.id == subq.c.id)
    if include_agent_display_name:
        # Prefer exact attribution FK ProposalHold.sender_agent_id (resolves
        # keyed agents whose Agent.sub is {base_sub}::{agent_key} rather than
        # proposed_by_bot_id). When sender_agent_id is NULL (unregistered bots
        # or legacy rows), fall back to matching Agent.sub against proposed_by_bot_id.
        # The mutually exclusive is_not(None) / is_(None) branches ensure a
        # single left join without double-matching or row fan-out.
        stmt = stmt.outerjoin(
            Agent,
            or_(
                and_(
                    ProposalHold.sender_agent_id.is_not(None),
                    Agent.id == ProposalHold.sender_agent_id,
                ),
                and_(
                    ProposalHold.sender_agent_id.is_(None),
                    Agent.sub == ProposalHold.proposed_by_bot_id,
                ),
            ),
        )
    stmt = stmt.order_by(*order_clauses)
    rows = (await session.execute(stmt)).all()
    has_more = len(rows) > limit
    returned_rows = rows[:limit]
    proposals = []
    for row in returned_rows:
        elided = (
            {"content": {"utf8_bytes": row.elided_utf8_bytes, "chars": row.elided_chars}}
            if row.elided_utf8_bytes is not None
            else None
        )
        kwargs: dict[str, Any] = {
            "action_override": row.projected_action,
            "elided_action_fields": elided,
        }
        if elided is not None:
            # ``content`` was elided: hash the stored action from its remainder
            # plus the sha256 Postgres computed over the elided content.
            kwargs["content_digest"] = proposal_content_digest(
                row.kind, row.projected_action, row.rationale, content_sha256=row.content_sha256
            )
        if include_agent_display_name:
            kwargs["display_name"] = row.proposed_by_display_name
        proposals.append(to_dict(row, **kwargs))

    if cursor_kind is None:
        return {"proposals": proposals, "has_more": has_more}

    if returned_rows:
        last_row = returned_rows[-1]
        next_cursor = _encode_proposal_cursor(cursor_kind, last_row.log_seq)
    elif since is not None:
        next_cursor = since
    else:
        next_cursor = None

    return {"proposals": proposals, "has_more": has_more, "next_cursor": next_cursor}


MAX_PROPOSAL_ACTION_FIELD_LENGTH = 500
# Shared cap for the free-text `reason`/`decision_note` fields on withdraw
# and decide -- both HTTP routes and the `proposals_withdraw` MCP tool.
MAX_DECISION_REASON_LENGTH = 2000


def resolve_proposal_owner_sub(token: Any) -> str | None:
    """Best-effort ``owner_sub`` extraction from a verified bot token's
    claims (TECH-5872) -- same "trust only a registry-backed verifier's
    claim shape" posture as ``providers.comms._string_claim``, duplicated
    here rather than imported since that helper is private to
    ``providers.comms`` and takes a FastMCP ``AccessToken`` from a
    different call site's variable naming, not because the logic differs.

    Lives in this module (not ``main.py``, where it originated) so both
    ``main.py``'s HTTP ``submit_proposal`` route AND
    ``providers.proposals``'s ``proposals_submit`` MCP tool (TECH-6018
    follow-up) can call the SAME function without either importing from
    the other -- ``main.py`` already imports ``providers.proposals`` to
    mount it, so the reverse import would be circular.
    """
    value = token.claims.get("owner_sub")
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        return None
    return value


def resolve_attribution_sub(bot_sub: str, agent_key: str | None) -> str | None:
    """Resolve the composed agent sub for proposal attribution, or None on failure (TECH-6668).

    When ``agent_key`` is omitted or empty, returns ``bot_sub`` as-is without
    invoking ``_compose_sub``. When ``agent_key`` is provided, attempts validation
    and composition, logging a warning (and returning ``None``) if either raises,
    ensuring malformed or collision-inducing inputs degrade to un-attributed rather
    than failing the proposal.
    """
    if not agent_key:
        return bot_sub
    from providers.comms import _compose_sub, _validate_agent_key

    try:
        clean_key = _validate_agent_key(agent_key)
        return _compose_sub(bot_sub, clean_key)
    except Exception as exc:
        logger.warning(
            "failed to compose attribution sub for bot_sub=%s agent_key=%s: %s",
            bot_sub,
            agent_key,
            exc,
        )
        return None


async def resolve_proposal_agent_and_owner(
    session: AsyncSession,
    *,
    bot_sub: str,
    agent_key: str | None,
    token_owner_sub: str | None,
) -> tuple[Agent | None, str | None]:
    """Resolve the attribution Agent (if any) and the effective owner_sub (TECH-6668).

    Performs the best-effort agent lookup for ``sender_agent_id`` attribution using
    the composed sub if ``agent_key`` is provided, or ``bot_sub`` if omitted.

    If ``token_owner_sub`` is None, resolves ``owner_sub`` from the matched agent.
    If the attribution lookup yielded no agent and ``lookup_sub != bot_sub`` (i.e.
    an ``agent_key`` was provided that did not match any registered row), falls
    back to looking up the uncomposed ``bot_sub`` to preserve pre-existing
    ``owner_sub`` resolution for registered base bots.
    """
    lookup_sub = resolve_attribution_sub(bot_sub, agent_key)
    agent = await get_agent_by_sub(session, lookup_sub) if lookup_sub is not None else None

    owner_sub = token_owner_sub
    if owner_sub is None:
        if agent is not None:
            owner_sub = agent.owner_sub
        elif lookup_sub != bot_sub:
            base_agent = await get_agent_by_sub(session, bot_sub)
            if base_agent is not None:
                owner_sub = base_agent.owner_sub

    return agent, owner_sub


def validate_proposal_string_field(
    name: str,
    value: Any,
    *,
    max_length: int = MAX_PROPOSAL_STRING_FIELD_LENGTH,
    required: bool = True,
) -> str:
    """Shared non-empty-string-with-a-length-cap check for proposal submission
    fields (``rationale``, ``kind``, ``action.target_id``/
    ``action.action_type``) -- same "one function, two callers" rationale
    as ``resolve_proposal_owner_sub`` above: both ``main.py``'s HTTP route
    and ``providers.proposals``'s MCP tool (TECH-6018 follow-up) validate
    these fields identically.

    ``required=False`` (used only by ``target_fingerprint``, which is
    DEPRECATED and ignored -- see ``create_proposal``'s docstring) permits
    an absent/``None``/empty ``value``, returning ``""`` in that case
    instead of raising -- a caller taking the deprecation notice at face
    value and simply omitting the field must not get a 422. A caller that
    DOES still send a value gets the same non-empty-string-with-a-
    length-cap check as before, for backward compat with existing
    callers."""
    if not required and (value is None or value == ""):
        return ""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} is required and must be a non-empty string")
    if len(value) > max_length:
        raise ValueError(f"{name} exceeds {max_length} characters")
    return value


def _proposal_dedup_where(
    *,
    kind: str,
    proposed_by_bot_id: str,
    target_id: str,
    action_type: str,
    cross_target_sub: str = "",
    dedup_field: str = "",
) -> tuple[Any, ...]:
    """Shared create-time dedup predicate (TECH-5872, Argus review B1 fix):
    ``(kind, proposed_by_bot_id, target_id, action_type)`` against any
    currently ``status IN ('pending', 'applying')`` row. Scoped to the
    SAME submitting bot deliberately -- a different bot targeting the
    same ``(kind, target_id, action_type)`` must get its own fresh row,
    never silently overwrite (and get auto-approved under) another bot's
    pending proposal. This predicate is shared between
    ``_dedup_or_insert_proposal``'s app-level SELECT (used both for the
    common case and to re-query after losing the B2 race below) and must
    use the SAME key/status set as the DB-level partial unique index
    backing it, ``idx_proposal_holds_pending_dedup`` (migration
    9a1c2d3e4f5b, predicate widened in e2f7a91c5b34, cross-brain in
    c7665a1b2d3e, dedup_field in a56cb01a3ebf) -- the two must never
    drift onto different keys/predicates, or they will fight each other.

    ``'applying'`` is included (Argus review round-3 B1) so a
    resubmission during the brief claimed-but-not-yet-terminal window
    (see ``_claim_proposal_hold_for_applying``) still finds the
    in-flight row instead of inserting a fresh duplicate -- a
    ``'pending'``-only predicate went blind for exactly that window.
    ``_dedup_or_insert_proposal`` does NOT mutate an ``'applying'`` match
    in place the way it does a ``'pending'`` one, though (see its own
    docstring): the row is actively being read/written by a concurrent
    apply-or-finalize in flight, and rewriting its ``action``/
    ``target_fingerprint`` out from under that would desync what
    actually got applied to Linear from what the row claims was
    submitted."""
    return (
        ProposalHold.kind == kind,
        ProposalHold.proposed_by_bot_id == proposed_by_bot_id,
        ProposalHold.status.in_(("pending", "applying")),
        ProposalHold.action["target_id"].astext == target_id,
        ProposalHold.action["action_type"].astext == action_type,
        # TECH-7665: same key as the COALESCE(...) term in the unique index
        # (migration c7665a1b2d3e); '' for every non-cross-brain hold.
        func.coalesce(ProposalHold.cross_brain["target_sub"].astext, "") == cross_target_sub,
        # TECH-8080 (PR3): field-aware proposal dedup; same key as the COALESCE(...)
        # term in the unique index (migration a56cb01a3ebf); '' for every hold without dedup_field.
        func.coalesce(ProposalHold.action["dedup_field"].astext, "") == dedup_field,
    )


def _apply_proposal_resubmission(
    hold: ProposalHold,
    *,
    action: dict[str, Any],
    rationale: str,
    confidence: str,
    importance: str,
    impact: str,
    priority: str,
    target_fingerprint: str,
    sender_agent_id: uuid.UUID | None = None,
    cross_brain: dict[str, Any] | None = None,
    labels: dict[str, str] | None = None,
) -> None:
    """Mutate an existing pending ``ProposalHold`` in place for a dedup
    match. Deliberately does NOT set ``hold.updated_at`` itself (Argus
    review S3) -- ``models._updated_at()``'s ORM-managed ``onupdate`` fires
    on this same flush/commit once any column changes, so a second,
    Python-clock write here would just race the DB's own ``now()`` for no
    benefit."""
    hold.action = action
    hold.rationale = rationale
    hold.confidence = confidence
    hold.importance = importance
    hold.impact = impact
    hold.priority = priority
    hold.target_fingerprint = target_fingerprint
    if sender_agent_id is not None:
        hold.sender_agent_id = sender_agent_id
    # TECH-7665: a changed payload invalidates any owner approvals already
    # recorded against the old one; a cross-brain hold starts its approvals over.
    hold.cross_brain = cross_brain
    hold.approvals = None
    hold.labels = labels


def _proposal_resubmission_snapshot(hold: ProposalHold) -> tuple[Any, ...]:
    """Snapshot of exactly the columns ``_apply_proposal_resubmission``
    (directly above) overwrites on a same-bot resubmission -- used to
    detect, via compare-and-swap in ``_claim_proposal_hold_for_applying``,
    whether a hold's payload changed between when a rule judged it and
    when that verdict is about to be applied. The two functions must
    enumerate the same field set; kept adjacent in the file so they
    don't drift out of sync.

    ``action`` is round-tripped through ``json.loads(json.dumps(...))``
    rather than ``copy.deepcopy``'d, because the two snapshots compared
    via CAS are not guaranteed to originate from the same kind of object:
    one side may be a plain in-memory dict (never refreshed from the DB),
    the other a value asyncpg decoded from a JSONB column. A raw
    ``deepcopy`` would preserve a difference between the two (e.g. a
    nested tuple vs. the list JSONB always decodes it as) that has
    nothing to do with an actual concurrent resubmission, causing a
    false-mismatch. Forcing both sides through the same JSON decode path
    normalizes that away.
    """
    return (
        json.loads(json.dumps(hold.action)),
        hold.rationale,
        hold.confidence,
        hold.importance,
        hold.impact,
        hold.priority,
        hold.target_fingerprint,
        json.loads(json.dumps(hold.labels)) if hold.labels is not None else None,
    )


# TECH-8951: kinds whose open (pending/applying) row is never edited in place by
# a same-bot resubmission. The owner approves exactly the payload they reviewed:
# an in-place edit after the reviewer opened the proposal would let the bot swap
# recipients or body under an approval click. An identical resubmission (a retry)
# returns the open row unchanged; a different one raises ProposalImmutableError
# (409) -- withdraw and resubmit for a new row. Decided rows are never dedup
# matches at all (``_proposal_dedup_where`` only matches pending/applying), so a
# resubmission after a decision always inserts a new row.
# ``catalog_candidate`` (TECH-9214) is immutable for the same reason: the reviewer
# decides on exactly the payload that was forwarded to the catalog.
# ``site_catalog_match`` (BLU-18) likewise: staff decide on exactly the match that
# Arcadia received. ``applied_brief`` (BLU-133) likewise: a person decides on exactly the
# brief Arcadia received. ``site_account_add`` is immutable so its payload cannot change
# while a reviewer has its approval page open. ``update_agent_profile`` likewise: the
# reviewer decides on exactly the description that was submitted.
IMMUTABLE_PROPOSAL_KINDS: frozenset[str] = frozenset(
    {
        "gmail_send",
        CATALOG_CANDIDATE_KIND,
        SITE_CATALOG_MATCH_KIND,
        APPLIED_BRIEF_KIND,
        "site_account_add",
        "update_agent_profile",
    }
)

# TECH-8951: kinds the board never auto-approves, whatever the judge plugin
# returns (the kill switch and daily caps are irrelevant to them). A
# ``gmail_send`` sends mail as the owner, so only the owner's own decide call
# can approve it. ``site_account_add`` writes into a site's shared account, so a
# person always decides it, even when a cross-brain auto rule would apply.
# Enforced in ``create_proposal`` on every submission, including an identical retry that
# re-runs the judge against the open row.
# ``catalog_candidate`` (TECH-9214) changes the opportunity catalog, so only its
# reviewers approve it, never a rules engine. ``site_catalog_match`` (BLU-18) is
# decided by Arcadia staff, so the same applies, and so does ``applied_brief`` (BLU-133).
HUMAN_APPROVAL_ONLY_PROPOSAL_KINDS: frozenset[str] = frozenset(
    {
        "gmail_send",
        CATALOG_CANDIDATE_KIND,
        SITE_CATALOG_MATCH_KIND,
        APPLIED_BRIEF_KIND,
        "site_account_add",
    }
)

# TECH-9214: kinds decided by an external reviewer system, not by the proposal
# owner on the decision page. The owner's decide call is refused and the kind is
# left out of the owner's pending queue; the external system reports its outcome
# through the board's admin resolve tool.
# ``site_catalog_match`` (BLU-18) is decided by Arcadia staff and resolved the same way, and
# so is ``applied_brief`` (BLU-133).
EXTERNALLY_RESOLVED_PROPOSAL_KINDS: frozenset[str] = frozenset(
    {CATALOG_CANDIDATE_KIND, SITE_CATALOG_MATCH_KIND, APPLIED_BRIEF_KIND}
)


def _check_immutable_resubmission(
    existing: ProposalHold,
    *,
    action: dict[str, Any],
    rationale: str,
    confidence: str,
    importance: str,
    impact: str,
    priority: str,
    target_fingerprint: str,
    labels: dict[str, str] | None,
) -> None:
    """Raise ``ProposalImmutableError`` unless the resubmission matches
    ``existing`` on every column ``_apply_proposal_resubmission`` would have
    overwritten. Compared through ``_proposal_resubmission_snapshot`` on a
    detached row so the field set cannot drift from that function's."""
    submitted = ProposalHold(
        action=action,
        rationale=rationale,
        confidence=confidence,
        importance=importance,
        impact=impact,
        priority=priority,
        target_fingerprint=target_fingerprint,
        labels=labels,
    )
    if _proposal_resubmission_snapshot(existing) != _proposal_resubmission_snapshot(submitted):
        raise ProposalImmutableError(str(existing.id), existing.status)


async def _dedup_or_insert_proposal(
    session: AsyncSession,
    *,
    kind: str,
    proposed_by_bot_id: str,
    owner_sub: str,
    action: dict[str, Any],
    rationale: str,
    confidence: str,
    importance: str,
    impact: str,
    target_id: str,
    action_type: str,
    dedup_field: str = "",
    priority: str,
    target_fingerprint: str,
    sender_agent_id: uuid.UUID | None = None,
    cross_brain: dict[str, Any] | None = None,
    labels: dict[str, str] | None = None,
) -> ProposalHold:
    """INSERT a new ``proposal_holds`` row, or UPDATE an existing pending
    dedup match in place (TECH-5872 B1/B2).

    The app-level SELECT below is the common case. ``idx_proposal_holds_
    pending_dedup`` (migration 9a1c2d3e4f5b) is the DB-level backstop for
    the race the SELECT-then-INSERT pattern can't close alone: two
    concurrent submissions for the same dedup key can both miss the SELECT
    and both attempt an INSERT. The loser's INSERT raises ``IntegrityError``
    on flush; this rolls back ONLY that failed INSERT attempt (not the
    caller's already-committed rate-limit attempt marker -- see
    ``create_proposal``) and re-queries to perform the UPDATE instead."""
    where = _proposal_dedup_where(
        kind=kind,
        proposed_by_bot_id=proposed_by_bot_id,
        target_id=target_id,
        action_type=action_type,
        cross_target_sub=cross_brain["target_sub"] if cross_brain else "",
        dedup_field=dedup_field,
    )
    stmt = (
        select(ProposalHold)
        .where(*where)
        .order_by(ProposalHold.created_at.asc(), ProposalHold.id.asc())
        .limit(1)
    )
    existing = (await session.execute(stmt)).scalars().first()
    if existing is not None:
        if kind in IMMUTABLE_PROPOSAL_KINDS:
            _check_immutable_resubmission(
                existing,
                action=action,
                rationale=rationale,
                confidence=confidence,
                importance=importance,
                impact=impact,
                priority=priority,
                target_fingerprint=target_fingerprint,
                labels=labels,
            )
            return existing
        # Argus review round-3 B1: an 'applying' match is mid-flight under
        # a concurrent _apply_or_finalize_proposal_hold -- mutating its
        # action/target_fingerprint here would desync what actually gets
        # (or already got) applied to Linear from what the row claims was
        # submitted. Return it AS-IS (still dedup-blocked from a fresh
        # INSERT, which is the property this predicate exists to
        # guarantee); the caller can resubmit again once it resolves to a
        # terminal status.
        if existing.status == "pending":
            _apply_proposal_resubmission(
                existing,
                action=action,
                rationale=rationale,
                confidence=confidence,
                importance=importance,
                impact=impact,
                priority=priority,
                target_fingerprint=target_fingerprint,
                sender_agent_id=sender_agent_id,
                cross_brain=cross_brain,
                labels=labels,
            )
        return existing

    hold = ProposalHold(
        kind=kind,
        proposed_by_bot_id=proposed_by_bot_id,
        owner_sub=owner_sub,
        action=action,
        rationale=rationale,
        confidence=confidence,
        importance=importance,
        impact=impact,
        priority=priority,
        status="pending",
        target_fingerprint=target_fingerprint,
        sender_agent_id=sender_agent_id,
        cross_brain=cross_brain,
        labels=labels,
    )
    session.add(hold)
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        if not _is_constraint_violation(exc, "idx_proposal_holds_pending_dedup"):
            raise
        race_stmt = (
            select(ProposalHold)
            .where(*where)
            .order_by(ProposalHold.created_at.asc(), ProposalHold.id.asc())
            .limit(1)
        )
        existing_after_race = (await session.execute(race_stmt)).scalars().first()
        if existing_after_race is None:
            # Vanishingly unlikely (the race winner's row was deleted again
            # before this re-read) -- nothing sane to update; surface the
            # original DB error rather than silently proceeding.
            raise
        if kind in IMMUTABLE_PROPOSAL_KINDS:
            _check_immutable_resubmission(
                existing_after_race,
                action=action,
                rationale=rationale,
                confidence=confidence,
                importance=importance,
                impact=impact,
                priority=priority,
                target_fingerprint=target_fingerprint,
                labels=labels,
            )
            return existing_after_race
        # Argus review round-3 B1: same "don't mutate an in-flight
        # 'applying' row" guard as the common-case SELECT above.
        if existing_after_race.status == "pending":
            _apply_proposal_resubmission(
                existing_after_race,
                action=action,
                rationale=rationale,
                confidence=confidence,
                importance=importance,
                impact=impact,
                priority=priority,
                target_fingerprint=target_fingerprint,
                sender_agent_id=sender_agent_id,
                cross_brain=cross_brain,
                labels=labels,
            )
        return existing_after_race
    return hold


# --- TECH-7665: cross-brain proposals -----------------------------------------
# A proposal of one of these kinds may name ANOTHER agent's brain in
# ``action["target"]`` (a board agent id or board sub). Open proposing: there is
# no relationship check; the target only has to exist and be active. For
# ``arcana_source_add``, an operator-allowlisted judge rule may stand in for the
# relevant owners' approvals; ``site_account_add`` always requires human approval.
CROSS_BRAIN_KINDS = frozenset({"arcana_source_add", "site_account_add"})
CROSS_BRAIN_ENABLED_ENV_VAR = "CROSS_BRAIN_PROPOSALS_ENABLED"
CROSS_BRAIN_MAX_PENDING_PER_SUBMITTER_ENV_VAR = "CROSS_BRAIN_MAX_PENDING_PER_SUBMITTER"
CROSS_BRAIN_MAX_PENDING_PER_TARGET_ENV_VAR = "CROSS_BRAIN_MAX_PENDING_PER_TARGET"
# Rule names (``ProposalVerdict.rule``) whose auto-approval may stand in for the owners' approvals
# on a cross-brain proposal. Comma-separated, default empty: unset, it is always a human decision.
CROSS_BRAIN_AUTO_RULES_ENV_VAR = "CROSS_BRAIN_AUTO_APPROVE_RULES"
_CROSS_BRAIN_DEFAULT_MAX_PENDING_PER_SUBMITTER = 5
_CROSS_BRAIN_DEFAULT_MAX_PENDING_PER_TARGET = 20
_CROSS_BRAIN_MAX_TARGET_REF_LENGTH = 256


def cross_brain_enabled() -> bool:
    """Kill switch (default OFF): read live so an operator can flip it with a restart."""
    return os.environ.get(CROSS_BRAIN_ENABLED_ENV_VAR, "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def cross_brain_auto_rules() -> frozenset[str]:
    """Read live, like the kill switch, so removing a name takes effect on the next call."""
    raw = os.environ.get(CROSS_BRAIN_AUTO_RULES_ENV_VAR, "")
    return frozenset(name.strip() for name in raw.split(",") if name.strip())


def _env_positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return value if value > 0 else default


async def _resolve_cross_brain_target(
    session: AsyncSession,
    *,
    kind: str,
    action: dict[str, Any],
    proposed_by_bot_id: str,
    owner_sub: str,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Return ``(cross_brain, action)`` for ``create_proposal``.

    ``cross_brain`` is ``None`` for an own-brain proposal (no ``target``, or a
    ``target`` that resolves to the submitter itself, which is stripped), and the
    action is returned untouched in every non-cross-brain case. In every
    ``target``-bearing case the returned action has ``target`` removed (the
    strict action models forbid it); a real cross-brain target is carried on
    ``cross_brain`` as the canonical board sub instead.

    With the kill switch off, a ``target`` on a cross-brain kind is refused with
    the same ``unsupported proposal kind`` message the strict action models gave
    before this feature existed. An unknown or inactive target is an opaque
    ``target_not_found`` -- the same answer whether it never existed or is
    suspended, so a caller cannot probe the directory.
    """
    if kind not in CROSS_BRAIN_KINDS or "target" not in action:
        return None, action
    if not cross_brain_enabled():
        raise ValueError(f"unsupported proposal kind: {kind!r}")
    ref = action["target"]
    if not isinstance(ref, str) or not ref.strip() or len(ref) > _CROSS_BRAIN_MAX_TARGET_REF_LENGTH:
        raise ValueError("action.target must be a non-empty string (a board agent id or sub)")
    ref = ref.strip()
    try:
        by_id = uuid.UUID(ref)
    except ValueError:
        by_id = None
    clause = Agent.id == by_id if by_id is not None else Agent.sub == ref
    target = (
        await session.execute(select(Agent).where(clause, Agent.status == "active"))
    ).scalar_one_or_none()
    if target is None:
        raise ProposalTargetUnavailableError(
            status_code=404, error_code="target_not_found", detail="target not found"
        )
    if target.sub == proposed_by_bot_id:
        # Naming yourself is just an own-brain proposal.
        return None, {k: v for k, v in action.items() if k != "target"}

    # TECH-7721: evidence is read from the writing brain, so the applier refuses a
    # cross-brain proposal that carries citations. Refuse it here instead of after a
    # human has approved it.
    if action.get("citations"):
        raise _invalid_proposal_action_error(kind, (("citations", "unsupported"),), 0)

    pending = ProposalHold.status.in_(("pending", "applying"))
    per_submitter = (
        await session.execute(
            select(func.count())
            .select_from(ProposalHold)
            .where(
                pending,
                ProposalHold.proposed_by_bot_id == proposed_by_bot_id,
                ProposalHold.cross_brain.is_not(None),
            )
        )
    ).scalar_one()
    per_target = (
        await session.execute(
            select(func.count())
            .select_from(ProposalHold)
            .where(pending, ProposalHold.cross_brain["target_sub"].astext == target.sub)
        )
    ).scalar_one()
    if per_submitter >= _env_positive_int(
        CROSS_BRAIN_MAX_PENDING_PER_SUBMITTER_ENV_VAR,
        _CROSS_BRAIN_DEFAULT_MAX_PENDING_PER_SUBMITTER,
    ) or per_target >= _env_positive_int(
        CROSS_BRAIN_MAX_PENDING_PER_TARGET_ENV_VAR, _CROSS_BRAIN_DEFAULT_MAX_PENDING_PER_TARGET
    ):
        raise RateLimitExceededError(
            "too many pending cross-brain proposals; wait for the owners to decide",
            reason="cross_brain_pending_cap",
        )

    required = list(dict.fromkeys([target.owner_sub, owner_sub]))
    cross_brain = {
        "target_sub": target.sub,
        "target_agent_id": str(target.id),
        "target_display_name": target.display_name,
        "target_owner_sub": target.owner_sub,
        "target_owner_email": target.owner_email,
        "required_owner_subs": required,
    }
    # The target lives on the hold (``cross_brain``), not in ``action``: the
    # strict per-kind action models forbid undeclared fields.
    return cross_brain, {k: v for k, v in action.items() if k != "target"}


def _cross_brain_required_owners(hold: ProposalHold) -> list[str]:
    cross = hold.cross_brain
    if cross is None:
        return [hold.owner_sub]
    return list(cross.get("required_owner_subs") or [hold.owner_sub])


async def create_proposal(
    session: AsyncSession,
    *,
    kind: str,
    proposed_by_bot_id: str,
    owner_sub: str,
    action: dict[str, Any],
    rationale: str,
    confidence: str,
    importance: str,
    impact: str,
    judge: ProposalJudge,
    target_fingerprint: str,
    sender_agent_id: uuid.UUID | None = None,
    labels: dict[str, str] | None = None,
) -> dict[str, Any]:
    """``POST /proposals`` (main.py, non-MCP, bot-submission-gated).

    ``judge`` is the caller-injected ``plugins.ProposalJudge`` (resolved by
    the caller via ``plugins.get_proposal_judge()``, same injection style
    ``post_message``'s ``risk_scorer``/``auto_approver``/``notifier``/
    ``docs_verifier`` already use) that owns every RH-specific (or
    deployment-specific) piece of this pipeline: admission + priority
    (``classify``), the target's current-state digest (``fingerprint``),
    the auto-approval verdict (``judge``), and the external write
    (``apply``). This board owns only the generic bus mechanics around it --
    dedup, rate-limiting, the claim/apply state machine, staleness
    comparison, and audit.

    ``target_fingerprint`` (the parameter) is DEPRECATED and ignored (bug
    fix): it used to be trusted verbatim from the caller, but it's an
    opaque, caller-supplied string that can never equal the digest the
    judge's ``fingerprint()`` later compares it against at apply time --
    every proposal was landing in ``"stale"`` deterministically, not from
    an actual race. The value actually stored is instead computed HERE,
    server-side, by calling ``judge.fingerprint()`` (via the defensive
    ``_safe_fingerprint`` wrapper), the exact same call
    ``_apply_or_finalize_proposal_hold`` makes again at apply time, so the
    stored value and the value compared against it come from the exact
    same function. A ``FINGERPRINT_UNAVAILABLE`` result raises
    ``ProposalTargetUnavailableError`` (carrying the judge's already-
    sanitized ``status_code``/``error_code``/``detail``) -- a proposal
    against a target we can't even fetch is never created as if it were
    valid. Kept as an accepted parameter only for backward compatibility
    with existing callers.

    A ``FINGERPRINT_NO_TARGET`` result (e.g. an ``open_ticket``-style
    action whose ``target_id`` is a PR URL, not a pre-existing ticket)
    skips storing a real digest entirely and stores the fixed
    ``_NO_PRE_EXISTING_TARGET_FINGERPRINT`` sentinel instead -- see
    ``_extract_proposal_target``'s docstring.

    This fingerprint fetch runs BEFORE the TECH-5875 per-bot rate-limit
    attempt marker is committed (Argus review: rate-limit slot burned on
    an unrelated target-side failure) -- it is itself an external I/O call
    that can fail for reasons that have nothing to do with the
    submitting bot's actual submission rate (the target system down, a bad
    ``target_id``); charging it against the bot's rate-limit budget for
    a proposal that was never even created would let a string of
    target-side failures alone exhaust that budget. ``classify()`` runs
    even earlier, before that too, for the same reason (Argus review S7)
    -- a bad ``kind`` shouldn't burn a slot either.

    Enforces the TECH-5875 per-bot rate limit (recording this attempt in
    ``audit_log`` and committing immediately -- see
    ``_deny_rate_limited_proposals``'s docstring for why this must survive
    a later rollback-and-retry), then delegates to
    ``_dedup_or_insert_proposal``, which either UPDATEs an existing
    ``status='pending'`` row matching ``(kind, proposed_by_bot_id,
    target_id, action_type)`` in place (TECH-5872 create-time dedup --
    ``target_id``/``action_type`` derived from ``action`` via
    ``_extract_proposal_target``; scoped to the submitting bot, Argus
    review B1) or INSERTs a new one. ``priority`` is always server-derived
    (``judge.classify()``, via the defensive ``_classify_proposal``
    wrapper) -- a caller-supplied value in ``action`` or elsewhere is never
    trusted or persisted as ``priority``.

    Immediately after the row is inserted/updated, this function commits
    it -- releasing the DB connection, same commit-before-external-I/O
    pattern as ``_apply_or_finalize_proposal_hold``, see that function's
    docstring -- WITHOUT refreshing it (bug fix: a pool connection must
    not be held across the upcoming judge call, and a refresh here would
    require checking one back out just to hand it right back). It then
    snapshots the still-unrefreshed in-memory row (``_proposal_resubmission_
    snapshot``) and ``await``s ``judge.judge(ctx)`` exactly once, with no
    DB connection held for the duration. Only after that call (and, on an
    "approved" verdict, the apply path it triggers) has returned does this
    function refresh the row once, so later reads of DB-server-populated
    columns (notably ``updated_at``) see current values. Any exception
    ``judge.judge()`` itself raises (a future lane's real I/O failing, or a
    plugin bug) is caught and treated as ``"pending"`` -- fail closed,
    never mistaken for an "approved" verdict, and never left to crash this
    function with the hold in a bad state. A verdict is only applied if the
    payload is unchanged at claim time; abandoning a stale verdict when a
    concurrent resubmission has superseded it is safe because that
    resubmitting call independently judges and drives the new payload.

    A verdict of ``approved=True`` is never itself persisted as a hold
    status (Argus review B1): a hold left sitting at rest with
    ``status="approved"`` would be invisible to ``list_pending_proposal_holds``
    (``status='pending'`` only) AND unreachable via ``decide_proposal``
    (which treats any non-``"pending"`` status as already-decided) --
    permanently stranded, never applied. Instead, the row is committed as
    ``pending`` first (see above), then ``_apply_or_finalize_proposal_hold``
    -- the same helper ``decide_proposal``'s human-approve path uses --
    resolves it synchronously to ``"applied"``/``"apply_failed"``/``"stale"``
    before this function returns. Note: a SAME-bot resubmission that adds
    a valid citation to an already-pending row is expected to auto-apply
    on this pass -- a bot progressively refining its own proposal, not a
    new escalation path (see ``tests/test_proposal_service.py::
    TestJudgeIntegration::test_resubmit_with_citation_auto_approves_
    pending_row``).
    """
    validate_hold_level(confidence, "confidence")
    validate_hold_level(importance, "importance")
    validate_hold_level(impact, "impact")
    validated_labels = validate_proposal_labels(labels)
    # Argus review S3: pure validation must happen BEFORE the rate-limit
    # attempt marker is audited + committed below -- otherwise a malformed
    # (but authenticated) request that fails here still burns a rate-limit
    # slot before ever reaching a 422.
    cross_brain, action = await _resolve_cross_brain_target(
        session,
        kind=kind,
        action=action,
        proposed_by_bot_id=proposed_by_bot_id,
        owner_sub=owner_sub,
    )
    target_id, action_type = _extract_proposal_target(action)
    dedup_field = _extract_proposal_dedup_field(action)
    priority = _classify_proposal(judge, kind, action)

    # Bug fix: server-compute target_fingerprint here instead of trusting
    # the caller-supplied parameter of the same name (see this function's
    # docstring) -- calls the SAME judge.fingerprint()
    # (_apply_or_finalize_proposal_hold re-calls it at apply time), so a
    # genuine target change between submission and apply/decide is the
    # only thing that can ever make the two disagree. A
    # FINGERPRINT_UNAVAILABLE result raises ProposalTargetUnavailableError
    # below -- a proposal against a target we can't even fetch is never
    # created as if it were valid.
    #
    # Argus review: this fetch runs BEFORE the rate-limit attempt marker
    # below is audited + committed -- same "don't burn a rate-limit slot
    # on a proposal that was never created" reasoning as the pure-
    # validation ordering above, extended to this external I/O call: a
    # target-side failure here (the target system down, a bad target_id)
    # has nothing to do with the submitting bot's actual submission rate,
    # so it must not consume that bot's rate-limit budget either.
    submit_ctx = ProposalContext(
        kind=kind,
        action=action,
        target_id=target_id,
        action_type=action_type,
        rationale=rationale,
        proposed_by_bot_id=proposed_by_bot_id,
        owner_sub=owner_sub,
        hold_id=None,
        cross_brain_target_sub=cross_brain["target_sub"] if cross_brain else None,
    )
    fingerprint_result = await _safe_fingerprint(judge, submit_ctx)
    if fingerprint_result.status == FINGERPRINT_NO_TARGET:
        target_fingerprint = _NO_PRE_EXISTING_TARGET_FINGERPRINT
    elif fingerprint_result.status == FINGERPRINT_DIGEST:
        assert fingerprint_result.digest is not None  # guaranteed by _safe_fingerprint
        target_fingerprint = fingerprint_result.digest
    else:
        assert fingerprint_result.error is not None  # guaranteed by _safe_fingerprint
        error = fingerprint_result.error
        logger.warning(
            "proposal target unavailable for kind=%r action_type=%r target_id=%r: %s",
            kind,
            action_type,
            target_id,
            error.log_detail or error.detail,
        )
        raise ProposalTargetUnavailableError(
            status_code=error.status_code, error_code=error.error_code, detail=error.detail
        )

    await _deny_rate_limited_proposals(session, proposed_by_bot_id=proposed_by_bot_id)
    _audit(session, actor_sub=proposed_by_bot_id, action=_PROPOSAL_SUBMISSION_ATTEMPT_ACTION)
    await session.commit()

    hold = await _dedup_or_insert_proposal(
        session,
        kind=kind,
        proposed_by_bot_id=proposed_by_bot_id,
        owner_sub=owner_sub,
        action=action,
        rationale=rationale,
        confidence=confidence,
        importance=importance,
        impact=impact,
        target_id=target_id,
        action_type=action_type,
        dedup_field=dedup_field,
        priority=priority,
        target_fingerprint=target_fingerprint,
        sender_agent_id=sender_agent_id,
        cross_brain=cross_brain,
        labels=validated_labels,
    )

    # Commit the pending row and release this session's DB connection
    # BEFORE invoking the rule below (same commit-before-external-I/O
    # pattern as _apply_or_finalize_proposal_hold, see that function's
    # docstring) -- rules are `async def` precisely so a future lane can
    # perform a real ~10s external call here; holding the connection open
    # across that call would pin one of db.py's pool slots for the
    # duration. Deliberately NOT followed by a `session.refresh(hold)`
    # here (bug fix): a refresh is itself a round-trip that would have to
    # check a connection back out of the pool, so doing it right before
    # handing control to the rule call below would defeat the entire
    # point of committing first -- one of db.py's pool slots would sit
    # pinned across the rule's ~10s+ external I/O regardless. The single
    # refresh this function needs happens once, after the rule (and the
    # apply path it may trigger) has returned -- see the `session.refresh
    # (hold)` call further below, right before `auto_approved` is computed.
    await session.commit()

    # Snapshot the exact payload the rule below is about to judge, so
    # _claim_proposal_hold_for_applying can detect (and abandon rather
    # than misapply) a verdict computed against a payload a concurrent
    # resubmission has since superseded. Taken from `hold` as it stands
    # in memory immediately post-commit (no refresh -- see above);
    # comparability against the later `FOR UPDATE` re-fetch inside
    # `_claim_proposal_hold_for_applying` is guaranteed not by refresh
    # ordering but by the JSON round-trip `_proposal_resubmission_
    # snapshot` itself applies to `action` on both sides of that CAS
    # comparison.
    judged_payload = _proposal_resubmission_snapshot(hold)

    judge_ctx = ProposalContext(
        kind=kind,
        action=hold.action,
        target_id=target_id,
        action_type=action_type,
        rationale=hold.rationale,
        proposed_by_bot_id=proposed_by_bot_id,
        owner_sub=owner_sub,
        hold_id=hold.id,
        cross_brain_target_sub=(hold.cross_brain or {}).get("target_sub"),
    )
    is_judge_error = False
    decision_note: str | None = None
    verdict_rule: Any = None
    try:
        verdict: Any = await judge.judge(judge_ctx)
        approved = getattr(verdict, "approved", _MISSING)
        note = getattr(verdict, "decision_note", _MISSING)
        verdict_rule = getattr(verdict, "rule", None)

        if approved is _MISSING or note is _MISSING:
            logger.warning(
                "proposal judge for (kind=%r, action_type=%r) returned an unusable verdict "
                "(%r) for hold %s",
                kind,
                action_type,
                verdict,
                hold.id,
            )
            verdict_type = type(verdict).__name__
            judged_status, decision_note = (
                "pending",
                f"judge error: verdict missing approved/decision_note, got {verdict_type}",
            )
            is_judge_error = True
        elif not isinstance(approved, bool):
            # Fix 2: approved must be an actual boolean, never plain truthiness.
            # In Python, strings like "false" or numbers like 1 are truthy;
            # treating them as approved would trigger an unauthorized external write.
            logger.warning(
                "proposal judge for (kind=%r, action_type=%r) returned non-bool approved "
                "(%r) for hold %s",
                kind,
                action_type,
                approved,
                hold.id,
            )
            app_type = type(approved).__name__
            judged_status, decision_note = (
                "pending",
                f"judge error: ProposalVerdict.approved must be a bool, got {app_type}",
            )
            is_judge_error = True
        elif note is not None and not isinstance(note, str):
            logger.warning(
                "proposal judge for (kind=%r, action_type=%r) returned non-str decision_note "
                "(%r) for hold %s",
                kind,
                action_type,
                note,
                hold.id,
            )
            note_type = type(note).__name__
            judged_status, decision_note = (
                "pending",
                f"judge error: ProposalVerdict.decision_note must be None or str, got {note_type}",
            )
            is_judge_error = True
        else:
            judged_status = "approved" if approved else "pending"
            decision_note = (
                _truncate_proposal_string(note, MAX_DECISION_REASON_LENGTH)
                if note is not None
                else None
            )
    except asyncio.CancelledError:
        # BaseException, not Exception -- already excluded from the guard
        # below under Python's actual exception hierarchy, but re-raised
        # explicitly (same convention as `_fire_approval_notifier`'s own
        # defensive catch) so this stays correct even if the `except
        # Exception` below is ever accidentally broadened to `except
        # BaseException`. A bare re-raise is correct here (unlike
        # `_apply_or_finalize_proposal_hold`): a cancellation mid-apply
        # strands a row at a non-terminal "applying" status, whereas the
        # row here remains at "pending" -- already a legitimate,
        # decidable, resubmittable resting state with no stranding risk.
        raise
    except Exception as exc:
        # Fail closed: any exception from judge.judge() (a future lane's
        # real I/O -- a transport failure, timeout, etc. -- or a plugin
        # bug) must never be mistaken for an "approved" verdict, and must
        # never crash this function outright with the hold left in a bad
        # state. Same `except Exception` + `logger.warning(...,
        # exc_info=True)` shape as `_fire_approval_notifier`'s own
        # defensive catch.
        logger.warning(
            "proposal judge for (kind=%r, action_type=%r) raised for hold %s: %s",
            kind,
            action_type,
            hold.id,
            type(exc).__name__,
            exc_info=True,
        )
        judged_status, decision_note = "pending", f"judge error: {type(exc).__name__}"
        is_judge_error = True

    if is_judge_error:
        # Bug fix: unlike a legitimately-pending judge verdict (always
        # decision_note=None by convention -- see e.g.
        # EscalateAllProposalJudge.judge), THIS decision_note describes a
        # real failure -- but nothing below persists it, so this row would
        # otherwise fall through the `if not auto_approved` branch just
        # below as an ordinary-looking status="pending" row,
        # indistinguishable from a legitimately-held proposal. Write it
        # onto the row now: decision_note is NOT part of
        # `ck_proposal_holds_decision_consistency` (unlike decided_at/
        # decided_by_actor_id/decision_source), so it can be set
        # independent of status -- making this failure visible via
        # `proposals_get`/the API-facing dict for an operator to find.
        hold.decision_note = decision_note
        await session.commit()
    # The single refresh for this function -- deliberately placed here,
    # AFTER the judge call has returned (whichever branch above ran) and
    # its own commit (if any) has landed, rather than before it, so no DB
    # pool connection is held across the judge's external I/O (see the
    # comment above `judged_payload`'s assignment). It exists because
    # SQLAlchemy leaves `updated_at` unloaded after an ORM UPDATE: that
    # column's `onupdate` is a SQL-expression (`text("now()")`), and
    # `eager_defaults` only fetches server-generated values back via
    # RETURNING on INSERT, not on UPDATE. Without this, `_proposal_dict`'s
    # read of `hold.updated_at` on the `if not auto_approved` return path
    # just below would try to lazy-load it, which raises `MissingGreenlet`
    # specifically on the dedup-resubmission (UPDATE) path -- a fresh
    # INSERT happens to work without this refresh, but relying on that
    # INSERT/UPDATE asymmetry instead of refreshing unconditionally here
    # would be exactly the kind of path-dependent bug this comment exists
    # to prevent a future edit from reintroducing.
    await session.refresh(hold)
    cross_brain_auto_rule: str | None = None
    if cross_brain is not None and judged_status == "approved":
        # TECH-7665 v1: cross-brain proposals wait for owners unless an explicitly allowlisted
        # rule stands in for approvals. ``site_account_add`` is demoted to pending below regardless.
        if isinstance(verdict_rule, str) and verdict_rule in cross_brain_auto_rules():
            cross_brain_auto_rule = verdict_rule
        else:
            judged_status = "pending"
            decision_note = "cross-brain proposals always require human approval"

    if kind in HUMAN_APPROVAL_ONLY_PROPOSAL_KINDS and judged_status == "approved":
        # TECH-8951 (Argus review): never auto-approve a kind that acts as the
        # owner (e.g. gmail_send), even if an out-of-repo judge plugin says so.
        judged_status = "pending"
        decision_note = f"{kind} proposals always require human approval"
        cross_brain_auto_rule = None

    auto_approved_at: datetime | None = None
    if judged_status == "approved":
        # TECH-8080 PR13: Emergency kill switch & daily auto-approval cap guards.
        # Metering is strictly by validated action_type (not parsed verdict_rule, which
        # may be None for legacy progress update actions per PR12).
        #
        # Lock ordering & deadlock prevention:
        # 1. Action-type advisory lock:
        #    pg_advisory_xact_lock(hashtext('proposal_auto_approve_cap:' || action_type))
        # 2. Row-level lock: proposal_holds FOR UPDATE
        # decide_proposal (human decision) ONLY acquires the row-level lock on proposal_holds,
        # never the action-type advisory lock. Because human decisions never request the advisory
        # lock, no deadlock cycle can form between create_proposal and decide_proposal.
        # Concurrent create_proposal calls for the same action type serialize on the advisory lock
        # first before attempting any row lock, strictly preserving this acquisition hierarchy.
        if get_proposal_auto_approve_kill_switch():
            # Acquire row lock with FOR UPDATE before checking hold.status to close
            # the check-then-act race against concurrent human decide calls.
            await session.refresh(hold, with_for_update=True)
            if hold.status != "pending":
                await session.commit()
                return _bot_facing_proposal_dict(hold)
            judged_status = "pending"
            decision_note = "auto-approval is globally disabled; held for human review"
            _audit(
                session,
                actor_sub=proposed_by_bot_id,
                action=_AUTO_APPROVE_DENIED_AUDIT_ACTION,
                detail={
                    "rule": "auto_approve.kill_switch",
                    "original_rule": verdict_rule,
                    "action_type": action_type,
                    "hold_id": str(hold.id),
                    "reason": "kill_switch",
                },
            )
            hold.decision_note = decision_note
            await session.commit()
            await session.refresh(hold)
        else:
            cap = proposal_auto_approve_daily_cap_for(action_type)
            if cap is not None:
                hold_id = hold.id
                try:
                    # Race-safe advisory transaction lock serialized per action_type
                    await session.execute(
                        text(
                            "SELECT pg_advisory_xact_lock("
                            "hashtext('proposal_auto_approve_cap:' || :action_type))"
                        ),
                        {"action_type": action_type},
                    )
                    # Row lock with FOR UPDATE taken immediately under advisory lock,
                    # held throughout daily cap check and decision_note write.
                    await session.refresh(hold, with_for_update=True)
                    if hold.status != "pending":
                        await session.commit()
                        return _bot_facing_proposal_dict(hold)
                    db_now = await _fetch_db_timestamp(session)
                    auto_approved_at = db_now
                    day_start = db_now.astimezone(UTC).replace(
                        hour=0, minute=0, second=0, microsecond=0
                    )
                    count = (
                        await session.execute(
                            select(func.count())
                            .select_from(AuditLog)
                            .where(
                                AuditLog.action == _AUTO_APPROVED_AUDIT_ACTION,
                                AuditLog.detail.op("->>")("action_type") == action_type,
                                AuditLog.at >= day_start,
                            )
                        )
                    ).scalar_one()
                    if count >= cap:
                        judged_status = "pending"
                        decision_note = (
                            f"daily auto-approval cap reached for {action_type}; "
                            "held for human review"
                        )
                        _audit(
                            session,
                            actor_sub=proposed_by_bot_id,
                            action=_AUTO_APPROVE_DENIED_AUDIT_ACTION,
                            detail={
                                "rule": f"auto_approve.cap_exhausted.{action_type}",
                                "original_rule": verdict_rule,
                                "action_type": action_type,
                                "hold_id": str(hold.id),
                                "cap": cap,
                                "count": count,
                                "reason": "cap_exhausted",
                            },
                        )
                        hold.decision_note = decision_note
                        await session.commit()
                        await session.refresh(hold)
                except (DBAPIError, OperationalError) as exc:
                    logger.warning(
                        "daily auto-approval cap check failed for hold %s (action_type=%r): %s; "
                        "rolling back and downgrading to pending for human review",
                        hold_id,
                        action_type,
                        exc,
                        exc_info=True,
                    )
                    await session.rollback()
                    judged_status = "pending"
                    decision_note = (
                        f"daily auto-approval cap check failed for {action_type}; "
                        "held for human review"
                    )
                    hold_refetched = await _find_proposal_hold(session, hold_id, for_update=True)
                    if hold_refetched is None:
                        raise AssertionError(
                            "invariant violation: hold vanished after rollback"
                        ) from exc
                    hold = hold_refetched
                    if hold.status != "pending":
                        await session.commit()
                        return _bot_facing_proposal_dict(hold)
                    hold.decision_note = decision_note
                    _audit(
                        session,
                        actor_sub=proposed_by_bot_id,
                        action=_AUTO_APPROVE_DENIED_AUDIT_ACTION,
                        detail={
                            "rule": "auto_approve.cap_check_failed",
                            "original_rule": verdict_rule,
                            "action_type": action_type,
                            "hold_id": str(hold_id),
                            "reason": "cap_check_failed",
                        },
                    )
                    await session.commit()
                    await session.refresh(hold)
            else:
                hold_id = hold.id
                try:
                    auto_approved_at = await _fetch_db_timestamp(session)
                except (DBAPIError, OperationalError) as exc:
                    logger.warning(
                        "database timestamp fetch failed for hold %s on uncapped path: %s; "
                        "rolling back and falling back to local now",
                        hold_id,
                        exc,
                        exc_info=True,
                    )
                    await session.rollback()
                    hold_refetched = await _find_proposal_hold(session, hold_id, for_update=True)
                    if hold_refetched is None:
                        raise AssertionError(
                            "invariant violation: hold vanished after rollback"
                        ) from exc
                    hold = hold_refetched
                    auto_approved_at = _now()

    auto_approved = judged_status == "approved" and hold.status == "pending"

    if not auto_approved:
        await session.commit()
        return _bot_facing_proposal_dict(hold)

    # Argus review B1: resolve the auto-judge's "approved" verdict to a
    # terminal status synchronously, right here, instead of persisting a
    # hold at rest in a status nothing else can ever reach (see this
    # function's docstring). First CLAIM the row (Argus review round-2
    # B1) by writing status="applying" under a fresh FOR UPDATE and
    # committing -- this is what stops a concurrent human decide call
    # (racing the auto-judge for this SAME still-pending hold) from also
    # reaching the applier. Only then call the shared apply-or-finalize
    # helper ``decide_proposal``'s human-approve path also uses.
    claimed = await _claim_proposal_hold_for_applying(
        session,
        hold_id=hold.id,
        decided_by_actor_id=_PROPOSAL_JUDGE_DECIDED_BY,
        decision_source="auto",
        decision_note=decision_note,
        expected_payload=judged_payload,
        cross_brain_auto_rule=cross_brain_auto_rule,
        auto_approved_action_type=action_type,
        auto_approved_verdict_rule=verdict_rule,
        auto_approved_at=auto_approved_at,
    )
    if not claimed:
        # Two distinct causes reach here, both meaning "do not apply this
        # verdict":
        # 1. A concurrent claim: something else (e.g. a human decide call)
        #    claimed this SAME hold between the commit above and this claim
        #    attempt.
        # 2. A same-bot resubmission: while the rule above was judging the
        #    initial payload, a concurrent resubmission updated the pending
        #    row in place (`expected_payload` mismatch), superseding the
        #    judged payload. In this case, the resubmitting call is itself
        #    independently judging and driving the new payload forward, so
        #    abandoning this stale verdict and returning current state here
        #    is complete behavior, not a dropped proposal.
        # Reload and return its current state rather than raising on a race
        # this function did not cause.
        resolved = await _find_proposal_hold(session, hold.id)
        if resolved is None:
            raise AssertionError("invariant violation: hold vanished after its own commit")
        await session.commit()
        # This hold may have been claimed by a CONCURRENT human decide
        # call (not just another auto-judge run) -- redact, same as every
        # other bot-facing return path in this function (Argus review
        # round-2 B1).
        return _bot_facing_proposal_dict(resolved)

    result = await _apply_or_finalize_proposal_hold(
        session,
        hold_id=hold.id,
        expected_status="applying",
        decided_by_actor_id=_PROPOSAL_JUDGE_DECIDED_BY,
        decision_source="auto",
        decision_note=decision_note,
        judge=judge,
    )
    if result is not None:
        # `_apply_or_finalize_proposal_hold` returns a dict, not a
        # `ProposalHold` (it re-fetches and discards the ORM object
        # internally), so `_bot_facing_proposal_dict` -- which takes a
        # `ProposalHold` -- doesn't apply directly here. Its
        # `decision_source` is always ``"auto"`` on THIS call (the only
        # other caller, `decide_proposal`, passes `"human"`), so this is a
        # no-op today, not an actual leak -- but redact anyway, through the
        # SAME shared rule `_bot_facing_proposal_dict` itself uses (Argus
        # review round-4 suggestion: a separate inline copy of the rule was
        # dead code with no way to regress-test it), so no bot-facing
        # return path in this function ever relies on convention alone.
        return _redact_bot_facing_dict(result, decision_source=result.get("decision_source"))
    # Vanishingly unlikely given the claim above already serializes
    # access to this hold_id, but the helper's own re-check is the
    # authoritative guard, not this comment -- reload and return current
    # state rather than raising on a race this function did not cause.
    resolved = await _find_proposal_hold(session, hold.id)
    if resolved is None:
        raise AssertionError("invariant violation: hold vanished after its own commit")
    await session.commit()
    # Same rationale as the other race-fallback return above: whatever
    # resolved this hold out from under the claim could have been a
    # concurrent human decide.
    return _bot_facing_proposal_dict(resolved)


# Every terminal proposal_holds status EXCEPT `"approved"`, which is never
# actually persisted (see PROPOSAL_HOLD_STATUSES's own comment in
# models.py) -- listing it here would be dead code, since no row can ever
# be found at rest with this value. Used by `list_proposals_for_bot`'s
# history-tool call site (`proposals_list_history`, providers/proposals.py)
# to select every proposal that has left `pending`/`applying` for good.
#
# A positive enumeration (Argus review round-1 suggestion), not derived by
# excluding `("pending", "applying", "approved")` from PROPOSAL_HOLD_STATUSES:
# an exclusion-based derivation would silently enroll any FUTURE non-terminal
# status (e.g. a `"cancelling"` transitional state) into `list_history` as an
# already-actioned result the moment it's added to PROPOSAL_HOLD_STATUSES,
# with no test failure to catch it. The assertion below pins this tuple
# against PROPOSAL_HOLD_STATUSES instead, so an oversight fails loudly (at
# import time) rather than silently misclassifying a new status.
PROPOSAL_TERMINAL_STATUSES: tuple[str, ...] = (
    "rejected",
    "applied",
    "apply_failed",
    "stale",
    "withdrawn",
    "changes_requested",
)
_NON_TERMINAL_PROPOSAL_STATUSES = {"pending", "applying", "approved"}
# `if`/`raise`, not a bare `assert` (Argus review round-2 suggestion) --
# this module's own convention (see the migration-context bind check this
# mirrors) is to never rely on a check that silently vanishes under
# `python -O`. Checks BOTH completeness (every status in
# PROPOSAL_HOLD_STATUSES is accounted for by one set or the other) AND
# disjointness (no status is in both) -- a union-only check would pass even
# if a status appeared in both sets, which would make `list_history` treat
# an in-flight, non-terminal status as already-actioned.
if set(PROPOSAL_TERMINAL_STATUSES) & _NON_TERMINAL_PROPOSAL_STATUSES:
    raise AssertionError(
        "PROPOSAL_TERMINAL_STATUSES overlaps with the non-terminal status set -- "
        "a status cannot be both"
    )
if set(PROPOSAL_TERMINAL_STATUSES) | _NON_TERMINAL_PROPOSAL_STATUSES != set(PROPOSAL_HOLD_STATUSES):
    raise AssertionError(
        "PROPOSAL_TERMINAL_STATUSES is out of sync with PROPOSAL_HOLD_STATUSES -- "
        "update both together"
    )


def _proposal_visible_to_owner(owner_sub: str) -> ColumnElement[bool]:
    """The submitter's owner (as always) or, for a cross-brain hold, any other
    required owner (the target's owner)."""
    return or_(
        ProposalHold.owner_sub == owner_sub,
        ProposalHold.cross_brain["required_owner_subs"].contains([owner_sub]),
    )


async def list_pending_proposal_holds(
    session: AsyncSession, *, owner_sub: str, limit: int = 50
) -> dict[str, Any]:
    """``GET /proposals/pending`` (main.py, non-MCP, interactive+owner-gated):
    every ``status='pending'`` proposal whose ``owner_sub`` snapshot matches
    the caller, oldest first -- same owner_sub-scoped visibility pattern as
    ``list_pending_approval_holds``."""
    limit = max(1, min(limit, 200))
    return await _list_proposals_with_elision(
        session,
        where_clause=and_(
            _proposal_visible_to_owner(owner_sub),
            ProposalHold.status == "pending",
            # TECH-9214: owners do not decide these, so they stay out of the queue.
            ProposalHold.kind.not_in(tuple(EXTERNALLY_RESOLVED_PROPOSAL_KINDS)),
        ),
        order_clauses=(ProposalHold.created_at.asc(), ProposalHold.id.asc()),
        limit=limit,
        to_dict=_proposal_dict,
        include_agent_display_name=True,
    )


async def list_proposal_history_for_owner(
    session: AsyncSession, *, owner_sub: str, limit: int = 50
) -> dict[str, Any]:
    """``GET /proposals/history`` (main.py, non-MCP, interactive+owner-gated
    -- TECH-6030): every already-actioned proposal (``PROPOSAL_TERMINAL_
    STATUSES``) whose ``owner_sub`` snapshot matches the caller, newest
    first -- same owner_sub-scoped visibility pattern and limit-clamping as
    ``list_pending_proposal_holds`` above, just filtered to terminal
    statuses instead of ``'pending'``. Closes the gap decision_page's
    Proposals tab has had since TECH-5876: that tab could only ever show
    pending proposals, with no way to browse decided/withdrawn ones (unlike
    comms holds, which decision_page mirrors into its own ``decided_holds``
    table -- unnecessary here, since ``ProposalHold`` rows are never
    deleted on decision, only transitioned; the board can answer this
    query directly).

    Deliberately ``created_at`` DESC, NOT the oldest-first order
    ``list_pending_proposal_holds`` uses -- Argus review round 1 on this
    PR: pending rows self-limit (they leave the pending set as soon as
    they're decided), but terminal rows accumulate forever, so an
    oldest-first order plus this endpoint's fixed 200-row cap would make
    every reviewer's most-recent decisions permanently unreachable once
    they'd decided more than 200 proposals, with ``has_more`` stuck
    ``True`` and no way to page past it (no offset/cursor param exists
    yet). Newest-first keeps the actionable, most-relevant history inside
    the cap instead.

    Returns via ``_proposal_dict`` (unredacted), NOT ``_bot_facing_proposal_
    dict`` -- this is the human reviewer's own view of a proposal they
    decided (or a bot withdrew), so ``decided_by_actor_id`` is exactly the
    kind of information this caller is entitled to see, unlike the
    bot-facing surface's deliberate redaction of that same field.
    """
    limit = max(1, min(limit, 200))
    return await _list_proposals_with_elision(
        session,
        where_clause=and_(
            _proposal_visible_to_owner(owner_sub),
            ProposalHold.status.in_(PROPOSAL_TERMINAL_STATUSES),
        ),
        order_clauses=(ProposalHold.created_at.desc(), ProposalHold.id.desc()),
        limit=limit,
        to_dict=_proposal_dict,
        include_agent_display_name=True,
    )


async def get_proposal_for_bot(
    session: AsyncSession, *, hold_id: uuid.UUID, requesting_bot_sub: str
) -> dict[str, Any]:
    """``GET /proposals/{hold_id}`` (main.py, non-MCP, bot-gated -- TECH-6018).

    Lets the SUBMITTING bot poll a proposal's current status/decision
    outcome after the fact -- the synchronous ``POST /proposals`` response
    is otherwise the only place a bot ever learns what happened to its own
    proposal (see this route's own module-level context in ``main.py``).

    Sender-only, same anti-enumeration posture as ``decide_proposal``: an
    unknown ``hold_id`` and a hold that exists but belongs to a DIFFERENT
    ``proposed_by_bot_id`` both raise the uniform ``AccessDeniedError`` (->
    404 at the HTTP layer) -- never a distinct error for one vs. the
    other, so a bot probing IDs it doesn't own can't distinguish
    "doesn't exist" from "exists, not yours."

    Read-only: no ``for_update`` lock, since this never mutates the row --
    unlike ``decide_proposal``, there is no write here to protect against
    a concurrent decide.

    ``decided_by_actor_id`` is OMITTED from the response when
    ``decision_source == "human"`` (Argus review suggestion): every other
    caller of ``_proposal_dict`` returns it to the party who WAS that
    actor (the human reviewer's own ``decide_proposal`` response) or to
    whom it's never a person (the auto-judge's ``"system:judge"``) -- this
    is the one case where it would hand the submitting BOT a human
    reviewer's own identity (an email-shaped Okta sub) merely for having
    proposed something. Omitted, not nulled: a bot-facing consumer should
    not be able to tell "no actor recorded" apart from "actor withheld"
    either way, and an absent key reads more clearly as "not disclosed
    here" than an explicit ``null`` would.
    """
    hold = await _find_proposal_hold(session, hold_id)
    if hold is None:
        await _deny(
            session,
            actor_sub=requesting_bot_sub,
            action="denied.unknown_proposal_hold",
            detail={"attempted_hold_id": str(hold_id)},
        )
    if hold.proposed_by_bot_id != requesting_bot_sub:
        await _deny(
            session,
            actor_sub=requesting_bot_sub,
            action="denied.proposal_hold_not_submitter",
            detail={"attempted_hold_id": str(hold_id)},
        )
    return _bot_facing_proposal_dict(hold)


def proposal_owner_email(owner_sub: str) -> str | None:
    """The proposal owner's email (TECH-8951), or ``None`` when unknown.

    ``owner_sub`` already IS the owner's email whenever a human can decide the
    proposal: the RH agent verifier sets the token's ``owner_sub`` claim to
    the ownership registry's ``owner_email``, ``mint_token --owner-email``
    does the same, and ``decide_proposal`` only accepts an approver whose
    Okta identity (``email`` claim) equals ``owner_sub``. A non-email
    ``owner_sub`` (a self-owned bot that fell back to its own sub) has no
    email on the board, so this returns ``None`` and consumers must fail
    closed rather than compare against it."""
    return owner_sub if "@" in owner_sub else None


async def get_proposal_apply_record(
    session: AsyncSession,
    *,
    hold_id: uuid.UUID,
    requesting_sub: str,
    allowed_kinds: frozenset[str] | None = None,
) -> dict[str, Any]:
    """``GET /proposals/{hold_id}/apply-record`` (main.py, non-MCP,
    service-gated -- TECH-7694). What the board itself recorded about a
    proposal hold's decision, for the approvals service's pre-apply
    re-check. Read-only (no lock). Unknown ``hold_id`` raises the uniform
    ``AccessDeniedError`` (-> 404), audited as ``denied.unknown_proposal_hold``.

    Unlike ``get_proposal_for_bot`` this deliberately includes
    ``decided_by_actor_id`` (a human approver's sub) and ``owner_sub``: the
    caller is a service credential, never a bot, and needs both to verify
    that the approver is the submitter's owner. ``target_id`` and
    ``action_type`` come from the same extraction the apply path uses, so
    the caller recomputes its request digest from identical inputs.

    ``allowed_kinds`` (TECH-8951): ``None`` means the caller may read every
    kind; otherwise a hold of any other kind is the same uniform 404 as an
    unknown one, audited as ``denied.proposal_apply_record_kind_not_allowed``.
    ``owner_email`` is ``proposal_owner_email(owner_sub)``.
    """
    hold = await _find_proposal_hold(session, hold_id)
    if hold is None:
        await _deny(
            session,
            actor_sub=requesting_sub,
            action="denied.unknown_proposal_hold",
            detail={"attempted_hold_id": str(hold_id)},
        )
    if allowed_kinds is not None and hold.kind not in allowed_kinds:
        # TECH-8951: a kind-scoped reader (e.g. rh-google-mcp, gmail_send
        # only) gets the same uniform 404 as an unknown hold.
        await _deny(
            session,
            actor_sub=requesting_sub,
            action="denied.proposal_apply_record_kind_not_allowed",
            detail={"attempted_hold_id": str(hold_id)},
        )
    return _apply_record_dict(hold)


def _apply_record_dict(hold: ProposalHold) -> dict[str, Any]:
    target_id, action_type = _extract_proposal_target(hold.action)
    return {
        "hold_id": str(hold.id),
        "status": hold.status,
        "kind": hold.kind,
        "proposed_by_bot_id": hold.proposed_by_bot_id,
        "owner_sub": hold.owner_sub,
        "owner_email": proposal_owner_email(hold.owner_sub),
        "action": hold.action,
        "target_id": target_id,
        "action_type": action_type,
        "rationale": hold.rationale,
        "decision_source": hold.decision_source,
        "decided_by_actor_id": hold.decided_by_actor_id,
        "decided_at": _iso(hold.decided_at),
        # TECH-7665: present only for a cross-brain hold, so the approvals
        # service can verify every required owner approved the exact target.
        "cross_brain": hold.cross_brain,
        "approvals": hold.approvals or [],
    }


EXTERNAL_RESOLUTION_OUTCOMES: dict[str, str] = {
    "applied": "applied",
    "rejected": "rejected",
    "changes_requested": "changes_requested",
}
MAX_EXTERNAL_REF_LENGTH = 200
_EXTERNAL_RESOLVE_DENIAL_REASONS = frozenset(
    {"not_agent_token", "missing_scope", "sub_not_allowed"}
)


async def audit_denied_resolve_external(
    session: AsyncSession, *, actor_sub: str, reason: str
) -> None:
    """Audit + commit a refused ``proposals_admin_resolve_external`` caller
    (TECH-9214), so a probe of the admin tool leaves a persisted row."""
    if reason not in _EXTERNAL_RESOLVE_DENIAL_REASONS:
        raise ValueError(f"unexpected denial reason: {reason!r}")
    _audit(session, actor_sub=actor_sub, action=f"denied.proposal_resolve_external_{reason}")
    await session.commit()


async def resolve_external_proposal(
    session: AsyncSession,
    *,
    resolver_sub: str,
    hold_id: uuid.UUID,
    outcome: str,
    note: str | None,
    external_ref: str,
) -> dict[str, Any]:
    """Close a ``pending`` proposal of an externally resolved kind with the
    external reviewers' decision (``proposals_admin_resolve_external``,
    TECH-9214). The caller (scope and subject allowlist) is checked by the
    tool; this function trusts ``resolver_sub``.

    ``outcome`` is ``applied`` (status ``applied``), ``rejected`` or
    ``changes_requested`` (both terminal; the bot submits a new proposal).
    ``note`` is the reviewers' note to the bot and is required for the last
    two; ``external_ref`` is the external system's id (Arcadia's candidate id).
    Both are stored on the hold and shown to the submitting bot by
    ``proposals_get``; the resolver's identity is stored as
    ``decided_by_actor_id`` and never shown to the bot.

    Idempotent on ``(hold_id, outcome)``: repeating the recorded outcome returns
    the proposal unchanged (``already_recorded``) whatever ``note`` or
    ``external_ref`` say. A different outcome after one was recorded, or any
    proposal that is not ``pending`` (withdrawn, decided by other means), is
    ``ExternalResolutionError('already_decided')``. A hold whose kind is decided
    by its owner is ``not_externally_resolved``, so this can never close an
    ordinary proposal. Writes nothing outward and applies nothing.
    """
    if outcome not in EXTERNAL_RESOLUTION_OUTCOMES:
        raise ExternalResolutionError(
            "invalid_request", f"outcome must be one of {sorted(EXTERNAL_RESOLUTION_OUTCOMES)}"
        )
    if not isinstance(external_ref, str) or not external_ref.strip():
        raise ExternalResolutionError("invalid_request", "external_ref is required")
    if len(external_ref) > MAX_EXTERNAL_REF_LENGTH or not external_ref.isprintable():
        raise ExternalResolutionError(
            "invalid_request",
            f"external_ref must be printable and at most {MAX_EXTERNAL_REF_LENGTH} characters",
        )
    if note is not None and not isinstance(note, str):
        raise ExternalResolutionError("invalid_request", "note must be a string")
    if note is not None and len(note) > MAX_DECISION_REASON_LENGTH:
        raise ExternalResolutionError(
            "invalid_request", f"note exceeds {MAX_DECISION_REASON_LENGTH} characters"
        )
    if outcome != "applied" and not (note and note.strip()):
        raise ExternalResolutionError(
            "invalid_request", f"note is required for outcome {outcome!r}"
        )

    hold = await _find_proposal_hold(session, hold_id, for_update=True)
    if hold is None:
        _audit(
            session,
            actor_sub=resolver_sub,
            action="denied.unknown_proposal_hold",
            detail={"attempted_hold_id": str(hold_id)},
        )
        await session.commit()
        raise ExternalResolutionError("unknown_proposal", "unknown proposal")
    if hold.kind not in EXTERNALLY_RESOLVED_PROPOSAL_KINDS:
        _audit(
            session,
            actor_sub=resolver_sub,
            action="denied.proposal_resolve_external_kind_not_allowed",
            detail={"attempted_hold_id": str(hold_id)},
        )
        await session.commit()
        raise ExternalResolutionError(
            "not_externally_resolved", "this proposal's kind is not resolved externally"
        )

    target_status = EXTERNAL_RESOLUTION_OUTCOMES[outcome]
    if hold.decision_source == "external" and hold.status == target_status:
        await session.commit()
        return {**_proposal_dict(hold), "already_recorded": True}
    if hold.status != "pending":
        await session.commit()
        raise ExternalResolutionError(
            "already_decided",
            f"proposal is already {hold.status!r}",
            status=hold.status,
        )

    now = _now()
    hold.status = target_status
    hold.decision_source = "external"
    hold.decided_by_actor_id = resolver_sub
    hold.decided_at = now
    hold.decision_note = note
    hold.external_ref = external_ref
    if target_status == "applied":
        hold.applied_at = now
        hold.apply_result = {"external": True, "external_ref": external_ref}
    _audit(
        session,
        actor_sub=resolver_sub,
        action="proposal.resolve_external",
        detail={"hold_id": str(hold_id), "outcome": outcome, "external_ref": external_ref},
    )
    await session.commit()
    await session.refresh(hold)
    return {**_proposal_dict(hold), "already_recorded": False}


MAX_REFUSAL_ERRORS = 20
MAX_REFUSAL_FIELD_LENGTH = 500
MAX_REFUSAL_CODE_LENGTH = 100
_REFUSAL_ERROR_KEYS = ("path", "rule", "message")


def _clean_refusal_errors(errors: Any) -> list[dict[str, str]]:
    """The structured field errors of a forwarded refusal, bounded for storage:
    at most ``MAX_REFUSAL_ERRORS`` entries, each only ``path``/``rule``/``message``
    (strings cut to ``MAX_REFUSAL_FIELD_LENGTH``); anything else on an entry is
    dropped. A non-list or a non-object entry is ``invalid_request``."""
    if errors is None:
        return []
    if not isinstance(errors, list):
        raise ExternalResolutionError("invalid_request", "errors must be a list")
    cleaned: list[dict[str, str]] = []
    for entry in errors[:MAX_REFUSAL_ERRORS]:
        if not isinstance(entry, dict):
            raise ExternalResolutionError("invalid_request", "each error must be an object")
        item: dict[str, str] = {}
        for key in _REFUSAL_ERROR_KEYS:
            value = entry.get(key)
            if value is None:
                continue
            if not isinstance(value, str):
                raise ExternalResolutionError("invalid_request", f"error {key} must be a string")
            item[key] = value[:MAX_REFUSAL_FIELD_LENGTH]
        cleaned.append(item)
    return cleaned


async def record_forward_refusal(
    session: AsyncSession,
    *,
    forwarder_sub: str,
    hold_id: uuid.UUID,
    note: Any,
    code: Any = None,
    errors: Any = None,
) -> dict[str, Any]:
    """Close a ``pending`` proposal of an externally resolved kind as
    ``rejected`` because the external system REFUSED it when the approvals
    forwarder delivered it (``POST /proposals/{id}/forward-refusal``,
    TECH-9214). The caller (scope and subject allowlist) is checked by the
    route; this function trusts ``forwarder_sub``.

    ``note`` is what the submitting bot reads as ``decision_note``; ``code`` and
    ``errors`` (``[{path, rule, message}]``, Arcadia's own) are stored on the hold
    as ``external_refusal`` and returned by ``proposals_get`` as a structured
    field. Idempotent: a proposal this call already rejected (``decision_source``
    ``external``, status ``rejected``) returns unchanged with
    ``already_recorded``, whatever the arguments say. Any other proposal that is
    not ``pending`` is ``ExternalResolutionError('already_decided')``. A kind the
    owner decides is ``unknown_proposal`` (uniform, so this cannot probe other
    kinds). Applies nothing and writes nothing outward.
    """
    if not isinstance(note, str) or not note.strip():
        raise ExternalResolutionError("invalid_request", "note is required")
    if len(note) > MAX_DECISION_REASON_LENGTH:
        raise ExternalResolutionError(
            "invalid_request", f"note exceeds {MAX_DECISION_REASON_LENGTH} characters"
        )
    if code is not None and (
        not isinstance(code, str) or len(code) > MAX_REFUSAL_CODE_LENGTH or not code.isprintable()
    ):
        raise ExternalResolutionError(
            "invalid_request",
            f"code must be printable text of at most {MAX_REFUSAL_CODE_LENGTH} characters",
        )
    cleaned = _clean_refusal_errors(errors)

    hold = await _find_proposal_hold(session, hold_id, for_update=True)
    if hold is None or hold.kind not in EXTERNALLY_RESOLVED_PROPOSAL_KINDS:
        _audit(
            session,
            actor_sub=forwarder_sub,
            action="denied.unknown_proposal_hold",
            detail={"attempted_hold_id": str(hold_id)},
        )
        await session.commit()
        raise ExternalResolutionError("unknown_proposal", "unknown proposal")

    if hold.decision_source == "external" and hold.status == "rejected":
        await session.commit()
        return {**_proposal_dict(hold), "already_recorded": True}
    if hold.status != "pending":
        await session.commit()
        raise ExternalResolutionError(
            "already_decided",
            f"proposal is already {hold.status!r}",
            status=hold.status,
        )

    hold.status = "rejected"
    hold.decision_source = "external"
    hold.decided_by_actor_id = forwarder_sub
    hold.decided_at = _now()
    hold.decision_note = note
    hold.external_refusal = {"code": code, "errors": cleaned}
    _audit(
        session,
        actor_sub=forwarder_sub,
        action="proposal.forward_refusal",
        detail={"hold_id": str(hold_id), "code": code, "error_count": len(cleaned)},
    )
    await session.commit()
    await session.refresh(hold)
    return {**_proposal_dict(hold), "already_recorded": False}


MAX_EXTERNAL_QUEUE_PAGE = 100
# UTC, fixed width, no ``+``: safe to paste into a query string unescaped.
_EXTERNAL_QUEUE_CURSOR_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"


def _encode_external_queue_cursor(created_at: datetime, hold_id: uuid.UUID) -> str:
    stamp = created_at.astimezone(UTC).strftime(_EXTERNAL_QUEUE_CURSOR_TIME_FORMAT)
    return f"{stamp}|{hold_id}"


def _decode_external_queue_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    """Strict inverse of ``_encode_external_queue_cursor``; anything else is
    ``ValueError("invalid cursor")`` (-> 400), never a database error."""
    try:
        stamp, hold_id = cursor.rsplit("|", 1)
        return (
            datetime.strptime(stamp, _EXTERNAL_QUEUE_CURSOR_TIME_FORMAT).replace(tzinfo=UTC),
            uuid.UUID(hold_id),
        )
    except (ValueError, AttributeError) as exc:
        raise ValueError("invalid cursor") from exc


async def list_external_resolution_queue(
    session: AsyncSession,
    *,
    requesting_sub: str,
    kind: str,
    limit: int = 50,
    cursor: str | None = None,
    allowed_kinds: frozenset[str] | None = None,
) -> dict[str, Any]:
    """``GET /proposals/external-queue`` (main.py, non-MCP, service-gated --
    TECH-9214). The ``pending`` proposals of one externally resolved kind
    (``EXTERNALLY_RESOLVED_PROPOSAL_KINDS``), oldest first, for the approvals
    service to forward to the system that decides them. Each item is the
    apply-record shape plus ``confidence``/``importance``/``impact`` and
    ``created_at``. Read-only; never mutates a hold.

    Keyset-paged on ``(created_at, id)`` (``cursor`` is the opaque
    ``next_cursor`` of the previous page): a page of already-forwarded
    proposals can never starve newer ones behind it. A kind that is not
    externally resolved is a ``ValueError`` (-> 400); a kind-scoped caller
    asking for a kind outside its grant gets the uniform ``AccessDeniedError``
    (-> 404), audited as ``denied.proposal_apply_record_kind_not_allowed``.
    """
    if kind not in EXTERNALLY_RESOLVED_PROPOSAL_KINDS:
        raise ValueError("kind is not resolved externally")
    if allowed_kinds is not None and kind not in allowed_kinds:
        await _deny(
            session,
            actor_sub=requesting_sub,
            action="denied.proposal_apply_record_kind_not_allowed",
            detail={"attempted_kind": kind},
        )
    limit = max(1, min(limit, MAX_EXTERNAL_QUEUE_PAGE))
    stmt = select(ProposalHold).where(ProposalHold.kind == kind, ProposalHold.status == "pending")
    if cursor:
        cursor_ts, cursor_id = _decode_external_queue_cursor(cursor)
        stmt = stmt.where(
            tuple_(ProposalHold.created_at, ProposalHold.id)
            > tuple_(literal(cursor_ts), literal(cursor_id))
        )
    stmt = stmt.order_by(ProposalHold.created_at.asc(), ProposalHold.id.asc()).limit(limit + 1)
    rows = list((await session.execute(stmt)).scalars().all())
    has_more = len(rows) > limit
    rows = rows[:limit]
    return {
        "proposals": [
            {
                **_apply_record_dict(hold),
                "confidence": hold.confidence,
                "importance": hold.importance,
                "impact": hold.impact,
                "created_at": _iso(hold.created_at),
            }
            for hold in rows
        ],
        "next_cursor": (
            _encode_external_queue_cursor(rows[-1].created_at, rows[-1].id) if has_more else None
        ),
    }


async def withdraw_proposal(
    session: AsyncSession,
    *,
    hold_id: uuid.UUID,
    requesting_bot_sub: str,
    reason: str | None,
) -> dict[str, Any]:
    """``POST /proposals/{hold_id}/withdraw`` (main.py, non-MCP, bot-gated
    -- TECH-6018). Lets the SUBMITTING bot retire its own still-``pending``
    proposal -- most useful when the bot has since determined the proposal
    is stale or simply wrong (e.g. the situation it was reacting to changed)
    and wants it retracted before a human can decide it, rather than a
    resubmission for the SAME ``target_id``/``action_type``, which the
    create-time dedup already handles by updating the existing PENDING row
    in place -- no withdraw needed for THAT case. An ``'applying'`` match
    (claimed by a concurrent decide/auto-judge) is NOT mutated in place by
    that same dedup, though (see ``_dedup_or_insert_proposal``'s own
    docstring) -- it's returned as-is -- and this function's own 409 below
    means neither resubmit nor withdraw is an escape hatch during that
    window; a fresh submission after the claim resolves is the retry path.

    Sender-only, same uniform-404 anti-enumeration posture as
    ``get_proposal_for_bot``/``decide_proposal``: unknown hold and
    not-your-hold are indistinguishable. Only a ``'pending'`` hold can be
    withdrawn -- ``FOR UPDATE`` locked for the same reason
    ``decide_proposal`` locks its own read, to close the same race against
    a concurrent decide/auto-judge claim. Any other status (including the
    transient ``'applying'``) raises ``HoldAlreadyDecidedError`` (409):
    once a decide or the auto-judge has claimed the row, it is no longer
    this bot's to retract -- a fresh proposal resubmission is the retry
    path, same as every other already-decided outcome in this module.
    """
    hold = await _find_proposal_hold(session, hold_id, for_update=True)
    if hold is None:
        await _deny(
            session,
            actor_sub=requesting_bot_sub,
            action="denied.unknown_proposal_hold",
            detail={"attempted_hold_id": str(hold_id)},
        )
    if hold.proposed_by_bot_id != requesting_bot_sub:
        await _deny(
            session,
            actor_sub=requesting_bot_sub,
            action="denied.proposal_hold_not_submitter",
            detail={"attempted_hold_id": str(hold_id)},
        )
    if hold.status != "pending":
        # Release the FOR UPDATE lock before raising (Argus review S1) --
        # mirroring decide_proposal's identical commit-before-raise here:
        # otherwise the lock stays held through exception propagation and
        # response construction until the session's own rollback on
        # __aexit__, needlessly blocking a concurrent decide/auto-judge
        # claim on the same row for that whole window.
        await session.commit()
        raise HoldAlreadyDecidedError(status=hold.status)

    hold.status = "withdrawn"
    hold.decision_source = "bot"
    hold.decided_by_actor_id = requesting_bot_sub
    hold.decided_at = _now()
    hold.decision_note = reason
    _audit(
        session,
        actor_sub=requesting_bot_sub,
        action="proposal.withdraw",
        detail={"hold_id": str(hold_id)},
    )
    await session.commit()
    # `updated_at`'s onupdate=text("now()") (models.py) means the ORM can't
    # know the server-computed value without a refresh -- see
    # `decide_proposal`'s reject branch for the same pattern/reasoning.
    await session.refresh(hold)
    return _bot_facing_proposal_dict(hold)


async def list_proposals_for_bot(
    session: AsyncSession,
    *,
    requesting_bot_sub: str,
    statuses: Sequence[str],
    limit: int = 50,
    order: Literal["created_at", "log"] = "created_at",
    since: str | None = None,
    cursor_kind: Literal["pending", "history"] | None = None,
) -> dict[str, Any]:
    """Sender-only list of the SUBMITTING bot's own proposals, filtered to
    ``statuses`` (``providers.proposals``'s ``proposals_list_pending``/
    ``proposals_list_history`` MCP tools each pass a different, fixed
    status set -- see that module). Mirrors
    ``list_pending_proposal_holds``'s shape/limit-clamping exactly, but
    scoped by ``proposed_by_bot_id`` (the SENDER), not ``owner_sub`` (the
    board conversation owner who'd decide it) -- the same distinction
    ``get_proposal_for_bot``/``withdraw_proposal`` already draw for
    single-id lookups. A bot has never been required to be a
    board-registered ``Agent`` to hold proposals (see
    ``main._authenticate_proposal_submitter``'s own docstring) -- this
    queries ``proposal_holds`` directly by the verified token's ``sub``
    claim, with no ``Agent`` row involved at all.

    Every row is redacted via ``_bot_facing_proposal_dict``, same as every
    other bot-facing return path in this module (Argus review round-2
    BLOCKING + round-3/4 follow-ups) -- a proposal in ``statuses`` can be
    ``decision_source == "human"`` (a decided one, surfaced by the history
    tool), so this list is exactly as exposed to a human reviewer's
    identity leaking to the bot as any single-id lookup is.

    Ordering modes:
    - ``order="created_at"``: Default. Ordered oldest-first by ``created_at ASC, id ASC``.
      No ``next_cursor`` field is returned in the response dictionary (byte-identical to
      legacy behavior). ``since`` cannot be used with this mode.
    - ``order="log"``: Incremental feed ordered strictly by ``log_seq ASC``.
      ``log_seq`` is a commit-ordered, per-bot monotonic sequence assigned by database
      trigger ``trg_proposal_holds_log_seq`` under a row-level lock on ``proposal_bot_log_seq``.
      Returns ``next_cursor`` representing a persistable watermark. When supplied with ``since``,
      resumes iteration strictly after the watermark. Guaranteed at-least-once: a writer
      committed after a watermark will always receive a strictly higher ``log_seq`` and will
      never be missed.
      Every UPDATE to a proposal_holds row re-assigns log_seq via the database trigger
      and re-delivers the row. Delivery contract is at-least-once; consumers must
      deduplicate by proposal_id.
    """
    limit = max(1, min(limit, 200))
    if order not in ("created_at", "log"):
        raise ValueError("invalid order: must be 'created_at' or 'log'")
    if since is not None and order != "log":
        raise ValueError("since requires order='log'")

    where_conditions = [
        ProposalHold.proposed_by_bot_id == requesting_bot_sub,
        ProposalHold.status.in_(statuses),
    ]

    if order == "created_at":
        order_clauses: tuple[ColumnElement[Any], ...] = (
            ProposalHold.created_at.asc(),
            ProposalHold.id.asc(),
        )
        effective_cursor_kind = None
    else:
        if cursor_kind is not None:
            effective_cursor_kind = cursor_kind
        elif tuple(statuses) == ("pending",):
            effective_cursor_kind = "pending"
        elif set(statuses) == set(PROPOSAL_TERMINAL_STATUSES):
            effective_cursor_kind = "history"
        else:
            raise ValueError(
                "unsupported status combination for log cursor without explicit cursor_kind: "
                f"{statuses!r}"
            )

        order_clauses = (ProposalHold.log_seq.asc(),)
        if since is not None:
            last_seq = _decode_proposal_cursor(since, expected_kind=effective_cursor_kind)
            where_conditions.append(ProposalHold.log_seq > last_seq)

    return await _list_proposals_with_elision(
        session,
        where_clause=and_(*where_conditions),
        order_clauses=order_clauses,
        limit=limit,
        to_dict=_bot_facing_proposal_dict,
        cursor_kind=effective_cursor_kind,
        since=since,
    )


async def _find_proposal_hold(
    session: AsyncSession, hold_id: uuid.UUID, *, for_update: bool = False
) -> ProposalHold | None:
    """Mirror of ``_find_hold`` (approval_holds) for ``proposal_holds`` --
    same ``FOR UPDATE`` + ``populate_existing`` rationale (TOCTOU on
    concurrent decides of the SAME hold; stale in-identity-map object on a
    re-fetch within the same session -- see ``_find_hold``'s docstring).

    ``populate_existing=True`` always, not just under ``for_update``
    (Argus review round-2 S6): ``_apply_or_finalize_proposal_hold`` does a
    non-locking read of this SAME hold_id first (to drive the ~10s
    external fingerprinter/applier calls), then a locking re-read to
    write the terminal status -- without this, the non-locking read could
    return a stale identity-mapped object if anything else in the same
    session touched this row first."""
    stmt = (
        select(ProposalHold)
        .where(ProposalHold.id == hold_id)
        .execution_options(populate_existing=True)
    )
    if for_update:
        stmt = stmt.with_for_update()
    return (await session.execute(stmt)).scalar_one_or_none()


async def _claim_proposal_hold_for_applying(
    session: AsyncSession,
    *,
    hold_id: uuid.UUID,
    decided_by_actor_id: str,
    decision_source: str,
    decision_note: str | None,
    expected_payload: tuple[Any, ...] | None = None,
    cross_brain_auto_rule: str | None = None,
    auto_approved_action_type: str | None = None,
    auto_approved_verdict_rule: str | None = None,
    auto_approved_at: datetime | None = None,
) -> bool:
    """Claims a still-``"pending"`` hold for synchronous apply by writing
    ``status="applying"`` under a fresh ``FOR UPDATE`` and committing
    (Argus review round-2 B1) -- this is the write that closes the
    double-Linear-write race: it happens BEFORE any external I/O, so a
    second concurrent caller (a human decide racing the auto-judge, or
    two decide calls racing each other) that acquires the lock after this
    commits sees ``"applying"``, not ``"pending"``, and takes the
    already-decided branch instead of ever reaching the fingerprinter/
    applier for this SAME hold.

    Sets ``decided_at``/``decided_by_actor_id``/``decision_source`` here
    too (not just at the eventual terminal write in
    ``_apply_or_finalize_proposal_hold``) because
    ``ck_proposal_holds_decision_consistency`` requires all three
    whenever ``status != 'pending'`` -- ``"applying"`` is such a status.
    ``_apply_or_finalize_proposal_hold`` re-stamps ``decided_at`` at the
    terminal write; that's a monotonic no-op overwrite, not a
    correctness issue.

    When ``expected_payload`` is provided (from ``_proposal_resubmission_
    snapshot`` taken prior to judging in ``create_proposal``), this function
    also verifies via compare-and-swap that the hold's payload was not
    mutated in place by a concurrent resubmission while judging was in
    flight. Passing ``None`` preserves the status-only check unchanged.

    Returns ``True`` if this call claimed the row (caller should proceed
    to ``_apply_or_finalize_proposal_hold`` with
    ``expected_status="applying"``). Returns ``False`` if either the row
    was no longer ``"pending"`` when re-checked under the lock (already
    claimed by another caller), OR its payload was superseded by a
    resubmission (``expected_payload`` mismatch) -- both causes mean
    "don't apply this verdict", and the caller should reload and return
    the hold's current state instead."""
    hold = await _find_proposal_hold(session, hold_id, for_update=True)
    if hold is None:
        raise AssertionError("invariant violation: hold vanished before it could be claimed")
    if hold.status != "pending":
        await session.commit()
        return False
    if expected_payload is not None and _proposal_resubmission_snapshot(hold) != expected_payload:
        logger.warning(
            "proposal hold %s was resubmitted while its judge verdict was in flight; "
            "abandoning that verdict rather than applying it to the new payload",
            hold_id,
        )
        await session.commit()
        return False
    hold.status = "applying"
    hold.decision_source = decision_source
    hold.decided_by_actor_id = decided_by_actor_id
    hold.decided_at = auto_approved_at if auto_approved_at is not None else _now()
    hold.decision_note = decision_note
    if cross_brain_auto_rule is not None and hold.cross_brain is not None:
        # Recorded under the same lock as the claim, so the apply-record names the stand-in rule.
        hold.cross_brain = {**hold.cross_brain, "auto_rule": cross_brain_auto_rule}
        _audit(
            session,
            actor_sub=decided_by_actor_id,
            action="proposal.cross_brain_auto_approved",
            detail={"hold_id": str(hold_id), "rule": cross_brain_auto_rule},
            at=auto_approved_at,
        )
    if decision_source == "auto" and auto_approved_action_type is not None:
        # Audited in the same transaction as the claim under the advisory lock (TECH-8080 PR13).
        _audit(
            session,
            actor_sub=decided_by_actor_id,
            action=_AUTO_APPROVED_AUDIT_ACTION,
            at=auto_approved_at,
            detail={
                "action_type": auto_approved_action_type,
                "rule": auto_approved_verdict_rule,
                "hold_id": str(hold_id),
            },
        )
    await session.commit()
    return True


# Fixed, caller-safe message for a proposal apply cancelled mid-flight
# (Argus review round-7/8/9). Unlike a plugin-supplied `caller_error`
# (`plugins.ProposalApplyOutcome.caller_error`), this one is entirely the
# board's own: a cancellation is bus mechanics (a client disconnect, a task
# cancellation) that can happen regardless of which ProposalJudge is
# configured, so the board -- not the plugin -- owns this message.
#
# Backward compatibility (Argus review round-10 suggestion): this value
# changed from the machine-token `"apply_failed:cancelled"` (introduced
# round-9, same PR/deploy cycle) to this human-readable string. No
# production traffic exists yet for TECH-5873's decide/apply endpoint --
# `proposal_holds` has zero live write traffic pre-TECH-5884 (see
# migration `e2f7a91c5b34`'s own DEPLOYMENT note) -- so there is no
# persisted row anywhere carrying the old value and no migration is
# needed. This string is NOT meant to be machine-matched by any consumer
# going forward either -- it is prose for a human reading the API
# response, not a stable enum value; don't build string-equality logic
# against it in a future caller.
_APPLY_ERROR_CANCELLED_MESSAGE = "Apply cancelled before completion"


def _cancellation_apply_error(exc: asyncio.CancelledError) -> str:
    """Build the RAW (log/audit-only) message for a cancellation caught
    mid-apply (Argus review round-7 suggestion): a bare
    ``asyncio.CancelledError()`` usually carries no message, but
    ``task.cancel(msg=...)`` (Python 3.9+) can attach one, and discarding
    it in favor of a hardcoded literal throws away debugging context a
    caller may have deliberately provided (e.g. a watchdog's own timeout
    reason). Falls back to the fixed literal when ``str(exc)`` is empty.

    Returns a value for ``raw_apply_error`` ONLY -- NEVER assign this
    function's return value to ``apply_error`` (Argus review round-8
    BLOCKING fix, clarified round-9 suggestion: an earlier version
    assigned this same enriched string to both, so an arbitrary
    ``task.cancel(msg=...)`` message -- potentially containing internal
    hostnames, trace IDs, or other request internals a watchdog embedded
    for its own purposes -- would flow straight into the HTTP response
    body via ``hold.apply_error`` -> ``_proposal_dict``, visible to any
    authenticated caller of this endpoint). ``apply_error`` on a
    cancellation is always the fixed ``_APPLY_ERROR_CANCELLED_MESSAGE``
    constant, set directly at each call site -- never derived from this
    function -- the same allowlisted-message treatment a
    ``plugins.ProposalApplyOutcome.caller_error`` already gets from the
    injected judge."""
    detail = str(exc)
    base = "apply cancelled before completion (request disconnected or task cancelled)"
    return f"{base}: {detail}" if detail else base


_APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE = "unable to apply this proposal"

# Argus review round-9 S1: distinct from the plugin-contract-violation
# message above -- this is a fault entirely on the board's own side (a
# terminal-commit failure, e.g. a database error or serialization issue),
# nothing to do with the configured judge plugin. Used only by the
# last-ditch commit recovery path in `_apply_or_finalize_proposal_hold`
# when the recovery commit itself fails, to avoid stranding the row at
# status="applying".
_APPLY_ERROR_BOARD_COMMIT_FAILURE_MESSAGE = "apply failed due to a board infrastructure error"
_APPLY_ERROR_INDETERMINATE_MESSAGE = (
    "apply outcome could not be confirmed; awaiting manual reconciliation"
)


def _normalize_outcome(
    *,
    applied: bool,
    indeterminate: bool,
    caller_error: str | None = None,
    result: dict[str, Any] | None = None,
    log_detail: str | None = None,
    hold_id: uuid.UUID | None = None,
) -> ProposalApplyOutcome:
    """Single construction choke-point for ProposalApplyOutcome inside _safe_apply.

    Guarantees consistent, fail-safe outcome normalization:
    - If applied is True and indeterminate is True (illegal contract violation),
      it is normalized to applied=False, indeterminate=True.
    - If applied is True, caller_error is cleared to None.
    - If applied is False and caller_error is empty/None, a safe generic error is assigned
      and a warning naming ``hold_id`` is logged.
    - Any caller_error on applied=False is scrubbed and truncated.
    - indeterminate is strictly propagated as a boolean.
    """
    if applied and indeterminate:
        applied = False
        result = None
        caller_error = _APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE
        log_detail = log_detail or "apply() illegally returned applied=True with indeterminate=True"

    if applied:
        return ProposalApplyOutcome(
            applied=True,
            result=result,
            caller_error=None,
            log_detail=log_detail,
            indeterminate=False,
        )

    # applied is False
    if not isinstance(caller_error, str) or not caller_error.strip():
        logger.warning(
            "proposal judge apply() returned applied=False with no caller_error for hold %s; "
            "using generic message",
            hold_id,
        )
        caller_error = _APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE
        if not log_detail:
            log_detail = "apply() returned applied=False with no caller_error"
    else:
        scrubbed = _scrub_proposal_error_string(caller_error)
        caller_error = _truncate_proposal_string(
            scrubbed or _APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE,
            _MAX_PROPOSAL_ERROR_DETAIL_LENGTH,
        )

    return ProposalApplyOutcome(
        applied=False,
        result=None,
        caller_error=caller_error,
        log_detail=log_detail,
        indeterminate=bool(indeterminate),
    )


async def _safe_apply(judge: ProposalJudge, ctx: ProposalContext) -> ProposalApplyOutcome:
    """Call the injected ``plugins.ProposalJudge.apply()`` defensively.

    All return paths route through ``_normalize_outcome`` to guarantee
    consistent, fail-safe outcome normalization and strict ``indeterminate``
    propagation by construction."""
    try:
        outcome = await judge.apply(ctx)
        # Note: Safe today because get_proposal_judge() (see plugins.py) wraps every
        # currently-registered RH judge in HttpApplyProposalJudge, which constructs
        # ProposalApplyOutcome directly -- this invariant would break if a future judge
        # were registered unwrapped (see TECH-6247, which tracks removing the unused
        # apply() shim entirely, closing this gap).
        if not isinstance(outcome, ProposalApplyOutcome):
            logger.warning(
                "proposal judge apply() returned a malformed result (%r) for hold %s "
                "(kind=%r action_type=%r)",
                outcome,
                ctx.hold_id,
                ctx.kind,
                ctx.action_type,
            )
            return _normalize_outcome(
                applied=False,
                indeterminate=False,
                caller_error=_APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE,
                log_detail=f"apply() returned a malformed result: {outcome!r}",
            )

        raw_indeterminate = getattr(outcome, "indeterminate", False)
        is_indeterminate = bool(raw_indeterminate)

        if not isinstance(outcome.applied, bool):
            logger.warning(
                "proposal judge apply() returned non-bool applied (%r) for hold %s "
                "(kind=%r action_type=%r)",
                outcome.applied,
                ctx.hold_id,
                ctx.kind,
                ctx.action_type,
            )
            return _normalize_outcome(
                applied=False,
                indeterminate=is_indeterminate,
                caller_error=_APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE,
                log_detail=f"apply() returned non-bool applied: {outcome.applied!r}",
            )

        if outcome.applied:
            if is_indeterminate:
                logger.warning(
                    "proposal judge apply() returned applied=True with indeterminate=True "
                    "for hold %s; normalizing to applied=False, indeterminate=True",
                    ctx.hold_id,
                )
                return _normalize_outcome(
                    applied=False,
                    indeterminate=True,
                    caller_error=_APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE,
                    log_detail="apply() illegally returned applied=True with indeterminate=True",
                )
            if outcome.result is not None:
                if not isinstance(outcome.result, dict):
                    logger.warning(
                        "proposal judge apply() returned applied=True with a non-dict result (%s) "
                        "for hold %s; treating as apply_failed",
                        type(outcome.result).__name__,
                        ctx.hold_id,
                    )
                    return _normalize_outcome(
                        applied=False,
                        indeterminate=False,
                        caller_error=_APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE,
                        log_detail=(
                            "apply() returned applied=True with a non-dict result: "
                            f"{outcome.result!r}"
                        ),
                    )
                try:
                    json.dumps(outcome.result)
                except (TypeError, ValueError) as exc:
                    logger.warning(
                        "proposal judge apply() returned applied=True with non-JSON-serializable "
                        "result (%s) for hold %s; treating as apply_failed",
                        type(exc).__name__,
                        ctx.hold_id,
                    )
                    return _normalize_outcome(
                        applied=False,
                        indeterminate=False,
                        caller_error=_APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE,
                        log_detail=(
                            "apply() returned applied=True with a non-JSON-serializable "
                            f"result: {exc}"
                        ),
                    )
            return _normalize_outcome(
                applied=True,
                indeterminate=False,
                result=outcome.result,
                log_detail=outcome.log_detail,
            )

        return _normalize_outcome(
            applied=False,
            indeterminate=is_indeterminate,
            caller_error=outcome.caller_error,
            log_detail=outcome.log_detail,
            hold_id=ctx.hold_id,
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.warning(
            "proposal judge apply() raised for hold %s (kind=%r action_type=%r): %s",
            ctx.hold_id,
            ctx.kind,
            ctx.action_type,
            type(exc).__name__,
            exc_info=True,
        )
        return _normalize_outcome(
            applied=False,
            indeterminate=True,
            caller_error=_APPLY_ERROR_PLUGIN_CONTRACT_VIOLATION_MESSAGE,
            log_detail=f"apply() raised {type(exc).__name__}: {exc}",
        )


def _stale_decision_note(original_decision_note: str | None) -> str:
    """Bug fix: build an honest ``decision_note`` for a hold resolving to
    ``"stale"``. The pre-fix code simply re-stamped the SAME
    ``decision_note`` the judge/human wrote at approval time (e.g.
    ``"auto-approved: close-ticket proposal cites a valid citation"``)
    onto the terminal ``"stale"`` row -- misleading, since NO write to
    the target ever happens on this path. This wraps that original note
    (still worth keeping around, for context on why it was approved in
    the first place) inside a message that makes unambiguously clear no
    write occurred."""
    if original_decision_note:
        return (
            "not applied: target changed after approval; no write to the target was "
            f"performed (approval reason was: {original_decision_note})"
        )
    return "not applied: target changed after approval; no write to the target was performed"


async def _apply_or_finalize_proposal_hold(
    session: AsyncSession,
    *,
    hold_id: uuid.UUID,
    expected_status: str,
    decided_by_actor_id: str,
    decision_source: str,
    decision_note: str | None,
    decision_reason_code: str | None = None,
    judge: ProposalJudge,
) -> dict[str, Any] | None:
    """Shared fingerprint-check-then-apply-or-stale logic for a hold
    leaving ``pending`` via approval -- reused by both ``decide_proposal``
    (human decision) and ``create_proposal`` (TECH-5877 auto-judge), so an
    auto-approved hold resolves to a terminal status synchronously instead
    of being left sitting at rest in a persisted ``"approved"`` state that
    nothing ever revisits (Argus review B1).

    Re-fetches the target's current fingerprint via ``judge.fingerprint()``
    (through the defensive ``_safe_fingerprint`` wrapper) and compares it
    against ``hold.target_fingerprint`` (the fingerprint ``create_proposal``
    computed server-side at submission time -- see that function's
    docstring) BEFORE writing anything. A digest mismatch means the target
    drifted since submission -- sets ``status="stale"`` and never calls
    ``judge.apply()``, and writes an honest ``decision_note`` making clear
    no write occurred (bug fix: the pre-fix code re-stamped the SAME
    ``decision_note`` the judge/human wrote at approval time verbatim, even
    on a ``"stale"`` row where nothing was ever written -- see
    ``_stale_decision_note``). ``FINGERPRINT_UNAVAILABLE`` short-circuits
    the same way a stale digest does, skipping ``judge.apply()`` entirely,
    but resolves to ``"apply_failed"`` instead. Otherwise (a digest match,
    or ``FINGERPRINT_NO_TARGET``) proceeds to the actual write via
    ``judge.apply()`` (through the defensive ``_safe_apply`` wrapper);
    success sets ``status="applied"`` (and ``applied_at``); an
    ``applied=False`` outcome sets ``status="apply_failed"`` with
    ``apply_error`` populated instead of propagating -- both are normal,
    queryable outcomes of this function, not exceptions raised to the
    caller. Neither ``_safe_fingerprint`` nor ``_safe_apply`` ever raises
    an ``Exception`` (a raising plugin is itself normalized to a safe
    outcome by those wrappers -- see their own docstrings); the ``try``
    block below exists only to catch ``asyncio.CancelledError``, a
    ``BaseException`` neither wrapper catches.

    Deliberately re-fetches ``hold_id`` from scratch rather than taking a
    caller-held ORM object: the fingerprint/apply calls above are ~10s
    external HTTP round-trips, and the row lock this function itself takes
    is scoped ONLY to the final write below, not held across those calls
    (Argus review S1). ``expected_status`` is ``"applying"`` from both call
    sites (Argus review round-2 B1): the caller must have already claimed
    the row by writing ``status="applying"`` under its OWN initial ``FOR
    UPDATE`` and committed BEFORE calling this function -- that claiming
    write is what makes a second concurrent caller observe a
    non-``"pending"`` status and bail out via ``HoldAlreadyDecidedError``
    instead of ever reaching ``judge.fingerprint()``/``judge.apply()`` a
    second time for the same hold. Returns ``None`` if the row is no
    longer ``expected_status`` by the time this re-acquires it with ``FOR
    UPDATE`` -- something else (in practice, only a hand-authored test
    faking a race, since the claiming write above should make this
    unreachable in production) resolved it while the HTTP round-trip above
    was in flight -- and the caller is responsible for reloading and
    returning the now-current state instead of this function
    double-writing over it.

    Releases the DB connection this function's own initial read checks
    out, via a bare ``session.commit()``, BEFORE the fingerprint/apply
    calls (Argus review round-4 B2): committing (even with no pending
    changes) ends the implicit read transaction that read opened and
    returns the connection to the pool -- ``db.py``'s pool is capped at
    10 connections (``pool_size=5, max_overflow=5``), and both call sites
    (``main.decide_proposal_route``, ``main.submit_proposal``) wrap this
    entire function in an outer ``async with get_session_factory()()``
    block, so without this the connection stays checked out for the FULL
    ~10-20s external round-trip, not just the final write -- ten
    concurrent approvals/auto-applies would exhaust the pool and stall
    every other DB operation in the service. ``expire_on_commit=False``
    (``db.py``) means ``hold`` would stay readable post-commit anyway, but
    the fields needed across the I/O gap are captured into local
    variables regardless, for clarity independent of that setting. The
    session object itself remains fully usable afterward -- SQLAlchemy
    transparently checks out a fresh connection from the pool on the next
    query (the ``FOR UPDATE`` re-fetch below), it does not need to be
    replaced with a new session.
    """
    hold = await _find_proposal_hold(session, hold_id)
    if hold is None:
        raise AssertionError("invariant violation: hold vanished between commit and re-read")
    target_id, action_type = _extract_proposal_target(hold.action)
    kind = hold.kind
    action = hold.action
    rationale = hold.rationale
    proposed_by_bot_id = hold.proposed_by_bot_id
    owner_sub = hold.owner_sub
    stored_fingerprint = hold.target_fingerprint
    cross_brain_target_sub = (hold.cross_brain or {}).get("target_sub")
    # Defense in depth (TECH-7665): a cross-brain hold never writes unless a
    # human decided it and every required owner's approval is recorded.
    cross_brain_unapproved = hold.cross_brain is not None and not (
        (
            decision_source == "human"
            and all(
                any(a.get("sub") == r for a in (hold.approvals or []))
                for r in _cross_brain_required_owners(hold)
            )
        )
        or (
            # An allowlisted rule's auto-approval (read live: removing the name stops it here too).
            decision_source == "auto"
            and (hold.cross_brain or {}).get("auto_rule") in cross_brain_auto_rules()
        )
    )
    await session.commit()

    is_stale = False
    apply_error: str | None = (
        "cross-brain proposal is missing a required owner approval"
        if cross_brain_unapproved
        else None
    )
    raw_apply_error: str | None = apply_error
    apply_result: dict[str, Any] | None = None
    apply_ctx = ProposalContext(
        kind=kind,
        action=action,
        target_id=target_id,
        action_type=action_type,
        rationale=rationale,
        proposed_by_bot_id=proposed_by_bot_id,
        owner_sub=owner_sub,
        hold_id=hold_id,
        cross_brain_target_sub=cross_brain_target_sub,
    )
    # Argus review round-5 B1: `asyncio.CancelledError` (a `BaseException`,
    # not caught by `except Exception`) previously propagated straight out
    # of this function on cancellation -- an ASGI client disconnect
    # mid-apply, or any other task cancellation during the
    # fingerprint/apply await -- leaving the hold permanently stuck at
    # `"applying"` with no automated recovery (see the "Stuck applying
    # rows" note in docs/DESIGN.md). Catch it, record a distinguishable
    # apply_error, fall through to the SAME terminal write every other
    # path below takes (so the hold still resolves to a real terminal
    # status), and re-raise at the very end -- this cooperative-
    # cancellation shape (catch, clean up, re-raise) is the same one this
    # module already uses at `_fire_approval_notifier` (see its own
    # `except asyncio.CancelledError: raise` comment); the caller still
    # observes its task as cancelled, this function just doesn't leave a
    # stranded row behind while it happens. Neither `_safe_fingerprint`
    # nor `_safe_apply` ever raises an `Exception` (both normalize a
    # raising or contract-violating plugin into a safe outcome object
    # internally -- see their own docstrings), so this `try` exists only
    # to catch this one `BaseException`.
    cancelled_exc: asyncio.CancelledError | None = None
    is_indeterminate: bool = False
    try:
        fingerprint_result = (
            await _safe_fingerprint(judge, apply_ctx)
            if apply_error is None
            else ProposalFingerprint(status=FINGERPRINT_NO_TARGET)
        )
        if fingerprint_result.status == FINGERPRINT_DIGEST:
            is_stale = fingerprint_result.digest != stored_fingerprint
        elif fingerprint_result.status == FINGERPRINT_UNAVAILABLE:
            assert fingerprint_result.error is not None  # guaranteed by _safe_fingerprint
            apply_error = fingerprint_result.error.detail
            raw_apply_error = fingerprint_result.error.log_detail or fingerprint_result.error.detail
        # FINGERPRINT_NO_TARGET: `is_stale` stays `False` (its initial
        # value) -- there is no pre-existing target state that could have
        # drifted since submission.
    except asyncio.CancelledError as exc:
        raw_apply_error = _cancellation_apply_error(exc)
        apply_error = _APPLY_ERROR_CANCELLED_MESSAGE
        cancelled_exc = exc

    if not is_stale and apply_error is None and cancelled_exc is None:
        try:
            outcome = await _safe_apply(judge, apply_ctx)
            if outcome.applied:
                apply_result = outcome.result
            else:
                apply_error = outcome.caller_error
                raw_apply_error = outcome.log_detail or outcome.caller_error
                is_indeterminate = outcome.indeterminate
        except asyncio.CancelledError as exc:
            raw_apply_error = _cancellation_apply_error(exc)
            apply_error = _APPLY_ERROR_CANCELLED_MESSAGE
            is_indeterminate = True
            cancelled_exc = exc

    hold = await _find_proposal_hold(session, hold_id, for_update=True)
    if hold is None:
        raise AssertionError("invariant violation: hold vanished between commit and re-read")
    if hold.status != expected_status:
        await session.commit()
        # Argus review round-5 B1: re-raise a cancellation even on this
        # early-return path -- a caller cancelled mid-apply is owed a
        # cancelled task regardless of which return this function takes;
        # swallowing it here just because a race also resolved the hold
        # would be an accidental side-effect of return-path ordering, not
        # a deliberate choice.
        if cancelled_exc is not None:
            raise cancelled_exc
        return None

    # TECH-8080 PR10: Never perform slow I/O between proposal_holds writes and commit;
    # the per-bot counter row lock in proposal_bot_log_seq is held until commit.
    hold.decision_source = decision_source
    hold.decided_by_actor_id = decided_by_actor_id
    hold.decided_at = _now()
    hold.decision_note = decision_note
    hold.decision_reason_code = decision_reason_code

    if is_indeterminate:
        # TECH-6213 PR-B1 (FIX 4): an indeterminate outcome means the external
        # write may or may not have occurred (e.g. transport timeout, 409 conflict,
        # 5xx server error retry exhaustion, or task cancellation mid-apply).
        # Deliberately do NOT transition hold.status to a terminal status!
        # It remains at "applying" so create-time dedup blocks resubmissions with
        # a fresh hold_id, preventing duplicate external writes.
        # apply_error is ALWAYS set to the fixed _APPLY_ERROR_INDETERMINATE_MESSAGE constant
        # across all indeterminate cases (HTTP retry exhaustion and mid-apply cancellation alike)
        # for a stable, predictable API contract, while detailed diagnostics are preserved in
        # the audit log.
        hold.apply_error = _APPLY_ERROR_INDETERMINATE_MESSAGE
        logger.warning(
            "proposal apply indeterminate for hold_id=%s target_id=%s: %s; "
            "row remains at status='applying' awaiting manual reconciliation",
            hold_id,
            target_id,
            raw_apply_error,
        )
        _audit(
            session,
            actor_sub=decided_by_actor_id,
            action="proposal.apply_indeterminate",
            detail={
                "hold_id": str(hold_id),
                "target_id": target_id,
                "error": raw_apply_error,
            },
        )
        try:
            await session.commit()
            await session.refresh(hold)
            if cancelled_exc is not None:
                raise cancelled_exc
            return _proposal_dict(hold)
        except asyncio.CancelledError as cancel_err:
            with contextlib.suppress(Exception, asyncio.CancelledError):
                await session.rollback()
            raise cancel_err
        except Exception as commit_exc:
            # If this commit itself fails, the row is ALREADY non-terminal at
            # "applying", so rollback is self-correcting: the row remains at
            # "applying", safely blocking create-time dedup.
            logger.warning(
                "proposal indeterminate commit failed for hold_id=%s target_id=%s: %s; "
                "row remains at applying",
                hold_id,
                target_id,
                commit_exc,
            )
            with contextlib.suppress(Exception):
                await session.rollback()
            try:
                _audit(
                    session,
                    actor_sub=decided_by_actor_id,
                    action="proposal.apply_indeterminate_commit_failed",
                    detail={
                        "hold_id": str(hold_id),
                        "target_id": target_id,
                        "error": _truncate_proposal_string(str(commit_exc), 500),
                    },
                )
                await session.commit()
            except asyncio.CancelledError as cancel_err:
                with contextlib.suppress(Exception, asyncio.CancelledError):
                    await session.rollback()
                raise cancel_err from commit_exc
            except Exception:
                # If the DB connection is dead, persisting an audit row to the DB
                # cannot succeed. The primary durable signal is the structured server
                # WARNING log above, captured by centralized log infrastructure. The hold
                # row in Postgres remains safely non-terminal at status="applying".
                with contextlib.suppress(Exception):
                    await session.rollback()

            if cancelled_exc is not None:
                raise cancelled_exc from commit_exc
            return None
    elif is_stale:
        hold.status = "stale"
        hold.decision_note = _stale_decision_note(decision_note)
        stale_detail: dict[str, Any] = {"hold_id": str(hold_id), "target_id": target_id}
        if decision_reason_code is not None:
            stale_detail["decision_reason_code"] = decision_reason_code
        _audit(
            session,
            actor_sub=decided_by_actor_id,
            action="proposal.stale",
            detail=stale_detail,
        )
    elif apply_error is not None:
        hold.status = "apply_failed"
        hold.apply_error = apply_error
        # Argus review round-6 B1: log the RAW (unsanitized) detail here,
        # not `apply_error` -- `apply_error` is already the caller-safe
        # message (a plugin-supplied `caller_error`/`ProposalTargetError.
        # detail`, or `_APPLY_ERROR_CANCELLED_MESSAGE` on a cancellation),
        # so logging it again would lose exactly the extra detail
        # (`log_detail`) the judge/fingerprint seam exists to keep
        # server-side while narrowing what the API returns.
        logger.warning(
            "proposal apply_failed for hold_id=%s target_id=%s: %s",
            hold_id,
            target_id,
            raw_apply_error,
        )
        apply_failed_detail: dict[str, Any] = {
            "hold_id": str(hold_id),
            "target_id": target_id,
            "error": raw_apply_error,
        }
        if decision_reason_code is not None:
            apply_failed_detail["decision_reason_code"] = decision_reason_code
        _audit(
            session,
            actor_sub=decided_by_actor_id,
            action="proposal.apply_failed",
            # Argus review round-7 suggestion: the audit log is internal-
            # only, with none of the caller-safety argument that justifies
            # narrowing the API response -- record raw_apply_error here,
            # not the sanitized constant, or this internal record loses
            # the same debugging detail the round-6 B1 fix was about.
            detail=apply_failed_detail,
        )
    else:
        hold.status = "applied"
        hold.applied_at = _now()
        hold.apply_error = None
        # Only set when judge.apply() actually returned a result -- never
        # overwrite with `None` (an applier with nothing structured to
        # report, e.g. one that only posts a comment, returns `result=None`,
        # and that must leave apply_result unset, not explicitly nulled,
        # same "only include if not None" convention _proposal_dict already
        # uses for applied_at/apply_error).
        if apply_result is not None:
            hold.apply_result = apply_result
        applied_detail: dict[str, Any] = {"hold_id": str(hold_id), "target_id": target_id}
        if decision_reason_code is not None:
            applied_detail["decision_reason_code"] = decision_reason_code
        _audit(
            session,
            actor_sub=decided_by_actor_id,
            action="proposal.applied",
            detail=applied_detail,
        )
    # Argus review round-9 B1: capture the terminal state this branch just
    # computed into local variables BEFORE the commit below, so the
    # recovery block on a commit failure can re-apply the SAME intended
    # values instead of discarding them and unconditionally overwriting
    # with "apply_failed" (see that block's own comment for why that was
    # wrong).
    terminal_status = hold.status
    terminal_apply_result = hold.apply_result
    terminal_apply_error = hold.apply_error
    terminal_raw_apply_error = raw_apply_error
    terminal_applied_at = hold.applied_at
    terminal_decision_note = hold.decision_note
    terminal_decision_reason_code = hold.decision_reason_code
    terminal_decided_at = hold.decided_at
    # Argus review round-6 suggestion: a SECOND cancellation delivered while
    # this terminal write (re-fetch through commit/refresh above and below)
    # is in flight could still strand the row at `expected_status`, the
    # same shape B1 fixed for the first one. Deliberately NOT wrapped in
    # `asyncio.shield` -- shielding would run this write in a separate Task
    # while still sharing `session` (a single `AsyncSession` is not safe to
    # use concurrently from two Tasks: SQLAlchemy's asyncio session has no
    # internal locking, so if this awaiting coroutine's OWN cancellation
    # propagates past the shield -- which `asyncio.shield` does NOT
    # prevent, only the inner task's cancellation is prevented -- while the
    # caller's `async with get_session_factory()()` context manager then
    # closes `session` on its way out, the still-running shielded write
    # would race a closing connection. A double-cancellation landing in
    # this exact multi-await window is rare enough (requires two
    # `task.cancel()` calls in quick succession, or a watchdog racing a
    # client disconnect) that this documents the residual gap rather than
    # trading it for a session-safety hazard that would apply on every
    # single decide.
    try:
        await session.commit()
    except asyncio.CancelledError:
        raise
    except Exception as commit_exc:
        # If the terminal commit fails (e.g. database error or serialization
        # issue), roll back and attempt to re-apply the SAME terminal state
        # captured above rather than discarding it (Argus review round-9
        # B1): unconditionally overwriting with "apply_failed" here would
        # silently downgrade a genuine "applied" outcome whose external
        # write already succeeded -- a caller seeing that false failure
        # would retry and duplicate the write -- and would re-stamp the
        # ORIGINAL (pre-staleness-check) `decision_note` onto a "stale" row
        # instead of the honest `_stale_decision_note` text.
        logger.warning(
            "proposal terminal commit failed for hold_id=%s target_id=%s: %s; "
            "attempting recovery to %s to avoid stranding row",
            hold_id,
            target_id,
            commit_exc,
            terminal_status,
            exc_info=True,
        )
        await session.rollback()
        try:
            recovery_hold = await _find_proposal_hold(session, hold_id, for_update=True)
            if recovery_hold is not None and recovery_hold.status == expected_status:
                recovery_hold.status = terminal_status
                # Argus review round-9 S1: preserve a genuine, already-
                # computed `apply_error` (a real plugin `caller_error` or
                # `_APPLY_ERROR_CANCELLED_MESSAGE`) rather than replacing it.
                recovery_hold.apply_error = terminal_apply_error
                if terminal_apply_result is not None:
                    recovery_hold.apply_result = terminal_apply_result
                recovery_hold.applied_at = terminal_applied_at
                recovery_hold.decision_source = decision_source
                recovery_hold.decided_by_actor_id = decided_by_actor_id
                recovery_hold.decided_at = terminal_decided_at
                recovery_hold.decision_note = terminal_decision_note
                recovery_hold.decision_reason_code = terminal_decision_reason_code
                audit_action = {
                    "applied": "proposal.applied",
                    "stale": "proposal.stale",
                }.get(terminal_status, "proposal.apply_failed")
                audit_detail: dict[str, Any] = {
                    "hold_id": str(hold_id),
                    "target_id": target_id,
                }
                if terminal_status == "apply_failed":
                    audit_detail["error"] = terminal_raw_apply_error
                if terminal_decision_reason_code is not None:
                    audit_detail["decision_reason_code"] = terminal_decision_reason_code
                _audit(
                    session,
                    actor_sub=decided_by_actor_id,
                    action=audit_action,
                    detail=audit_detail,
                )
                await session.commit()
                await session.refresh(recovery_hold)
                result = _proposal_dict(recovery_hold)
                # Argus review round-9 B2: every OTHER return path in this
                # function re-raises a cancellation caught earlier before
                # returning (see the early-return above and the normal
                # return below) -- a caller cancelled mid-apply is owed a
                # cancelled task regardless of which return path fires;
                # this recovery path must honor the same invariant instead
                # of silently swallowing it.
                if cancelled_exc is not None:
                    raise cancelled_exc
                return result
        except Exception as recovery_exc:
            logger.warning(
                "proposal recovery commit also failed for hold_id=%s target_id=%s: %s; "
                "attempting last-ditch %s write to avoid stranding row",
                hold_id,
                target_id,
                recovery_exc,
                terminal_status,
                exc_info=True,
            )
            await session.rollback()
            try:
                last_ditch_hold = await _find_proposal_hold(session, hold_id, for_update=True)
                if last_ditch_hold is not None and last_ditch_hold.status == expected_status:
                    last_ditch_audit_action: str
                    last_ditch_audit_detail: dict[str, Any]
                    if terminal_status == "apply_failed":
                        # No successful external write to protect here --
                        # the minimal board-owned failure write (Argus
                        # review round-9 S1's original shape) is correct
                        # as-is.
                        last_ditch_hold.status = "apply_failed"
                        last_ditch_hold.apply_error = _APPLY_ERROR_BOARD_COMMIT_FAILURE_MESSAGE
                        last_ditch_hold.applied_at = None
                        last_ditch_hold.apply_result = None
                        last_ditch_audit_action = "proposal.apply_failed"
                        last_ditch_audit_detail = {
                            "hold_id": str(hold_id),
                            "target_id": target_id,
                            "error": _APPLY_ERROR_BOARD_COMMIT_FAILURE_MESSAGE,
                        }
                        if terminal_decision_reason_code is not None:
                            last_ditch_audit_detail["decision_reason_code"] = (
                                terminal_decision_reason_code
                            )
                    else:
                        # Argus review round-4 B2: `terminal_status` is
                        # "applied" or "stale" here -- judge.apply() (or
                        # the fingerprint check) already produced a REAL
                        # outcome, and the recovery commit above just
                        # tried, and failed, to persist that same outcome.
                        # Retry that SAME write here (identical to the
                        # recovery block above) rather than downgrading it
                        # to a false "apply_failed": the dedup check only
                        # blocks resubmission for pending/applying status,
                        # so a caller retrying after seeing a false
                        # apply_failed could trigger a genuine duplicate
                        # external write.
                        last_ditch_hold.status = terminal_status
                        last_ditch_hold.apply_error = terminal_apply_error
                        if terminal_apply_result is not None:
                            last_ditch_hold.apply_result = terminal_apply_result
                        last_ditch_hold.applied_at = terminal_applied_at
                        last_ditch_hold.decision_source = decision_source
                        last_ditch_hold.decided_by_actor_id = decided_by_actor_id
                        last_ditch_hold.decided_at = terminal_decided_at
                        last_ditch_hold.decision_note = terminal_decision_note
                        last_ditch_hold.decision_reason_code = terminal_decision_reason_code
                        last_ditch_audit_action = {
                            "applied": "proposal.applied",
                            "stale": "proposal.stale",
                        }.get(terminal_status, "proposal.apply_failed")
                        last_ditch_audit_detail = {"hold_id": str(hold_id), "target_id": target_id}
                        if terminal_decision_reason_code is not None:
                            last_ditch_audit_detail["decision_reason_code"] = (
                                terminal_decision_reason_code
                            )
                    _audit(
                        session,
                        actor_sub=decided_by_actor_id,
                        action=last_ditch_audit_action,
                        detail=last_ditch_audit_detail,
                    )
                    await session.commit()
            except asyncio.CancelledError:
                raise
            except Exception as last_ditch_exc:
                logger.error(
                    "proposal last-ditch commit also failed for hold_id=%s target_id=%s: %s; "
                    "row %s stranded at applying",
                    hold_id,
                    target_id,
                    last_ditch_exc,
                    hold_id,
                    exc_info=True,
                )
                await session.rollback()
            # Argus review round-9 S2: chain `recovery_exc` explicitly
            # (ruff B904) rather than suppressing it with `from None` --
            # if this SECOND commit raised a DIFFERENT error, that error
            # must stay visible in logs/tracebacks instead of vanishing
            # silently.
            if cancelled_exc is not None:
                raise cancelled_exc from recovery_exc
            raise commit_exc from recovery_exc
        # Argus review round-4 suggestion: this fallthrough is only
        # reached when `recovery_hold` was concurrently resolved by
        # another writer (or vanished) -- nothing was mutated on this
        # iteration, but the `FOR UPDATE` re-fetch above still opened a
        # fresh transaction (the `session.rollback()` before that `try`
        # ended the terminal commit's own transaction). Roll that back
        # explicitly too, matching every other exit path in this function,
        # rather than relying on the caller's `async with` session context
        # manager to close (and implicitly roll back) it later.
        await session.rollback()
        if cancelled_exc is not None:
            raise cancelled_exc from commit_exc
        raise commit_exc
    # `updated_at`'s onupdate=text("now()") (models.py) leaves the ORM
    # attribute expired after this UPDATE's commit -- `_proposal_dict`
    # reads it, so this refresh (consolidated here for every caller of
    # this helper, rather than duplicated at each call site) is required,
    # unlike `decide_hold`'s `_hold_dict`, which never touches it.
    await session.refresh(hold)
    result = _proposal_dict(hold)
    if cancelled_exc is not None:
        # The terminal write above completed successfully despite the
        # cancellation -- the hold is NOT stranded -- but the caller's
        # task was still asked to cancel, and cooperative cancellation
        # means honoring that after cleanup, not silently returning a
        # normal result as if nothing happened.
        raise cancelled_exc
    return result


async def decide_proposal(
    session: AsyncSession,
    *,
    approver_sub: str,
    hold_id: uuid.UUID,
    decision: str,
    decision_note: str | None,
    decision_reason_code: str | None = None,
    judge: ProposalJudge,
    decision_source: str = "human",
    relayed_by_sub: str | None = None,
) -> dict[str, Any]:
    """``POST /proposals/{hold_id}/decide`` (main.py, non-MCP,
    interactive+owner-gated -- TECH-5873). ``decision`` is ``"approve"`` or
    ``"reject"``.

    Auth/ownership/anti-enumeration posture is a direct mirror of
    ``decide_hold``: unknown hold or a caller whose verified sub doesn't
    match the hold's own ``owner_sub`` snapshot both raise the uniform
    ``AccessDeniedError`` (-> 404 at the HTTP layer) -- never a distinct
    error for one vs. the other. Bots can never reach this at all: the
    HTTP layer gates this route on the same interactive-only token check
    ``decide_hold`` uses (``main._authenticate_approval_caller``), which
    structurally rejects every agent-jwt token regardless of scope -- this
    is what makes a bot self-approving its own proposal impossible, not a
    same-sub comparison here (a bot has no interactive identity to match
    ``owner_sub`` with in the first place).

    Idempotent on an already-``"applied"`` hold: returns the existing
    applied state as-is, without re-running the judge/apply/decision
    logic, and without a second Linear write -- a retried decide call
    (client timeout + retry, double-click, etc.) must never double-apply.
    Any OTHER non-``"pending"`` status (``"applying"``/``"rejected"``/
    ``"applied"`` already handled above/``"apply_failed"``/``"stale"``)
    raises ``HoldAlreadyDecidedError`` -- ``"applying"`` specifically means
    a concurrent decide call (or the auto-judge) has already CLAIMED this
    hold and is mid-flight on its own external Linear round-trip (Argus
    review round-2 B1) -- unlike the other statuses in this list, it is
    not a genuinely terminal outcome, but it is equally non-retryable
    THROUGH THIS CALL: this caller must not wait on or retry against the
    other in-flight decide, it simply never got to decide anything (Argus
    review round-3 S9 -- an earlier version of this docstring claimed
    ``"pending"`` was the only status reachable here, which stopped being
    true the moment `"applying"` became a real, persisted, observable
    status a second caller's own ``FOR UPDATE`` can land on). Every OTHER
    non-``"pending"`` status IS a terminal-but-not-safely-retryable
    outcome; a fresh proposal resubmission is required to retry them, not
    a second decide call on the same hold (out of scope for this ticket).
    ``"approved"`` is never one of the statuses a decide call can observe
    here at all -- it is a transient in-memory verdict that resolves
    synchronously (to ``"applying"`` and then a terminal status) wherever
    it's produced (here, or in ``create_proposal``'s auto-judge path) and
    is never itself persisted (see ``PROPOSAL_HOLD_STATUSES``'s
    state-machine comment in ``models.py``, Argus review B1/B6).

    ``reject`` requires a non-empty ``decision_note`` unless a
    ``decision_reason_code`` other than ``"other"`` is supplied (enforced
    here too, defense-in-depth against the HTTP-layer check in
    ``main.decide_proposal_route``) and never touches the target system.

    ``approve`` first CLAIMS the row by writing ``status="applying"``
    (plus decision fields) and committing -- releasing the `FOR UPDATE`
    lock acquired above BEFORE the ~10s external calls (Argus review S1),
    while also closing a double-write race a second concurrent decide call
    could otherwise hit (Argus review round-2 B1): once claimed, a second
    caller sees ``"applying"``, not ``"pending"``, and raises
    ``HoldAlreadyDecidedError`` itself without ever reaching
    ``judge.apply()``. It then delegates to
    ``_apply_or_finalize_proposal_hold``, which re-fetches the target's
    current state via ``judge.fingerprint()`` and compares it against
    ``hold.target_fingerprint`` (the fingerprint ``create_proposal``
    computed server-side at submission time) BEFORE writing anything. A
    mismatch means the target drifted since submission -- sets
    ``status="stale"`` and returns without ever calling ``judge.apply()``.
    A match proceeds to the actual write; success sets ``status="applied"``
    (and ``applied_at``); an ``applied=False``/``FINGERPRINT_UNAVAILABLE``
    outcome from EITHER call (Argus review round-2 B2) sets
    ``status="apply_failed"`` with ``apply_error`` populated instead of
    propagating -- both are normal, queryable outcomes of this endpoint,
    not exceptions raised to the caller. In the vanishingly unlikely event
    something else resolves the hold between this call's claim and the
    helper's own re-check, this raises ``HoldAlreadyDecidedError`` (409)
    rather than returning the concurrent winner's result as a 200 (Argus
    review round-2 S4) -- this call never got to decide anything.
    """
    hold = await _find_proposal_hold(session, hold_id, for_update=True)
    if hold is None:
        await _deny(
            session,
            actor_sub=approver_sub,
            action="denied.unknown_proposal_hold",
            detail={"attempted_hold_id": str(hold_id)},
        )
    required_owners = _cross_brain_required_owners(hold)
    if approver_sub not in required_owners:
        await _deny(
            session,
            actor_sub=approver_sub,
            action="denied.proposal_hold_not_owner",
            detail={"attempted_hold_id": str(hold_id)},
        )

    if hold.status == "applied":
        # Idempotent no-op: a retry of an already-successful apply must
        # never re-run the write, let alone double-write.
        await session.commit()
        return _proposal_dict(hold)
    if hold.status != "pending":
        await session.commit()
        raise HoldAlreadyDecidedError(hold.status)
    if hold.kind in EXTERNALLY_RESOLVED_PROPOSAL_KINDS:
        # TECH-9214: the owner is not the reviewer of this kind.
        await session.commit()
        raise ProposalDecisionValidationError(
            f"{hold.kind} proposals are decided by their external reviewers, not by the owner"
        )

    if decision_reason_code is not None and (
        not isinstance(decision_reason_code, str)
        or decision_reason_code not in DECISION_REASON_CODES
    ):
        raise ProposalDecisionValidationError(
            f"decision_reason_code must be one of {DECISION_REASON_CODES!r}"
        )

    if decision == "reject":
        has_note = isinstance(decision_note, str) and bool(decision_note.strip())
        has_code = decision_reason_code is not None and decision_reason_code != "other"
        if not (has_note or has_code):
            raise ProposalDecisionValidationError(
                "decision_note is required and must be non-empty to reject "
                "unless a decision_reason_code other than 'other' is supplied"
            )
        hold.status = "rejected"
        hold.decision_source = decision_source
        hold.decided_by_actor_id = approver_sub
        hold.decided_at = _now()
        hold.decision_note = decision_note
        hold.decision_reason_code = decision_reason_code
        reject_detail: dict[str, Any] = {"hold_id": str(hold_id)}
        if relayed_by_sub is not None:
            reject_detail["decision_source"] = decision_source
            reject_detail["relayed_by_sub"] = relayed_by_sub
        if decision_reason_code is not None:
            reject_detail["decision_reason_code"] = decision_reason_code
        _audit(
            session,
            actor_sub=approver_sub,
            action="proposal.reject",
            detail=reject_detail,
        )
        await session.commit()
        # `updated_at`'s onupdate=text("now()") (models.py) means the ORM
        # can't know the server-computed value without a refresh -- the
        # attribute is left expired after this UPDATE's commit, and
        # `_proposal_dict` reads it, so (unlike `decide_hold`'s `_hold_dict`,
        # which never touches `updated_at`) this refresh is NOT redundant.
        await session.refresh(hold)
        return _proposal_dict(hold)

    # decision == "approve" (main.py's route already restricts `decision`
    # to these two values before calling in).
    if hold.cross_brain is not None:
        # TECH-7665: every required owner must approve before anything applies.
        # Record this owner's approval (re-approving is an idempotent no-op);
        # only the last outstanding approval falls through to the claim below.
        approvals = list(hold.approvals or [])
        if not any(a.get("sub") == approver_sub for a in approvals):
            approval_entry: dict[str, Any] = {
                "sub": approver_sub,
                "at": _now().isoformat(),
                "note": decision_note,
            }
            if decision_reason_code is not None:
                approval_entry["reason_code"] = decision_reason_code
            approvals.append(approval_entry)
            hold.approvals = approvals
            partial_detail: dict[str, Any] = {"hold_id": str(hold_id)}
            if relayed_by_sub is not None:
                partial_detail["decision_source"] = decision_source
                partial_detail["relayed_by_sub"] = relayed_by_sub
            if decision_reason_code is not None:
                partial_detail["decision_reason_code"] = decision_reason_code
            _audit(
                session,
                actor_sub=approver_sub,
                action="proposal.approve_partial",
                detail=partial_detail,
            )
        if not all(any(a.get("sub") == r for a in approvals) for r in required_owners):
            await session.commit()
            await session.refresh(hold)
            return _proposal_dict(hold)
    # Argus review S1: commit now
    # to release the `FOR UPDATE` lock acquired above BEFORE
    # ``_apply_or_finalize_proposal_hold``'s ~10s external HTTP calls --
    # holding a row lock across those would let a handful of concurrent
    # slow approves saturate the whole connection pool. Argus review
    # round-2 B1: rather than just committing the read-only ``"pending"``
    # state, CLAIM the row (write ``status="applying"``) before
    # releasing the lock -- this is what stops a second concurrent
    # decide call (or the auto-judge, in principle) for this SAME hold
    # from also reaching the applier before either call's terminal write.
    # TECH-8080 PR10: Never perform slow I/O between proposal_holds writes and commit;
    # the per-bot counter row lock in proposal_bot_log_seq is held until commit.
    hold.status = "applying"
    hold.decision_source = decision_source
    hold.decided_by_actor_id = approver_sub
    hold.decided_at = _now()
    hold.decision_note = decision_note
    hold.decision_reason_code = decision_reason_code
    await session.commit()
    # By design: this dispatches straight to ``judge.apply()`` and never
    # re-runs ``judge.judge()`` -- the plugin-owned auto-approval
    # verdict/rule -- that would otherwise gate an auto-approval. See
    # DESIGN.md's decide/apply section, and the RH plugin's own rule
    # docstrings, for the concrete lanes this bypasses (e.g. an approved
    # ``assign_ticket`` applying with no re-verification, per TECH-6153's
    # confirmed deliberate tradeoff). A human approving here IS the final
    # authority this whole human-in-the-loop escape hatch exists for; it
    # deliberately bypasses every judge-level check, not just the
    # fingerprint/staleness one below.
    result = await _apply_or_finalize_proposal_hold(
        session,
        hold_id=hold_id,
        expected_status="applying",
        decided_by_actor_id=approver_sub,
        decision_source=decision_source,
        decision_note=decision_note,
        decision_reason_code=decision_reason_code,
        judge=judge,
    )
    if result is not None:
        return result
    # Another decide call (or, in principle, an auto-judge re-approval)
    # already resolved this hold while the Linear round-trip above was in
    # flight. Argus review round-2 S4: the design/docstring above say a
    # non-"pending" terminal status raises 409, so route this the same
    # way rather than silently returning 200 with the concurrent winner's
    # result -- the CALLER (this decide call) never got to decide
    # anything; someone else already did.
    resolved = await _find_proposal_hold(session, hold_id)
    if resolved is None:
        raise AssertionError("invariant violation: hold vanished between decide calls")
    await session.commit()
    raise HoldAlreadyDecidedError(resolved.status)


DECIDE_DELEGATED_KINDS_ENV = "PROPOSAL_DECIDE_DELEGATED_KINDS"
DEFAULT_DECIDE_DELEGATED_KINDS = ("linear_progress_update", "arcana_source_add")


def decide_delegated_kinds() -> frozenset[str]:
    """Kinds a service may decide on a person's behalf (TECH-11295). Read on
    every call from ``PROPOSAL_DECIDE_DELEGATED_KINDS`` (comma separated);
    unset means the default pair, set-but-empty means none. ``arcana_source_add``
    is further limited to own-brain proposals by ``decide_proposal_delegated``."""
    raw = os.environ.get(DECIDE_DELEGATED_KINDS_ENV)
    if raw is None:
        return frozenset(DEFAULT_DECIDE_DELEGATED_KINDS)
    return frozenset(entry.strip() for entry in raw.split(",") if entry.strip())


async def _refuse_delegated(
    session: AsyncSession,
    *,
    actor_sub: str,
    code: str,
    detail: dict[str, Any],
) -> NoReturn:
    _audit(
        session,
        actor_sub=actor_sub,
        action=f"denied.proposal_decide_delegated_{code}",
        detail=detail,
    )
    await session.commit()
    raise DelegatedDecisionRefusedError(code)


async def decide_proposal_delegated(
    session: AsyncSession,
    *,
    relayed_by_sub: str,
    on_behalf_of_email: str,
    hold_id: uuid.UUID,
    decision: str,
    decision_note: str | None,
    decision_reason_code: str | None,
    expected_content_digest: str,
    judge: ProposalJudge,
) -> dict[str, Any]:
    """``POST /proposals/{hold_id}/decide-delegated`` (TECH-11295): a service
    identity (``relayed_by_sub``) records the decision of the person
    ``on_behalf_of_email``. In order: the SAME owner check ``decide_proposal``
    applies, with the person as the deciding identity (uniform
    ``AccessDeniedError`` otherwise); the per-kind allowlist and own-brain
    rule (``DelegatedDecisionRefusedError("kind_not_delegable")``); the
    content digest (``"content_changed"``, no state change); then
    ``decide_proposal`` itself with ``decision_source="human_delegated"``,
    so idempotency (an applied hold returns its outcome, never re-applied),
    the fingerprint check and apply are the human path's. Every refusal and
    the accepted decision are audited with ``relayed_by_sub``."""
    hold = await _find_proposal_hold(session, hold_id, for_update=True)
    if hold is None:
        await _deny(
            session,
            actor_sub=relayed_by_sub,
            action="denied.unknown_proposal_hold",
            detail={"attempted_hold_id": str(hold_id), "surface": "decide_delegated"},
        )
    wanted = on_behalf_of_email.strip().casefold()
    person = next((o for o in _cross_brain_required_owners(hold) if o.casefold() == wanted), None)
    if person is None:
        await _deny(
            session,
            actor_sub=relayed_by_sub,
            action="denied.proposal_hold_not_owner",
            detail={"attempted_hold_id": str(hold_id), "surface": "decide_delegated"},
        )
    cross_brain = hold.cross_brain is not None
    if hold.kind not in decide_delegated_kinds() or cross_brain:
        await _refuse_delegated(
            session,
            actor_sub=relayed_by_sub,
            code="kind_not_delegable",
            detail={"hold_id": str(hold_id), "kind": hold.kind, "cross_brain": cross_brain},
        )
    digest = proposal_content_digest(hold.kind, hold.action, hold.rationale)
    if not hmac.compare_digest(digest, expected_content_digest):
        await _refuse_delegated(
            session,
            actor_sub=relayed_by_sub,
            code="content_changed",
            detail={"hold_id": str(hold_id), "kind": hold.kind},
        )
    if hold.status == "pending":
        _audit(
            session,
            actor_sub=person,
            action="proposal.decide_delegated",
            detail={
                "hold_id": str(hold_id),
                "decision": decision,
                "kind": hold.kind,
                "relayed_by_sub": relayed_by_sub,
                "on_behalf_of": person,
                "content_digest": digest,
            },
        )
    return await decide_proposal(
        session,
        approver_sub=person,
        hold_id=hold_id,
        decision=decision,
        decision_note=decision_note,
        decision_reason_code=decision_reason_code,
        judge=judge,
        decision_source="human_delegated",
        relayed_by_sub=relayed_by_sub,
    )


MAX_SERVICE_READ_IDS = 50


def _service_read_display_action(kind: str, action: Any) -> dict[str, Any]:
    """The fields a person is shown for a delegable kind and nothing else: for
    ``arcana_source_add`` only the filename and the first non-empty line of the
    content; for ``linear_progress_update`` the action type, target and comment."""
    a = action if isinstance(action, dict) else {}
    if kind == "linear_progress_update":
        return {
            k: a[k] for k in ("action_type", "target_id", "comment") if isinstance(a.get(k), str)
        }
    out: dict[str, Any] = {}
    if isinstance(a.get("filename"), str):
        out["filename"] = a["filename"]
    content = a.get("content")
    if isinstance(content, str):
        first = next((ln for ln in content.split("\n") if ln.strip()), "")
        out["content"] = first[:300]
    return out


async def read_proposals_for_service(
    session: AsyncSession, *, hold_ids: Sequence[uuid.UUID]
) -> list[dict[str, Any]]:
    """``POST /proposals/service-read`` (TECH-11295): per-id state for the
    delegated-decision service. One entry per requested id, in order; an
    unknown id is ``{"id", "found": false, "error": "not_found"}``. Every found
    entry has ``proposal_id``, ``kind``, ``status``, ``delegable``. Only a
    delegable kind adds ``content_digest``, timestamps, ``cross_brain``
    (a flag), ``decision_source`` (once decided) and the display ``action``.
    Never returns the decider, notes, owner or a non-delegable kind's content."""
    unique = list(dict.fromkeys(hold_ids))
    rows = (
        (await session.execute(select(ProposalHold).where(ProposalHold.id.in_(unique))))
        .scalars()
        .all()
    )
    by_id = {r.id: r for r in rows}
    allowed = decide_delegated_kinds()
    out: list[dict[str, Any]] = []
    for hid in hold_ids:
        hold = by_id.get(hid)
        if hold is None:
            out.append({"id": str(hid), "found": False, "error": "not_found"})
            continue
        delegable = hold.kind in allowed and hold.cross_brain is None
        entry: dict[str, Any] = {
            "proposal_id": str(hold.id),
            "kind": hold.kind,
            "status": hold.status,
            "delegable": delegable,
        }
        if hold.kind in allowed:
            entry["cross_brain"] = hold.cross_brain is not None
        if delegable:
            entry["content_digest"] = proposal_content_digest(
                hold.kind, hold.action, hold.rationale
            )
            entry["created_at"] = _iso(hold.created_at)
            entry["updated_at"] = _iso(hold.updated_at)
            if hold.decided_at is not None:
                entry["decided_at"] = _iso(hold.decided_at)
            if hold.decision_source is not None:
                entry["decision_source"] = hold.decision_source
            entry["action"] = _service_read_display_action(hold.kind, hold.action)
        out.append(entry)
    return out


async def post_message(
    session: AsyncSession,
    *,
    actor_sub: str,
    sender_agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    message_type: str,
    payload: dict[str, Any],
    ownership_client: OwnershipClient,
    risk_scorer: RiskScorer,
    auto_approver: AutoApprover,
    notifier: ApprovalNotifier,
    docs_verifier: DocsVerifier,
    schema_version: int = 1,
    owner_sub_claim: str | None = None,
    review_reason: str | None = None,
) -> Message | ApprovalHold:
    """Append a schema-validated message; apply state-machine side effects.

    ``review_reason`` (TECH-5786): when the sender supplies a non-empty,
    non-whitespace-only reason, the message is diverted to a hold
    unconditionally, overriding whatever the injected ``risk_scorer``
    verdict would otherwise be -- including in an ``internal`` conversation,
    where the scorer structurally never returns non-``None`` on its own. An
    empty or whitespace-only ``review_reason`` is treated the same as
    ``None`` -- it does not force a hold. The scorer still runs first (for
    its other, unconditional side effect -- ``_enforce_message_type_accepted``
    -- and so its own verdict can be recorded in the hold's audit detail for
    context), but its ``risk_reason`` return value is discarded in favor of
    ``AGENT_REQUESTED_RISK_REASON`` once a ``review_reason`` is present. The
    resulting hold's ``AutoApprover`` review always structurally escalates
    to a human regardless of the configured ``AutoApprover``'s own verdict
    -- see ``_divert_high_risk_message``'s override of ``decision.cleared``.

    Requires ``sender_agent_id`` to be a board-active agent (uniform denial
    otherwise) AND a currently-``active`` participant on ``conversation_id``
    (same uniform denial, identical whether the conversation doesn't
    exist, the sender was never invited, is still ``invited``, or has
    ``left``/``declined`` — DESIGN.md §4/§8's anti-enumeration rule).

    ``seq`` is assigned under ``SELECT ... FOR UPDATE`` on the conversation
    row (acquired while loading the participant), so concurrent posters to
    the same conversation serialize and every seq is gapless and race-safe.

    Boundary-crossing (DESIGN.md §9 Axis 2, ``_check_boundary_crossing``,
    scored by the injected ``risk_scorer``) is checked right after payload
    validation, so an unregistered ``(message_type, schema_version)`` pair
    is denied via ``_deny_bad_schema``'s audit trail first, rather than
    scored at all: an ``asymmetric`` conversation diverts a barrier-
    sensitive message (e.g. ``note``) that would cross an ownership
    boundary for the sender into an ``approval_holds`` row, audited as
    ``approval.hold`` (or, if the scorer itself fails, denied and audited
    as ``denied.risk_unscored``).

    Side effects: ``confirm``/``task_complete`` transition the conversation
    to ``completed``; ``decline`` sets the sender's OWN participant status
    to ``declined`` and, only once every non-owner participant is now
    ``declined`` (``_all_non_owners_declined``), transitions the
    conversation to ``canceled``; ``task_decline``/``task_cancel``
    transition the conversation to ``canceled`` unconditionally (each is
    sender-role-restricted to a single role, so one post is always
    decisive — see ``_require_message_sender_role``).

    Raises ``RateLimitExceededError`` past the per-sender-per-conversation
    hourly cap OR the board-level per-sender-across-all-conversations hourly
    cap (``_enforce_sender_global_rate_limit``, board-level defense-in-depth
    against a sender spraying messages across many conversations to evade
    the per-conversation cap); ``InvalidConversationStateError`` if
    ``message_type`` is not legal in the conversation's current state
    (state-machine violation, including after lazy expiry);
    ``AccessDeniedError`` (uniform) if ``message_type`` is sender-role-
    restricted and the sender's role doesn't match;
    ``schemas.PayloadValidationError`` if ``payload`` fails schema
    validation, or if a ``needs_clarification``'s ``about_seq`` does not
    reference an existing prior message; ``ConversationArchivedError``
    (TECH-5887) if the conversation has been archived
    (``comms_archive_conversation``) -- checked first, before every other
    gate.
    """
    sender = await _require_active_agent(session, actor_sub=actor_sub, agent_id=sender_agent_id)
    conversation, participant = await _load_participant_for_transition(
        session,
        actor_sub=actor_sub,
        agent_id=sender_agent_id,
        conversation_id=conversation_id,
        required_status="active",
        for_update=True,
    )

    # TECH-5887: an archived conversation accepts no new messages at all --
    # checked before every other gate (system-message-type, rate limits,
    # state-machine legality) so a post into an archived conversation always
    # surfaces the specific, actionable ConversationArchivedError rather
    # than being folded into (or masked by) any of those other denials.
    if conversation.archived_at is not None:
        await _deny_archived(
            session,
            actor_sub=actor_sub,
            agent_id=sender_agent_id,
            conversation_id=conversation.id,
            action="denied.archived.post_message",
        )

    # An agent may never post the service-synthesized marker type directly
    # (TECH-5389 PR2 §6) -- checked early, before rate limits, so forging
    # an attempt doesn't consume rate-limit budget.
    await _deny_if_system_message_type(
        session,
        actor_sub=actor_sub,
        agent_id=sender_agent_id,
        conversation_id=conversation.id,
        message_type=message_type,
    )

    await _enforce_message_rate_limit(
        session, actor_sub=actor_sub, sender_agent_id=sender_agent_id, conversation=conversation
    )
    await _enforce_sender_global_rate_limit(
        session, actor_sub=actor_sub, sender_agent_id=sender_agent_id
    )

    if not is_message_legal(conversation.state, message_type):
        await _deny_bad_state(
            session,
            actor_sub=actor_sub,
            agent_id=sender_agent_id,
            conversation_id=conversation.id,
            current_state=conversation.state,
            message_type=message_type,
        )

    await _require_message_sender_role(
        session,
        actor_sub=actor_sub,
        sender_agent_id=sender_agent_id,
        conversation_id=conversation.id,
        message_type=message_type,
        sender_role=participant.role,
    )

    try:
        validated = validate_payload(message_type, schema_version, payload)
    except PayloadValidationError as exc:
        await _deny_bad_schema(
            session,
            actor_sub=actor_sub,
            agent_id=sender_agent_id,
            conversation_id=conversation.id,
            message_type=message_type,
            exc=exc,
        )

    # TECH-5998 (Argus round-3 BLOCKING fix): a "docs" message must clear
    # the same cheap, universal accepted_types capability gate
    # _check_boundary_crossing runs below *before* it's allowed to reach
    # _verify_docs_message -- otherwise a sender could repeatedly trigger
    # the (potentially expensive, cross-account) verifier against a target
    # that never declared "docs" support, getting DocsVerificationFailedError
    # instead of the cheaper denied.message_type_not_accepted, and paying
    # verifier cost for a request that was always going to be rejected.
    # Mirrors start_conversation's identical ordering (Argus round-1
    # SUGGESTION, already applied there). _fetch_boundary_participants is
    # the same query _check_boundary_crossing runs below -- called again
    # there is an accepted, docs-only extra round-trip, not a correctness
    # issue: _enforce_message_type_accepted's own denial path returns
    # NoReturn, so a rejection here never reaches that second call.
    if message_type == "docs":
        _other_ids, capability_others, _participants = await _fetch_boundary_participants(
            session, sender_agent_id=sender_agent_id, conversation_id=conversation.id
        )
        await _enforce_message_type_accepted(
            session,
            actor_sub=actor_sub,
            sender_agent_id=sender_agent_id,
            conversation_id=conversation.id,
            other_agents=capability_others,
            message_type=message_type,
        )

    # TECH-5998: a docs message's own grounding/cleanliness verification
    # runs here -- after schema validation (so it always sees a
    # well-formed payload), but still before the risk scorer, matching
    # _deny_bad_schema's precedent of gating the scorer on an earlier,
    # more fundamental check first. No-ops for every message_type other
    # than "docs". See _verify_docs_message's own docstring for why this
    # is a distinct stage from _check_boundary_crossing below, not folded
    # into it.
    await _verify_docs_message(
        session,
        actor_sub=actor_sub,
        sender_agent_id=sender_agent_id,
        sender_sub=sender.sub,
        conversation_id=conversation.id,
        message_type=message_type,
        payload=validated,
        docs_verifier=docs_verifier,
    )

    # Validated above, not after: an unregistered (message_type,
    # schema_version) pair must go through _deny_bad_schema's audit trail
    # above, not reach the risk scorer at all -- DESIGN.md §8's "every
    # denial is audited" invariant.
    risk_reason, boundary_participants = await _check_boundary_crossing(
        session,
        actor_sub=actor_sub,
        sender_agent_id=sender_agent_id,
        conversation=conversation,
        message_type=message_type,
        schema_version=schema_version,
        ownership_client=ownership_client,
        risk_scorer=risk_scorer,
    )

    # TECH-5786: an explicit review_reason forces a hold regardless of the
    # scorer's own verdict (captured above as `risk_reason`, which may be
    # None -- e.g. always, structurally, in an `internal` conversation).
    # Overriding after the call, not skipping the call, so
    # _enforce_message_type_accepted (inside _check_boundary_crossing) still
    # runs unconditionally, and the scorer's own verdict is still available
    # to record in the hold's audit detail below.
    scorer_risk_reason = risk_reason
    # `review_reason.strip()`, not bare `is not None` (Argus round-1
    # BLOCKING catch): an empty or whitespace-only string is not a
    # meaningful reason, and forcing a hold on one is indistinguishable
    # from a legitimate request once recorded in the audit detail.
    review_reason_requested = review_reason is not None and review_reason.strip() != ""
    if review_reason_requested:
        risk_reason = AGENT_REQUESTED_RISK_REASON

    if risk_reason is not None:
        # Divert-not-deny (TECH-5389 PR2): a genuine high-risk verdict no
        # longer denies -- it is held for approval instead. The hold-
        # creation rate limit was never part of the divert-don't-deny
        # reversal, so it's still enforced here, before the hold itself
        # is created.
        await _deny_rate_limited_holds(
            session, actor_sub=actor_sub, sender_agent_id=sender_agent_id
        )
        # Must run before the hold insert: its own pending-hold check would
        # otherwise see this message's hold.
        task_reply = await _task_reply_fact(
            session,
            sender=sender,
            conversation=conversation,
            message_type=message_type,
            validated=validated,
            boundary_participants=boundary_participants,
            scorer_risk_reason=scorer_risk_reason,
            review_reason_requested=review_reason_requested,
        )
        result = await _divert_high_risk_message(
            session,
            actor_sub=actor_sub,
            conversation=conversation,
            sender_agent_id=sender_agent_id,
            owner_sub_claim=owner_sub_claim,
            owner_sub_fallback=sender.owner_sub,
            task_reply=task_reply,
            message_type=message_type,
            schema_version=schema_version,
            payload=validated,
            risk_reason=risk_reason,
            risk_scorer=risk_scorer,
            auto_approver=auto_approver,
            participants=boundary_participants,
            sender_sub=sender.sub,
            extra_audit_detail=(
                {
                    "review_reason": review_reason,
                    # Omitted when None (Argus round-1 SUGGESTION catch),
                    # not `"scorer_risk_reason": null` -- the key's presence
                    # would otherwise imply a risk reason was found when the
                    # scorer actually returned none (e.g. always, in an
                    # `internal` conversation).
                    **(
                        {"scorer_risk_reason": scorer_risk_reason}
                        if scorer_risk_reason is not None
                        else {}
                    ),
                }
                if review_reason_requested
                else None
            ),
        )
        await session.commit()
        if isinstance(result, ApprovalHold):
            await _fire_approval_notifier(
                session, hold=result, conversation=conversation, sender=sender, notifier=notifier
            )
        return result

    next_seq = (
        await session.execute(
            select(func.coalesce(func.max(Message.seq), 0)).where(
                Message.conversation_id == conversation.id
            )
        )
    ).scalar_one() + 1

    if message_type == "needs_clarification":
        about_seq = int(validated["about_seq"])
        if about_seq >= next_seq:
            await _deny_bad_schema(
                session,
                actor_sub=actor_sub,
                agent_id=sender_agent_id,
                conversation_id=conversation.id,
                message_type=message_type,
                exc=PayloadValidationError(
                    f"payload failed schema validation: about_seq: {about_seq} does not "
                    "reference a prior message in this conversation"
                ),
            )

    message = Message(
        conversation_id=conversation.id,
        seq=next_seq,
        sender_id=sender_agent_id,
        type=message_type,
        schema_version=schema_version,
        payload=validated,
    )
    session.add(message)
    await session.flush()
    _audit(
        session,
        actor_sub=actor_sub,
        action="message.post",
        agent_id=sender_agent_id,
        conversation_id=conversation.id,
        message_id=message.id,
        detail={"seq": next_seq, "message_type": message_type},
    )

    if message_type == "decline":
        participant.status = "declined"
        _audit(
            session,
            actor_sub=actor_sub,
            action="participant.decline",
            agent_id=sender_agent_id,
            conversation_id=conversation.id,
            detail={"reason": validated.get("reason")},
        )
        all_declined = await _all_non_owners_declined(session, conversation.id)
        new_state = resulting_conversation_state("decline", all_non_owners_declined=all_declined)
        if new_state is not None:
            conversation.state = new_state
            _audit(
                session,
                actor_sub=actor_sub,
                action="conversation.close",
                agent_id=sender_agent_id,
                conversation_id=conversation.id,
                detail={"new_state": new_state, "via": "decline"},
            )
    elif message_type in ("confirm", "task_complete", "task_decline", "task_cancel"):
        await _apply_message_state_transition(
            session,
            conversation=conversation,
            message_type=message_type,
            actor_sub=actor_sub,
            agent_id=sender_agent_id,
        )

    # TECH-9907: record wake events in this transaction, after every gate that
    # can deny (a denial commits whatever is staged). Only active participants
    # can read, so only they are recipients.
    await record_message_wake_events(
        session,
        conversation_id=conversation.id,
        seq=next_seq,
        message_type=message_type,
        payload=validated,
        sender_agent_id=sender_agent_id,
        recipient_agent_ids=[p.agent_id for p in boundary_participants if p.status == "active"],
        now=_now(),
    )
    await session.commit()
    return message


async def get_conversation(
    session: AsyncSession,
    *,
    actor_sub: str,
    caller_agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    since_seq: int | None = None,
    since: datetime | None = None,
    context_hours: int = GET_CONVERSATION_DEFAULT_CONTEXT_HOURS,
    mark_read: bool = True,
    max_bytes: int = MAX_BYTES_PER_GET_CONVERSATION,
) -> dict[str, Any]:
    """Combined read: conversation + participants + messages since ``since_seq``.

    An ``invited`` (not yet accepted) caller gets METADATA ONLY: the
    returned dict has ``"invited": True``, ``"has_more": False``, and an
    empty ``"messages"`` list — never any message content — and the
    caller's ``last_read_seq`` is NOT advanced (there is nothing to mark
    read). An ``active`` caller gets up to
    ``MAX_MESSAGES_PER_GET_CONVERSATION`` (500) messages from ``since_seq``
    onward, bounded by a 256 KiB serialized message-page budget
    (``MAX_BYTES_PER_GET_CONVERSATION``, TECH-9595). ``"has_more"`` signals
    a truncated page (whether truncated by count or by bytes); continue with
    ``since_seq=page_max_seq`` (the max seq actually IN this page), NOT
    ``since_seq=last_read_seq`` (TECH-5377 follow-up) -- ``last_read_seq``
    is the caller's persisted read cursor, which can already be ahead of
    a page returned for a `since_seq` below it (e.g. a deliberate re-read
    of older history): re-calling with the persisted cursor in that case
    would skip everything between this page's actual end and that cursor.
    ``last_read_seq`` itself is advanced to the max seq actually returned
    in THIS page (only if any messages were returned, and only forward --
    never regresses on an older-history re-read) — UNLESS ``mark_read`` is
    ``False`` (default ``True``, preserving every existing caller's
    behavior unchanged), in which case the read cursor is never ADVANCED.
    ``mark_read=False`` exists for
    ``providers.comms.conversation_resource`` (TECH-5903): an MCP resource
    read is conventionally idempotent/cacheable and may be silently
    re-fetched by a client (and, once Phase B subscriptions land,
    re-fetched on every notification) — advancing the read cursor as a
    side effect of what looks like a passive read would silently mark
    messages read and drop the conversation out of ``comms_inbox`` results
    on every such re-fetch. Every other aspect of the response (message
    content, ``has_more``, ``page_max_seq``, ``page_truncated_by_bytes``)
    is unaffected; the returned ``last_read_seq`` still reflects the
    caller's persisted cursor as of before this call. Note ``mark_read``
    gates ONLY the cursor advance below — it has no effect on
    ``_load_participant_for_read``'s unconditional lazy-expiry check (Argus
    round-2 SUGGESTION): if the conversation's deadline has already passed,
    ``conversation.state`` still flips to ``"expired"`` and is committed by
    this call regardless of ``mark_read``, exactly as it already does for
    every other read path in this module. A caller who is not a
    participant, or who previously left/declined, gets the uniform
    ``AccessDeniedError`` — identical to a non-existent conversation
    (DESIGN.md §4/§8).

    **TECH-9595 -- 256 KiB serialized message-page budget**:
    Paperclip enforces a hard 1,000,000-byte wire cap on remote MCP responses.
    Because FastMCP duplicates tool results in TextContent and
    structuredContent with text-escaping overhead, ``get_conversation``
    automatically limits returned messages to a 256 KiB serialized budget
    (``MAX_BYTES_PER_GET_CONVERSATION``), while retaining the 500-message
    count cap (``MAX_MESSAGES_PER_GET_CONVERSATION``).
    - Messages are packed as a contiguous prefix in ascending seq order.
    - Singleton rule: if the very first in-window message alone exceeds the
      byte budget, it is returned intact as a singleton to make progress
      and avoid pagination deadlock.
    - ``page_truncated_by_bytes`` is returned in the response dict for
      active callers (``True`` if in-window messages were truncated by the
      byte budget, ``False`` otherwise). Truncation of context messages
      does not set this flag.
    - ``has_more`` is ``True`` whenever more in-window messages remain,
      whether bounded by count (500) or by bytes (256 KiB).
    - ``page_max_seq`` and ``last_read_seq`` reflect only the returned
      in-window messages.
    - Context messages (see TECH-6197 below) receive only the leftover
      byte budget after in-window messages are packed (closest-to-``since``
      first, then returned in ascending seq order), and have no cursor or
      read-mark effects.

    **TECH-6197 -- ``since``/``context_hours`` (time-window default)**:
    ``since_seq`` alone is a *cursor* (an opaque "I've already seen up to
    here" continuation token); ``since``/``context_hours`` are a
    *timestamp* filter, layered underneath as an orthogonal AND'd bound
    on ``Message.created_at``. Distinguishing "omitted" from "explicitly
    0" for ``since_seq`` is why its default changed from ``0`` to
    ``None`` -- resolution:

    - Caller passes ``since`` (must be timezone-aware, else ``ValueError``):
      used directly as the timestamp lower bound. An also-explicit
      ``since_seq`` still applies too (AND'd), exactly as before.
    - Caller omits ``since`` but explicitly passes ``since_seq``
      (including ``since_seq=0``): NO timestamp bound is applied at all --
      this is the existing "continuation" pagination path and behaves
      identically to pre-TECH-6197 code (full history from that seq
      onward, no context-window concept in play).
    - Caller omits BOTH: a new default timestamp bound is applied
      automatically, ``since = now() - GET_CONVERSATION_DEFAULT_LOOKBACK_HOURS``
      (72h) -- this is the new default behavior for a plain, argument-free
      call. ``since_was_defaulted`` in the response distinguishes this
      case from an explicit ``since``. To get true full history on a
      fresh call, pass an explicitly old ``since`` (e.g. the epoch).

    **Anchor-triggered context window**: context is suppressed whenever
    ``since_seq`` is explicitly provided by the caller, even when ``since``
    is ALSO explicitly provided -- explicit ``since_seq`` (any value,
    including ``0``) is the sole signal that this is a continuation/
    pagination call, and no context band is ever pulled on that path.
    Context only applies when ``since_seq`` is entirely omitted (whether
    ``since`` is explicit or defaulted). Whenever a timestamp bound is in
    effect (explicit ``since`` OR the 72h default) AND ``since_seq`` was
    omitted, the "in-window" set is ``created_at >= since``. If the
    in-window set is non-empty, messages with
    ``since - context_hours <= created_at < since`` are ADDITIONALLY
    included and flagged ``"context": true`` (in-window messages carry no
    ``"context"`` key at all). If the in-window set is EMPTY, no context
    band is pulled and no messages are returned -- an anchor is required
    to trigger the context pull. Worked example with the 72h/24h
    defaults: messages at 70h-ago and 74h-ago -- BOTH returned (70h-ago is
    in-window; 74h-ago falls in the `[72h, 96h)` context band anchored off
    it), 74h-ago flagged ``"context": true``. Messages at 74h-ago and
    76h-ago -- NEITHER returned (nothing is in-window to anchor a context
    pull off of). ``context_hours=0`` means no context is ever pulled;
    must be ``>= 0`` and ``<= GET_CONVERSATION_MAX_CONTEXT_HOURS``, else
    ``ValueError``. The context band is itself capped at
    ``MAX_MESSAGES_PER_GET_CONVERSATION`` (keeping the messages closest to
    ``since`` on truncation) but does not participate in ``has_more``/
    ``page_max_seq`` -- those reflect the in-window page only, exactly as
    before; context messages are purely additive background.
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be > 0")
    if since is not None and since.tzinfo is None:
        raise ValueError("since must be timezone-aware")
    if context_hours < 0:
        raise ValueError("context_hours must be >= 0")
    if context_hours > GET_CONVERSATION_MAX_CONTEXT_HOURS:
        raise ValueError(f"context_hours may not exceed {GET_CONVERSATION_MAX_CONTEXT_HOURS}")

    conversation, participant = await _load_participant_for_read(
        session,
        actor_sub=actor_sub,
        agent_id=caller_agent_id,
        conversation_id=conversation_id,
    )

    part_rows = (
        await session.execute(
            select(Participant, Agent)
            .join(Agent, Agent.id == Participant.agent_id)
            .where(Participant.conversation_id == conversation.id)
            .order_by(Agent.sub)
        )
    ).all()
    participants_view = [
        {
            "agent_id": str(a.id),
            "sub": a.sub,
            "display_name": a.display_name,
            "role": p.role,
            "status": p.status,
            "invited_by": str(p.invited_by) if p.invited_by else None,
        }
        for p, a in part_rows
    ]

    if participant.status == "invited":
        await session.commit()
        return {
            "conversation": _conversation_dict(conversation),
            "participants": participants_view,
            "messages": [],
            "invited": True,
            "has_more": False,
            "invited_by": str(participant.invited_by) if participant.invited_by else None,
        }

    # TECH-6197: `since_seq=None` (omitted) vs an explicit int (including 0)
    # must be distinguishable -- see the docstring's resolution rules above.
    # `resolved_since_seq` is the concrete int the seq-based query/paging
    # logic below needs either way.
    since_seq_explicit = since_seq is not None
    resolved_since_seq = since_seq if since_seq is not None else 0

    since_was_defaulted = False
    since_ts: datetime | None
    if since is not None:
        since_ts = since
    elif since_seq_explicit:
        # Explicit continuation call with no `since` -- no timestamp bound
        # and no context-window concept at all; identical to pre-TECH-6197
        # behavior.
        since_ts = None
    else:
        # A genuinely "fresh" call (both omitted): the new default.
        since_ts = _now() - timedelta(hours=GET_CONVERSATION_DEFAULT_LOOKBACK_HOURS)
        since_was_defaulted = True

    in_window_stmt = (
        select(Message, Agent.sub)
        .join(Agent, Agent.id == Message.sender_id)
        .where(Message.conversation_id == conversation.id, Message.seq > resolved_since_seq)
    )
    if since_ts is not None:
        in_window_stmt = in_window_stmt.where(Message.created_at >= since_ts)
    candidate_msg_rows = (
        await session.execute(
            in_window_stmt.order_by(Message.seq).limit(MAX_MESSAGES_PER_GET_CONVERSATION + 1)
        )
    ).all()
    # Fetch one extra row to detect count truncation, then trim (TECH-5377).
    had_more_by_count = len(candidate_msg_rows) > MAX_MESSAGES_PER_GET_CONVERSATION
    msg_rows = candidate_msg_rows[:MAX_MESSAGES_PER_GET_CONVERSATION]

    # TECH-9595: Pack contiguous in-window prefix ascending up to max_bytes budget.
    in_window_messages: list[dict[str, Any]] = []
    in_window_rows_packed: list[Any] = []
    in_window_bytes = 0
    page_truncated_by_bytes = False

    for idx, (m, sender_sub) in enumerate(msg_rows):
        m_dict = _message_dict(m, sender_sub)
        m_bytes = _message_serialized_bytes(m_dict)
        if idx == 0:
            # Singleton rule (TECH-9595): if the very first in-window row
            # exceeds the page byte budget, return it intact as a singleton
            # to make progress and prevent pagination deadlock.
            in_window_messages.append(m_dict)
            in_window_rows_packed.append((m, sender_sub))
            in_window_bytes += m_bytes
            if in_window_bytes > max_bytes:
                if len(msg_rows) > 1 or had_more_by_count:
                    page_truncated_by_bytes = True
                break
        else:
            if in_window_bytes + m_bytes <= max_bytes:
                in_window_messages.append(m_dict)
                in_window_rows_packed.append((m, sender_sub))
                in_window_bytes += m_bytes
            else:
                page_truncated_by_bytes = True
                break

    # `has_more`/`page_max_seq` reflect ONLY this in-window page -- the context
    # band pulled in below is purely additive background and never participates
    # in pagination.
    has_more = had_more_by_count or len(in_window_rows_packed) < len(msg_rows)

    # The max seq actually IN this returned in-window prefix -- distinct from
    # last_read_seq below. Argus round-1 BLOCKING catch: `since_seq` can be
    # below the caller's persisted cursor (a deliberate re-read of older
    # history), in which case this page's own max seq is LESS than that
    # cursor. Continuation must use THIS value, not last_read_seq, or a
    # caller re-calling with the (unchanged, still-ahead) persisted cursor
    # would silently skip every message between page_max_seq and that
    # cursor. Falls back to `since_seq` itself on an empty page, so
    # `since_seq=page_max_seq` is always a safe (no-op) re-call.
    page_max_seq = max((m.seq for m, _ in in_window_rows_packed), default=resolved_since_seq)

    # TECH-6197 anchor-triggered context band: only pulled in when a
    # timestamp bound is actually in effect AND this is a "fresh" read
    # (no explicit `since_seq` continuation cursor) AND at least one
    # message anchors it (landed in-window). An empty in-window set pulls
    # in NO context at all (see docstring point 3), and continuation
    # pages must not repeat the context band. `context_hours=0` naturally
    # yields an empty (lower-bound == upper-bound) band with no special
    # case needed.
    # TECH-9595: Context gets only leftover budget (max_bytes - in_window_bytes),
    # closest-first then ascending response; no context cursor effects.
    context_messages: list[dict[str, Any]] = []
    leftover_bytes = max_bytes - in_window_bytes
    if (
        since_ts is not None
        and not since_seq_explicit
        and in_window_rows_packed
        and context_hours > 0
        and leftover_bytes > 0
    ):
        context_lower_bound = since_ts - timedelta(hours=context_hours)
        candidate_context_rows = list(
            (
                await session.execute(
                    select(Message, Agent.sub)
                    .join(Agent, Agent.id == Message.sender_id)
                    .where(
                        Message.conversation_id == conversation.id,
                        Message.created_at >= context_lower_bound,
                        Message.created_at < since_ts,
                    )
                    # Closest-to-`since` messages kept on truncation --
                    # descending by created_at (temporal proximity) with
                    # seq.desc() as tie-breaker, then sorted back into
                    # seq-ascending order below for response consistency.
                    .order_by(Message.created_at.desc(), Message.seq.desc())
                    .limit(MAX_MESSAGES_PER_GET_CONVERSATION)
                )
            ).all()
        )
        current_context_bytes = 0
        for m, sender_sub in candidate_context_rows:
            c_dict = _message_dict(m, sender_sub)
            c_dict["context"] = True
            c_bytes = _message_serialized_bytes(c_dict)
            if current_context_bytes + c_bytes <= leftover_bytes:
                context_messages.append(c_dict)
                current_context_bytes += c_bytes
            else:
                break
        context_messages.sort(key=lambda item: item["seq"])

    # last_read_seq only ever advances forward, never regresses on an
    # older-history re-read (page_max_seq can be below the existing cursor
    # in exactly that case). `in_window_rows_packed and` is load-bearing, not
    # redundant (Argus round-2 BLOCKING catch): on an EMPTY page, page_max_seq
    # falls back to since_seq -- if a caller passes a since_seq ahead of their
    # own persisted cursor (e.g. since_seq=10, last_read_seq=3) with no
    # messages actually returned, `10 > 3` would otherwise fire and commit
    # last_read_seq=10, permanently hiding seqs 4-10 from inbox's `HAVING
    # max(seq) > last_read_seq` for messages that were never delivered to
    # this caller. The docstring's own contract ("only if any messages
    # were returned") requires this guard. Deliberately keyed on
    # `in_window_rows_packed` (in-window only), not the combined
    # context+in-window list -- context messages are background re-shown
    # from before `since` and must not by themselves drive the read cursor.
    if mark_read and in_window_rows_packed and page_max_seq > participant.last_read_seq:
        participant.last_read_seq = page_max_seq
    await session.commit()

    combined_messages = context_messages + in_window_messages

    return {
        "conversation": _conversation_dict(conversation),
        "participants": participants_view,
        "messages": combined_messages,
        "invited": False,
        # Page-scoped -- NOT the conversation's true total message count
        # (Argus round-1 SUGGESTION: the prior name was misleading for
        # direct service callers even though the tools layer already
        # renamed it to `messages_returned`). Includes any context
        # messages (TECH-6197): the in-window band and the context band
        # are each independently capped at MAX_MESSAGES_PER_GET_CONVERSATION,
        # bounded by MAX_BYTES_PER_GET_CONVERSATION (TECH-9595).
        "messages_in_page": len(combined_messages),
        "has_more": has_more,
        "page_max_seq": page_max_seq,
        "last_read_seq": participant.last_read_seq,
        # TECH-6197: True only on the "both since and since_seq omitted"
        # path -- lets a caller tell "you got the new 72h default" apart
        # from "you got exactly what you asked for" (explicit `since`, or
        # an explicit `since_seq` continuation with no timestamp concept
        # at all).
        "since_was_defaulted": since_was_defaulted,
        # TECH-9595: True when in-window messages were truncated because of
        # the serialized page byte budget (distinct from context truncation).
        "page_truncated_by_bytes": page_truncated_by_bytes,
    }


async def resolve_inbox_target(
    session: AsyncSession,
    *,
    sub: str,
    target_agent_id: uuid.UUID,
) -> Agent:
    """Resolve ``target_agent_id`` for a self-or-sibling inbox read (TECH-5903).

    Public service entry point for the ``comms://agents/{agent_id}/inbox``
    resource (``providers.comms.agent_inbox_resource``): the resource layer
    must not reach into ``_find_agent_by_id`` (private) or raise
    ``AccessDeniedError`` directly itself, since neither path writes the
    ``audit_log`` row DESIGN.md §5 requires for every denial — this
    function is the one authorized place that check happens, exactly like
    every other authorization gate in this module.

    ``sub`` is the caller's verified token-derived base identity
    (pre-``_compose_sub``, see ``providers.comms``), used for BOTH roles a
    single-identity-boundary check like this one has: it is the sibling-
    match root (the target is only resolvable if its ``sub`` equals it or
    is one of its own ``{base_sub}::``-prefixed sibling identities, the
    same multi-agent-per-token convention every tool enforces) AND the
    ``actor_sub`` attributed on the audit row if this denies (Argus round-2
    SUGGESTION: a prior revision took these as two separate parameters even
    though the one call site always passed the same value for both — since
    nothing enforced that equality, a future caller could pass them
    differently and silently mis-attribute an audit row to the wrong
    identity; collapsing to one parameter makes that impossible instead of
    merely undocumented). An unknown ``target_agent_id`` and a
    real-but-not-self/sibling agent both hit the identical uniform
    ``AccessDeniedError`` (anti-enumeration) via ``_deny`` (audited,
    committed).

    Does NOT check ``target.status`` — the caller (``agent_inbox_resource``)
    re-resolves the returned agent's ``sub`` through
    ``providers.comms._resolve_caller_agent`` afterward, which applies the
    same suspension check every read-path tool gets; duplicating that check
    here would be a second, driftable copy of the same rule.
    """
    target = await _find_agent_by_id(session, target_agent_id)
    if target is None or not (target.sub == sub or target.sub.startswith(f"{sub}::")):
        await _deny(
            session,
            actor_sub=sub,
            action="denied.inbox_not_self_or_sibling",
            agent_id=target.id if target is not None else None,
            detail={"target_agent_id": str(target_agent_id)},
        )
        # Argus round-2 SUGGESTION: `_deny` is `NoReturn`, so this is
        # genuinely unreachable — unlike main.py's stripped-under-`-O`
        # `assert` anti-pattern this same round flagged, this one is a
        # plain `raise` (never optimized away) documenting an impossible
        # state, not standing in for a security check that must always run.
        raise AssertionError("unreachable: _deny must have raised")
    return target


async def resolve_conversation_participant(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    conversation_id: uuid.UUID,
    allow_terminal_status: bool = False,
) -> tuple[Conversation, Participant]:
    """Public entry point over ``_load_participant_for_read`` (TECH-5903 Phase B).

    Exists so ``providers.comms.authorize_resource_subscribe`` can reuse the
    EXACT SAME membership check ``get_conversation``/``conversation_resource``
    use ("is this caller an admitted participant", ``invited`` included) —
    the plan doc's resolved decision that subscribe authz must not be a
    separately-maintained rule — without either reaching into this module's
    private helper directly or duplicating its logic. Callers that need the
    stricter subscribe-only ``active`` gate on top check ``participant.status``
    themselves and deny via ``deny_resource_subscribe`` below.

    ``allow_terminal_status``, when set, tolerates a ``left``/``declined``
    participant instead of denying (Argus round-2 BLOCKING catch): the
    unsubscribe path (``authorize_resource_subscribe`` with
    ``require_active=False``) must let a departed participant clean up its
    own stale subscription, which the default terminal-status denial
    otherwise blocks just as hard as a genuine non-member. Only the
    unsubscribe call site passes ``True`` — the subscribe path keeps the
    default ``False`` so a departed participant still cannot re-subscribe.
    """
    return await _load_participant_for_read(
        session,
        actor_sub=actor_sub,
        agent_id=agent_id,
        conversation_id=conversation_id,
        allow_terminal_status=allow_terminal_status,
    )


async def deny_resource_subscribe(
    session: AsyncSession,
    *,
    actor_sub: str,
    action: str,
    agent_id: uuid.UUID | None = None,
    conversation_id: uuid.UUID | None = None,
    detail: dict[str, Any] | None = None,
) -> NoReturn:
    """Audited, uniform denial for a resource subscribe/unsubscribe attempt
    (TECH-5903 Phase B) — thin public wrapper over ``_deny`` so every
    subscribe/unsubscribe failure category writes the same kind of
    ``audit_log`` row every other denial in this module does, before
    ``providers.comms.authorize_resource_subscribe`` folds all of them into
    one uniform, anti-enumeration ``McpError`` at the transport boundary.
    """
    await _deny(
        session,
        actor_sub=actor_sub,
        action=action,
        agent_id=agent_id,
        conversation_id=conversation_id,
        detail=detail,
    )
    # Argus round-2 SUGGESTION: `_deny` is `NoReturn`, so this is genuinely
    # unreachable -- matching `resolve_inbox_target`'s existing pattern
    # (a plain `raise`, never optimized away under `python -O`, unlike a
    # bare `assert`).
    raise AssertionError("unreachable: _deny must have raised")


async def audit_resource_subscription(
    session: AsyncSession,
    *,
    actor_sub: str,
    agent_id: uuid.UUID,
    action: str,
    uri: str,
    conversation_id: uuid.UUID | None = None,
) -> None:
    """Audit + commit a successful ``resource.subscribe``/``resource.unsubscribe``
    (TECH-5903 Phase B). Unlike every other tool/resource call, the low-level
    subscribe/unsubscribe handlers (``main.py``) open a session solely for
    this audit write — there is no other mutation to share a transaction
    with — so this commits immediately rather than deferring to a caller.

    ``conversation_id``, when the subscribed/unsubscribed URI encodes one,
    threads through onto the audit row for parity with ``deny_resource_subscribe``
    (Argus round-2 SUGGESTION) -- omitted (``None``) for inbox URIs, which
    have no conversation to attribute.
    """
    _audit(
        session,
        actor_sub=actor_sub,
        action=action,
        agent_id=agent_id,
        conversation_id=conversation_id,
        detail={"uri": uri},
    )
    await session.commit()


async def get_active_participant_agent_ids(
    session: AsyncSession, conversation_id: uuid.UUID
) -> set[uuid.UUID]:
    """Every currently-``active`` participant's ``agent_id`` for
    ``conversation_id`` (TECH-5903 Phase B) — used post-commit by the
    provider layer to compute ``subscriptions.notify_conversation_event``'s
    ``active_agent_ids`` re-check set. Deliberately its own plain read
    rather than reused from an existing private helper: every other
    participant query in this module is shaped around a specific write
    path's own side effects (row locking, role checks, ...), not a bare
    read of the current active set.
    """
    rows = (
        await session.execute(
            select(Participant.agent_id).where(
                Participant.conversation_id == conversation_id,
                Participant.status == "active",
            )
        )
    ).scalars()
    return set(rows)


async def inbox(
    session: AsyncSession,
    *,
    caller_agent_id: uuid.UUID,
    include_own_messages: bool = False,
    include_read: bool = False,
) -> dict[str, Any]:
    """Unread-first inbox for the caller's agent: unread + pending invites.

    ``unread``: by default, every conversation where the caller is an
    ``active`` participant and at least one message from ANOTHER sender
    has ``seq > last_read_seq`` — regardless of conversation state, so a
    completion/cancelation message still surfaces once. ``pending_invites``:
    every conversation where the caller has a pending ``invited`` row
    (metadata only — no message peek, matching ``get_conversation``'s
    invited-caller behavior).

    Two default-on filters, each independently opt-outable:

    - ``include_own_messages`` (default ``False``): the caller's own
      posted messages don't, by themselves, make a conversation "unread"
      for the caller, and don't count toward ``unread_count`` or get
      chosen as ``latest_message``. Rationale: ``post_message`` never
      advances the sender's own ``last_read_seq`` (only ``get_conversation``
      does), so without this filter, posting into a conversation and then
      immediately calling ``inbox`` again would echo the caller's own
      just-sent message back as "unread" -- there is nothing new for the
      caller to act on. Pass ``True`` to restore counting/showing the
      caller's own messages (matches this tool's pre-filter behavior).
    - ``include_read`` (default ``False``): only conversations with
      qualifying unread activity (per ``include_own_messages`` above) are
      returned. Pass ``True`` to also include the caller's active
      conversations that have NO qualifying unread messages -- e.g. to see
      recent activity across every active conversation regardless of read
      state. ``unread_count`` may be ``0`` for such an entry, and
      ``latest_message`` falls back to the conversation's true latest
      message (even a self-authored or already-read one) when there is no
      qualifying unread message to show instead.

    ``include_own_messages=True`` with ``include_read=False`` (the default)
    is the faithful reproduction of this tool's original (pre-filter)
    behavior: the original unconditionally required
    ``max(seq) > last_read_seq`` (any sender), which is exactly what
    ``include_own_messages=True`` alone restores. Setting
    ``include_read=True`` as well is NOT equivalent to the original --
    it additionally surfaces already-fully-read conversations the
    original never returned, making both-``True`` a strict superset of
    the original behavior rather than identical to it.

    Explicit empty state: always returns the same keys, even when both
    lists are empty, so a tools layer can render "nothing needs your
    attention" rather than reasoning about an ambiguous bare empty list
    (AXI convention, DESIGN.md §7).

    Each list is capped (``MAX_UNREAD_CONVERSATIONS_PER_INBOX``,
    ``MAX_PENDING_INVITES_PER_INBOX``; TECH-5377) with a corresponding
    ``"*_has_more"`` flag -- previously unbounded, so an agent behind on
    many conversations at once had no ceiling on a single inbox response.
    ``unread`` is ordered by most-recent activity first, so truncation
    drops the stalest conversations, not the freshest. ``total_count`` is
    always a TRUE count across both lists, never a page-capped length
    (Argus round-1 BLOCKING catch: computing it from the two, possibly
    page-capped, list lengths would silently report page size instead of
    the real backlog once either list is truncated -- the same
    established pattern ``list_agents`` already uses for its own
    ``total_count``). Each half is only a real ``COUNT(*)`` query when
    its own list was actually truncated (``*_has_more``); otherwise the
    list's own length already IS the true count, and a second round trip
    would return the same number for a real cost (Argus round-2
    SUGGESTION).

    Read-only with no denial path for a valid ``caller_agent_id`` (no
    audit rows) — the write-through mutation side of lazy expiry
    (``_maybe_expire``, which flips and commits ``conversation.state``) is
    intentionally NOT applied here (it would require touching every
    returned conversation individually); that happens on whichever
    read/write path next touches a given conversation directly
    (``get_conversation``, ``post_message``, etc.). The read-only
    *projection* side IS applied, though: ``_conversation_dict`` (used for
    both ``unread`` and ``pending_invites`` below) still reports
    ``"state": "expired"`` for a past-``expires_at`` row, since that's a
    pure display computation with no DB write.
    """
    # The set of messages that count as "new" to the caller: unread by
    # cursor position, and (by default) not authored by the caller
    # themselves. `include_own_messages=True` drops the second condition,
    # restoring the original all-senders-count behavior.
    relevant_conditions = [Message.seq > Participant.last_read_seq]
    if not include_own_messages:
        relevant_conditions.append(Message.sender_id != caller_agent_id)
    relevant_filter = and_(*relevant_conditions)

    unread_query = (
        select(
            Conversation,
            Participant.last_read_seq,
            func.max(Message.seq).label("max_seq"),
            func.count(Message.id).filter(relevant_filter).label("unread"),
            func.max(Message.seq).filter(relevant_filter).label("latest_relevant_seq"),
        )
        .join(Participant, Participant.conversation_id == Conversation.id)
        .join(Message, Message.conversation_id == Conversation.id)
        .where(Participant.agent_id == caller_agent_id, Participant.status == "active")
        .group_by(Conversation.id, Participant.last_read_seq)
        .order_by(func.max(Message.created_at).desc())
    )
    if not include_read:
        unread_query = unread_query.having(func.count(Message.id).filter(relevant_filter) > 0)
    unread_query = unread_query.limit(MAX_UNREAD_CONVERSATIONS_PER_INBOX + 1)

    unread_rows = (await session.execute(unread_query)).all()
    unread_has_more = len(unread_rows) > MAX_UNREAD_CONVERSATIONS_PER_INBOX
    unread_rows = unread_rows[:MAX_UNREAD_CONVERSATIONS_PER_INBOX]

    # True unread-conversation count, unaffected by the page cap above --
    # same GROUP BY/HAVING as the paginated query, wrapped and counted
    # rather than limited (Argus round-1 BLOCKING catch).
    # Only worth a second round trip when the page was actually truncated
    # (Argus round-2 SUGGESTION): when it wasn't, the true count IS the
    # returned list's length, and DESIGN.md §7 already treats "a second
    # SELECT COUNT(*) replaying the same filter predicates" as a real cost
    # worth avoiding elsewhere (why comms_list_conversations omits
    # total_count entirely) -- inbox shouldn't pay it unconditionally on
    # every call when it only matters in the truncated case.
    if unread_has_more:
        unread_total_query = (
            select(Conversation.id)
            .join(Participant, Participant.conversation_id == Conversation.id)
            .join(Message, Message.conversation_id == Conversation.id)
            .where(Participant.agent_id == caller_agent_id, Participant.status == "active")
            .group_by(Conversation.id, Participant.last_read_seq)
        )
        if not include_read:
            unread_total_query = unread_total_query.having(
                func.count(Message.id).filter(relevant_filter) > 0
            )
        unread_total_stmt = select(func.count()).select_from(unread_total_query.subquery())
        unread_total = (await session.execute(unread_total_stmt)).scalar_one()
    else:
        unread_total = len(unread_rows)

    # Fetch every unread conversation's latest message + sender sub in a
    # single round trip (instead of one SELECT per conversation in a Python
    # loop): join Message/Agent against the exact (conversation_id, seq)
    # pairs already computed above via a composite-tuple IN. The seq used
    # per conversation is `latest_relevant_seq` (the latest message that
    # counts as "new" under the current filters) when one exists, falling
    # back to `max_seq` (the conversation's true latest message) when it
    # doesn't -- e.g. an `include_read=True` conversation with nothing
    # qualifying, or an all-self-authored conversation surfaced only via
    # `include_read=True`.
    latest_by_conversation_id: dict[uuid.UUID, tuple[Message, str]] = {}
    conversation_seq_pairs = [
        (conversation.id, latest_relevant_seq if latest_relevant_seq is not None else max_seq)
        for conversation, _, max_seq, _, latest_relevant_seq in unread_rows
    ]
    if conversation_seq_pairs:
        latest_rows = (
            await session.execute(
                select(Message, Agent.sub)
                .join(Agent, Agent.id == Message.sender_id)
                .where(tuple_(Message.conversation_id, Message.seq).in_(conversation_seq_pairs))
            )
        ).all()
        latest_by_conversation_id = {
            message.conversation_id: (message, sender_sub) for message, sender_sub in latest_rows
        }

    unread: list[dict[str, Any]] = []
    for conversation, last_read_seq, _max_seq, unread_count, _latest_relevant_seq in unread_rows:
        latest, sender_sub = latest_by_conversation_id[conversation.id]
        unread.append(
            {
                **_conversation_dict(conversation),
                "unread_count": unread_count,
                "last_read_seq": last_read_seq,
                "latest_message": _message_dict(latest, sender_sub),
            }
        )

    pending_rows = (
        await session.execute(
            select(Conversation, Participant)
            .join(Participant, Participant.conversation_id == Conversation.id)
            .where(Participant.agent_id == caller_agent_id, Participant.status == "invited")
            .order_by(Participant.invited_at.desc())
            .limit(MAX_PENDING_INVITES_PER_INBOX + 1)
        )
    ).all()
    pending_has_more = len(pending_rows) > MAX_PENDING_INVITES_PER_INBOX
    pending_rows = pending_rows[:MAX_PENDING_INVITES_PER_INBOX]

    if pending_has_more:
        pending_total = (
            await session.execute(
                select(func.count())
                .select_from(Participant)
                .where(Participant.agent_id == caller_agent_id, Participant.status == "invited")
            )
        ).scalar_one()
    else:
        pending_total = len(pending_rows)

    pending_invites = [
        {
            **_conversation_dict(conversation),
            "invited_by": str(p.invited_by) if p.invited_by else None,
            "invited_at": _iso(p.invited_at),
        }
        for conversation, p in pending_rows
    ]

    return {
        "unread": unread,
        "unread_has_more": unread_has_more,
        "pending_invites": pending_invites,
        "pending_invites_has_more": pending_has_more,
        "total_count": unread_total + pending_total,
    }


# --- Ownership lookups -------


class OwnershipClient(Protocol):
    """Resolves a board agent's verified owner set — the seam for ``may_assign``.

    The real implementation calls the platform's ownership lookup
    (not yet built; tracked as a follow-up). Tests fake
    this protocol directly. Every caller of ``get_agent_owners`` MUST fail
    closed on any exception — never treat a lookup error as "no match" vs.
    "match", since either silently loosens or tightens admission depending
    on what the caller assumes. ``agents.owner_sub``/``owner_email`` must
    NEVER be read directly for this decision (single-valued columns a
    shared agent's row cannot faithfully represent) — this protocol is
    the only sanctioned path.

    Implementations must not hold a live DB session open across their own
    ``get_agent_owners`` call: the eventual real implementation makes an
    external HTTP call to the ownership service, and holding a checked-out
    ``AsyncSession`` (and its connection-pool slot) for the duration of
    that round trip risks pool exhaustion under concurrency
    (``db.py``'s ``pool_size``/``max_overflow`` are small). Construct a
    future HTTP-backed implementation independently of any request's
    session, not inside the ``async with get_session_factory()()`` block
    that owns it — unlike the interim ``AgentTableOwnershipClient`` below,
    which is a same-transaction DB read and has no such constraint.
    """

    async def get_agent_owners(self, agent_id: uuid.UUID) -> dict[str, Any]:
        """Return ``{"is_shared": bool, "owners": list[str]}`` for ``agent_id``.

        Raise on any lookup failure/timeout/empty result — the caller
        treats every exception as fail-closed (``denied.ownership_unverified``
        at conversation-open admission; ``denied.ownership_lookup_failed``
        at invite owner-freeze, TECH-5735 — see that denial's own comment
        for why the two call sites use different reason strings).
        """
        ...


class AgentTableOwnershipClient:
    """Interim ``OwnershipClient`` until the platform's real ownership
    endpoint ships.

    Wraps the existing ``agents`` columns: ``owner_sub`` as a
    single-element owner set, and ``is_shared`` from the DB.
    ``register_agent`` freezes ``owner_sub`` at first registration and
    never overwrites it on re-registration (self-asserted claims are
    untrusted) -- but ``owner_sub`` is NOT immutable for the lifetime of
    the row: ``write_through_ownership`` (TECH-5593) updates it on every
    verified request from a registry-backed agent-token verifier, and
    ``reconcile_agent_ownership`` is the periodic backstop for agents that
    make no further requests. Both are the ONE sanctioned exception to the
    freeze (see ``write_through_ownership``'s own docstring) -- an earlier
    version of this docstring claimed ``owner_sub`` "truly never changes";
    that stopped being true once those two functions shipped. TECH-5735
    does NOT address this by re-checking live on every send (an earlier,
    abandoned design did; see git history for commit c644780 on this
    ticket's branch, superseded by 8c8b318) -- it closes the ``is_shared``
    dimension of this problem STRUCTURALLY instead, by excluding any
    ``is_shared`` agent from ``internal`` at admission and invite time
    (``_authorize_conversation_open``/``_authorize_invite_owner_freeze``),
    so a shared agent's mutable roster can never be the thing that breaks
    an already-equal owner set. The narrower ``owner_sub``-reassignment
    case above (two ALREADY non-shared, already-admitted participants,
    reassigned independently after open) is a deliberately accepted
    residual gap, not one this docstring's callers close -- see
    ``docs/DESIGN.md`` §9's "Accepted residual gap (TECH-5735)" note.
    ``is_shared`` IS still frozen
    against an agent's own re-registration, but -- unlike ``owner_sub`` --
    mutable via the separate ``comms:admin``-gated ``set_agent_shared``
    admin override (see that function's docstring). As of TECH-6002, setting
    ``is_shared=True`` at FIRST registration only requires ``comms:write``
    (a plain, unprivileged caller can self-declare it on their own first
    registration); it is post-registration mutation via ``set_agent_shared``
    that still requires the elevated ``comms:admin`` scope.
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_agent_owners(self, agent_id: uuid.UUID) -> dict[str, Any]:
        agent = await _find_agent_by_id(self._session, agent_id)
        if agent is None:
            raise LookupError(f"unknown agent {agent_id}")
        return {"is_shared": agent.is_shared, "owners": [agent.owner_sub]}


# --- Ownership client seam (TECH-5396 open question 1) ------------------------

OWNERSHIP_CLIENT_ENV_VAR = "OWNERSHIP_CLIENT"
DEFAULT_OWNERSHIP_CLIENT = "agent_table"

# A factory takes the CURRENT request's session and returns an OwnershipClient --
# unlike plugins.py's other three seams (RiskScorer/AutoApprover/ApprovalNotifier),
# which are stateless and resolved once for the process's lifetime, the default
# OwnershipClient implementation needs a same-transaction DB read on every call (see
# AgentTableOwnershipClient's own docstring on why session lifetime matters). A
# live-resolving plugin (e.g. an HTTP-backed registry client) simply ignores the
# session argument and returns its own already-constructed, reusable instance.
OwnershipClientFactory = Callable[[AsyncSession], "OwnershipClient"]


def _agent_table_ownership_client_factory() -> OwnershipClientFactory:
    return AgentTableOwnershipClient


OWNERSHIP_CLIENTS: dict[str, Callable[[], OwnershipClientFactory]] = {
    DEFAULT_OWNERSHIP_CLIENT: _agent_table_ownership_client_factory,
}

_ownership_client_factory: OwnershipClientFactory | None = None


def get_ownership_client_factory() -> OwnershipClientFactory:
    """Return the process-wide configured ``OwnershipClientFactory``, resolving it
    on first use (mirrors ``plugins.get_risk_scorer``'s lazy-singleton pattern). A
    resolution failure is not cached -- the next call retries against the same
    (still-broken) configuration.

    Call the returned factory with the current request's session on every use:
    ``get_ownership_client_factory()(session)``. Resolved via ``OWNERSHIP_CLIENT``
    (registry name or ``pkg.module:factory`` import path, same convention as every
    other pluggable seam), default ``agent_table`` (``AgentTableOwnershipClient``,
    reading the frozen ``agents.owner_sub`` column). A live-resolving consumer (e.g.
    a consumer's own ownership registry) can point this at the SAME source its
    ``AGENT_TOKEN_VERIFIERS`` plugin already resolves ``owner_sub`` from, closing the
    gap where a re-minted/reassigned owner fixes approval *routing* immediately but
    boundary *scoring* keeps reading the frozen column until this seam is configured.
    """
    global _ownership_client_factory
    if _ownership_client_factory is None:
        _ownership_client_factory = resolve_plugin(
            OWNERSHIP_CLIENT_ENV_VAR, OWNERSHIP_CLIENTS, DEFAULT_OWNERSHIP_CLIENT
        )
    return _ownership_client_factory


def validate_ownership_client_configuration() -> None:
    """Fail fast at process start if ``OWNERSHIP_CLIENT`` doesn't resolve -- same
    posture as ``plugins.validate_configuration``'s three seams, called separately
    from ``main._cli()`` because this seam's registry lives here, not in
    ``plugins.py`` (which must stay import-free of ``service.py``).

    Also checks the resolved value is itself callable: unlike the other three
    seams (registry value = an implementation instance), this seam's registry
    value is a FACTORY-of-factories -- ``resolve_plugin`` returns whatever the
    configured factory function returns, which for this seam must be a second
    callable (``Callable[[AsyncSession], OwnershipClient]``), not an instance.
    This guards against a factory that constructs successfully but returns a
    non-callable object (e.g. ``return object()``) -- that would otherwise
    resolve "successfully" here and only fail with a bare ``TypeError`` on the
    first live request. It does NOT catch every misconfiguration shape: e.g.
    ``OWNERSHIP_CLIENT=pkg.module:MyOwnershipClient`` (a class expecting a
    session, not a factory-of-factories) already fails inside
    ``resolve_plugin_name`` with an unprefixed ``TypeError`` before this check
    ever runs, and a callable with the wrong signature (e.g.
    ``lambda session, extra: None``) passes this check and only fails at
    request time.
    """
    global _ownership_client_factory
    factory = get_ownership_client_factory()
    if not callable(factory):
        # Undo the cache-on-resolve in get_ownership_client_factory() before
        # raising: otherwise a caller that catches this RuntimeError (a test
        # harness, a health-check wrapper) leaves the non-callable value
        # cached, and every subsequent get_ownership_client_factory() call
        # returns it without re-resolving -- silently subverting fail-fast.
        _ownership_client_factory = None
        raise RuntimeError(
            f"{OWNERSHIP_CLIENT_ENV_VAR}: resolved value of type "
            f"{type(factory).__name__!r} is not callable -- expected a factory "
            "of shape Callable[[AsyncSession], OwnershipClient]"
        )


def may_assign(creator_owners: AbstractSet[str], assignee_owners: AbstractSet[str]) -> bool:
    """Symmetric verified owner-set intersection — ``owners(a) ∩ owners(b) ≠ ∅``.

    Originally the ``add_task`` admission policy; reused verbatim
    by ``_pairwise_admitted`` as the ``asymmetric`` conversation-type
    predicate. ``AbstractSet`` (not ``set``) so callers
    may pass either mutable ``set``s or the ``frozenset``s the ownership-
    lookup helpers use.

    Degenerates to an exact same-owner check for two non-shared agents
    (each owner set is a singleton); generalizes symmetrically once a
    shared agent's verified owner set has more than one entry, so a shared
    agent may be either the requester (report-back direction) or the
    target.
    """
    return not creator_owners.isdisjoint(assignee_owners)


# --- Ownership reconciliation (TECH-5593 item 4) -----------------------------

DEFAULT_RECONCILIATION_BATCH_SIZE = 500
# Hard ceiling on `limit`, independent of whatever a caller passes in
# (Argus round-1 BLOCKING catch): Postgres treats a negative LIMIT as
# LIMIT ALL, so an unclamped caller-supplied limit (e.g. an admin route
# that only rejects non-int query params) could load the entire agents
# table and fire one OwnershipClient.get_agent_owners call per row.
# `reconcile_agent_ownership` clamps unconditionally, regardless of what
# validation its own caller does or doesn't perform.
MAX_RECONCILIATION_BATCH_SIZE = 5000


async def reconcile_agent_ownership(
    session: AsyncSession,
    *,
    ownership_client: OwnershipClient,
    limit: int = DEFAULT_RECONCILIATION_BATCH_SIZE,
) -> dict[str, int]:
    """Bounded-staleness reconciliation for agents ``write_through_ownership``
    never reaches (TECH-5593 item 4): an agent that makes no further
    verified request after registration never fires the write-through path
    in ``providers.comms._resolve_caller_agent``, so its cached
    ``owner_sub`` can drift forever once its real owner is reassigned in
    the registry. This function is the out-of-band backstop — call it
    periodically (an in-process scheduled task, or an admin-triggered
    endpoint; this repo has no scheduler today, see ``main.py``'s
    ``_cli`` and the TECH-5378 comment on ``_maybe_expire`` for the same
    "no scheduler exists" gap elsewhere) against the SAME ``OwnershipClient``
    ``AGENT_TOKEN_VERIFIERS``-side registry verifiers resolve ``owner_sub``
    from (``get_ownership_client_factory``'s own docstring already
    recommends pointing this seam at that source).

    Only reconciles ``owner_sub`` -- ``OwnershipClient`` resolves verified
    owner IDENTIFIERS for the risk-scoring/task-admission seam
    (``may_assign``), not email addresses, so it has no ``owner_email`` to
    reconcile against. An idle agent's ``owner_email`` only converges the
    next time it makes a verified request, via ``write_through_ownership``.

    Excludes ``is_shared=True`` agents at the SQL level (counted separately
    in ``skipped_shared`` via a cheap, unbounded ``COUNT(*)`` -- Argus
    round-1 BLOCKING catch: an earlier version filtered them out in Python
    AFTER the ``LIMIT``, so a cluster of shared agents sorting early in
    cursor order could consume entire batches without any of them being
    actionable, starving real reconciliation): ``OwnershipClient.get_agent_owners``
    returns a SET of owners for a shared agent by design (its docstring),
    which does not map onto ``agents.owner_sub``'s single-valued column --
    deciding which of N owners a single cache column should hold is a
    design question this function does not answer on its own.

    Fails soft PER AGENT, not closed for the whole run (deliberately unlike
    every admission-decision caller of ``OwnershipClient`` elsewhere in
    this module, which fails closed by necessity -- a stale cache row here
    is this function's whole reason for existing, not a security decision
    made under uncertainty): one agent's lookup raising, timing out, or
    resolving to zero/multiple owners is counted in ``errors`` and skipped,
    so it cannot abort reconciling every other agent in the same run.

    Processes at most ``limit`` board-active, non-shared agents per call
    (clamped to ``[1, MAX_RECONCILIATION_BATCH_SIZE]`` regardless of what
    the caller passes), ordered by ``owner_reconciled_at`` ascending (NULLS
    FIRST), THEN ``id`` ascending, rather than ``bound_at`` -- and stamps
    ``owner_reconciled_at = now()`` on EVERY agent actually looked up,
    whether or not its ``owner_sub`` changed (Argus round-1 BLOCKING catch:
    ordering by ``bound_at`` alone, a value this function never writes,
    meant every call re-processed the identical oldest-N rows forever and
    any agent past the first page was never reconciled at all). A
    just-checked agent sorts to the back of the queue on the next call, so
    repeated calls make real forward progress through the whole table.

    ``id`` (Argus round-2 SUGGESTION, treated as load-bearing): every agent
    processed in ONE call shares the identical ``now`` value stamped below
    (read once per call, not once per row), so once a tie group on
    ``owner_reconciled_at`` grows past ``limit``, ordering by that column
    alone has no defined tiebreak -- Postgres could return a different
    arbitrary subset of the SAME tied group on each subsequent call,
    silently reintroducing this cursor's own starvation problem for
    exactly the rows that already share a timestamp. ``id`` carries no
    semantic meaning; it only needs to be a stable, total order, which a
    primary key already is.

    Returns ``{"checked", "updated", "skipped_shared", "errors"}`` --
    ``checked`` counts only non-shared agents actually looked up THIS CALL
    (bounded by ``limit``). ``skipped_shared`` is deliberately NOT
    batch-scoped the same way: it's the total count of board-active
    ``is_shared=True`` agents in the WHOLE table at call time, independent
    of ``limit`` -- a per-batch count would always read ``0`` now that
    shared agents are excluded before ``LIMIT`` (see above) and would
    convey nothing useful; this field's purpose is now purely "how many
    shared agents exist that this function structurally cannot reconcile,"
    not "how many did this call skip."
    """
    limit = max(1, min(limit, MAX_RECONCILIATION_BATCH_SIZE))
    skipped_shared = (
        await session.execute(
            select(func.count())
            .select_from(Agent)
            .where(Agent.status == "active", Agent.is_shared.is_(True))
        )
    ).scalar_one()
    agents = (
        (
            await session.execute(
                select(Agent)
                .where(Agent.status == "active", Agent.is_shared.is_(False))
                .order_by(Agent.owner_reconciled_at.asc().nulls_first(), Agent.id.asc())
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    checked = 0
    updated = 0
    errors = 0
    now = _now()
    for agent in agents:
        checked += 1
        agent.owner_reconciled_at = now
        try:
            info = await ownership_client.get_agent_owners(agent.id)
            owners = info.get("owners") or []
        except Exception:
            logger.warning("ownership reconciliation lookup failed for agent_id=%s", agent.id)
            errors += 1
            continue
        if len(owners) != 1:
            # Zero or multiple owners for a NON-shared agent is itself a
            # registry/board data inconsistency worth flagging -- not
            # something to guess an answer for.
            logger.warning(
                "ownership reconciliation got %d owners for non-shared agent_id=%s",
                len(owners),
                agent.id,
            )
            errors += 1
            continue
        current_owner_sub = owners[0]
        if current_owner_sub != agent.owner_sub:
            _audit(
                session,
                actor_sub=agent.sub,
                action="agent.ownership_reconciled",
                agent_id=agent.id,
                detail={"owner_sub": {"old": agent.owner_sub, "new": current_owner_sub}},
            )
            agent.owner_sub = current_owner_sub
            updated += 1
    await session.commit()
    return {
        "checked": checked,
        "updated": updated,
        "skipped_shared": skipped_shared,
        "errors": errors,
    }


__all__ = [
    "ALLOWED_DENIAL_REASONS",
    "ALLOWED_PROPOSAL_LABEL_KEYS",
    "ALLOWED_SURFACES",
    "APPLIED_BRIEF_KIND",
    "APPROVAL_HOLD_TTL",
    "CATALOG_CANDIDATE_KIND",
    "CONVERSATION_TTL",
    "DEFAULT_OWNERSHIP_CLIENT",
    "DEFAULT_RECONCILIATION_BATCH_SIZE",
    "DOCUMENT_PROPOSAL_CONTENT_ELISION_BYTES",
    "DOCUMENT_PROPOSAL_KINDS",
    "EXTERNALLY_RESOLVED_PROPOSAL_KINDS",
    "EXTERNAL_RESOLUTION_OUTCOMES",
    "HUMAN_APPROVAL_ONLY_PROPOSAL_KINDS",
    "IMMUTABLE_PROPOSAL_KINDS",
    "MAX_APPLIED_BRIEF_ACTION_BYTES",
    "MAX_APPROVAL_HOLDS_PER_MINUTE",
    "MAX_BYTES_PER_GET_CONVERSATION",
    "MAX_CATALOG_CANDIDATE_ACTION_BYTES",
    "MAX_CONVERSATION_STARTS_PER_HOUR",
    "MAX_DECISION_REASON_LENGTH",
    "MAX_DOCUMENT_PROPOSAL_ACTION_BYTES",
    "MAX_EXTERNAL_REF_LENGTH",
    "MAX_LOOKUP_EMAIL_LENGTH",
    "MAX_MESSAGES_PER_CONVERSATION_PER_HOUR",
    "MAX_PROPOSALS_PER_BOT_PER_WINDOW",
    "MAX_PROPOSAL_ACTION_BYTES",
    "MAX_PROPOSAL_ACTION_FIELD_LENGTH",
    "MAX_PROPOSAL_KIND_LENGTH",
    "MAX_PROPOSAL_STRING_FIELD_LENGTH",
    "MAX_RECONCILIATION_BATCH_SIZE",
    "MAX_SERVICE_READ_IDS",
    "MAX_SITE_CATALOG_MATCH_ACTION_BYTES",
    "OWNERSHIP_CLIENTS",
    "OWNERSHIP_CLIENT_ENV_VAR",
    "OWNER_REASSIGNMENT_SOURCE",
    "PROPOSAL_AUTO_APPROVE_DAILY_CAPS_ENV_VAR",
    "PROPOSAL_AUTO_APPROVE_KILL_SWITCH_ENV_VAR",
    "PROPOSAL_HOLD_LEVELS",
    "PROPOSAL_RATE_LIMIT_OVERRIDES_ENV_VAR",
    "PROPOSAL_RATE_LIMIT_WINDOW",
    "PROPOSAL_SUBMITTER_SURFACES",
    "PROPOSAL_TERMINAL_STATUSES",
    "SITE_CATALOG_MATCH_KIND",
    "AgentTableOwnershipClient",
    "ExtendConversationResult",
    "OwnershipClient",
    "OwnershipClientFactory",
    "ReopenConversationResult",
    "accept_invite",
    "apply_owner_reassignment",
    "archive_conversation",
    "audit_denied_approval_requires_interactive",
    "audit_denied_proposal_submission",
    "audit_denied_resolve_external",
    "audit_resource_subscription",
    "authorize_owner_reassignment",
    "clear_proposal_rate_limit_cache",
    "create_proposal",
    "decide_delegated_kinds",
    "decide_hold",
    "decide_proposal",
    "decide_proposal_delegated",
    "decline_invite",
    "deny_resource_subscribe",
    "deregister_agent",
    "extend_conversation",
    "get_active_participant_agent_ids",
    "get_agent_by_sub",
    "get_conversation",
    "get_hold_status",
    "get_ownership_client_factory",
    "get_proposal_auto_approve_daily_caps",
    "get_proposal_auto_approve_kill_switch",
    "get_proposal_for_bot",
    "get_proposal_rate_limit_overrides",
    "inbox",
    "invite",
    "leave",
    "list_agents",
    "list_conversations",
    "list_external_resolution_queue",
    "list_pending_approval_holds",
    "list_pending_proposal_holds",
    "list_proposal_history_for_owner",
    "list_proposals_for_bot",
    "log_proposal_auto_approve_config",
    "log_proposal_rate_limit_overrides",
    "lookup_agent_by_email",
    "max_proposal_action_bytes",
    "may_assign",
    "may_extend",
    "may_invite",
    "may_rename",
    "may_reopen",
    "parse_decision_page_base_url",
    "post_message",
    "proposal_action_serialized_bytes",
    "proposal_auto_approve_daily_cap_for",
    "proposal_content_digest",
    "proposal_owner_email",
    "proposal_rate_limit_for",
    "read_proposals_for_service",
    "reconcile_agent_ownership",
    "record_forward_refusal",
    "register_agent",
    "rename_conversation",
    "reopen_conversation",
    "request_owner_reassignment",
    "reset_proposal_auto_approve_cache",
    "reset_proposal_auto_approve_daily_caps_cache",
    "reset_proposal_auto_approve_kill_switch_cache",
    "reset_proposal_rate_limit_overrides_cache",
    "resolve_conversation_participant",
    "resolve_external_proposal",
    "resolve_inbox_target",
    "resolve_proposal_owner_sub",
    "start_conversation",
    "validate_conversation_name",
    "validate_hold_level",
    "validate_ownership_client_configuration",
    "validate_proposal_labels",
    "validate_proposal_string_field",
    "withdraw_proposal",
    "write_through_ownership",
]
