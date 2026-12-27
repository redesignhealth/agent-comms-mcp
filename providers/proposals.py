"""Proposals provider — the bot-facing MCP tool surface over the
``proposal_holds`` domain (``service.py``, DESIGN.md's "proposal submission
pipeline" section) -- TECH-6018 follow-up.

Every bot-initiated proposal action -- submit, poll a single one, list its
own pending ones, list its own already-actioned (decided/withdrawn) ones,
and withdraw one -- is a tool here, mounted as ``namespace="proposals"``
(``proposals_submit``, ``proposals_get``, ``proposals_list_pending``,
``proposals_list_history``, ``proposals_withdraw``), the same way every
bot-initiated comms action is a ``comms_*`` tool. These do NOT replace the
existing ``POST /proposals`` / ``GET /proposals/{id}`` / ``GET
/proposals/pending`` / ``POST /proposals/{id}/withdraw`` HTTP routes in
``main.py``, and removing them would break the ``linear-progress-bot``
integration and the ``provision-agent`` runbook docs that currently point
at raw HTTP. ``submit``/``get``/``withdraw`` here call the exact same
``service.py`` functions their HTTP-route equivalents do, so those three
cannot drift between the two surfaces (Argus review round-1 correction:
this "cannot drift" guarantee does NOT extend to ``list_pending``/
``list_history`` below -- those are new BOT-scoped capabilities
(``service.list_proposals_for_bot``, filtered by ``proposed_by_bot_id``)
with no HTTP route equivalent; the existing ``GET /proposals/pending`` HTTP
route is a DIFFERENT, human-scoped listing (``service.
list_pending_proposal_holds``, filtered by ``owner_sub``, Okta-interactive
only) that these two tools do not wrap or replace).

``decide`` (approve/reject a proposal) has NO tool counterpart here, and
never will: it requires an Okta-interactive caller
(``agent-comms-approvals``'s ``decision_page``, a Starlette web app that
calls the HTTP route directly via ``httpx`` -- never an MCP client at all)
and is structurally unreachable by a bot's agent-jwt token (see
``service.decide_proposal``'s own docstring: a bot can never reach that
gate, by construction, not by convention).

Each tool below follows the SAME 5-step shape ``providers/comms.py``'s own
module docstring documents, with one deliberate difference: NO
``service.get_agent_by_sub``/board-``Agent`` resolution step. A proposing
bot has never been required to be a board-registered ``Agent`` at all (see
``main._authenticate_proposal_submitter``'s own docstring) -- adding that
requirement here would be a real behavior regression, not just a transport
change. Identity is resolved directly from the verified token via
``identity.try_resolve_email`` (the exact resolver ``main.py``'s HTTP
routes already use for ``bot_sub``), never through an ``Agent`` row.

Registration reminder (fail-closed ``TOOL_SCOPES``, see scopes.py): every
tool added here MUST be enrolled in ``scopes.TOOL_SCOPES`` under its
mounted name (``proposals_<tool>``) in the same change, or agent-jwt
callers can never reach it.

Audit-trail note (Argus review round-1 suggestion, intentionally not
closed): a denial on the HTTP proposal routes (missing scope, wrong token
type) writes a persisted ``audit_log`` row via
``service.audit_denied_proposal_submission``. A denial on these MCP tools
(a missing-scope ``ToolError`` from ``ScopeEnforcementMiddleware``, or the
interactive-token/no-identity ``ToolError``s raised in ``_require_bot_sub``
above) does not -- it only emits a transient observability event, the same
posture ``providers/comms.py``'s tools already have relative to their own
denial paths. This divergence is accepted rather than closed here: wiring
an audit write into every ``ToolError`` raise below would need its own
``PROPOSAL_SUBMITTER_SURFACES``-style surface taxonomy to stay
distinguishable in the trail, which is a bigger change than this PR's
scope.
"""

from __future__ import annotations

import json
import logging
import os
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_access_token

import plugins
import service
from db import get_session_factory
from exceptions import (
    AccessDeniedError,
    ExternalResolutionError,
    HoldAlreadyDecidedError,
    InvalidProposalActionError,
    ProposalImmutableError,
    ProposalTargetUnavailableError,
    RateLimitExceededError,
)
from identity import try_resolve_email
from providers import proposal_schemas
from scopes import PROPOSAL_RESOLVE_EXTERNAL_SCOPE, is_interactive_token, scopes_for_token

logger = logging.getLogger(__name__)

proposals_server: FastMCP[Any] = FastMCP("proposals")


def _require_bot_sub() -> str:
    """Resolve the calling bot's own ``sub`` from the verified access
    token -- same resolver ``main.py``'s HTTP proposal routes already use
    for ``bot_sub`` (``identity.try_resolve_email``), so a given bot's
    identity is IDENTICAL whether it calls a tool here or the equivalent
    raw HTTP route. Deliberately does NOT resolve a board ``Agent`` row
    (see this module's own docstring) -- a proposing bot need not be
    registered on the board at all.

    Rejects an interactive (Okta) caller outright (Argus review round-1
    BLOCKING catch): ``ScopeEnforcementMiddleware`` lets an interactive
    token bypass ``TOOL_SCOPES`` entirely (``is_interactive_token`` is a
    deliberate scope-check bypass for browser users), so without this
    explicit check here, ANY Okta-authenticated employee could call every
    ``proposals_*`` tool with no scope at all -- the exact bot-only
    guarantee the HTTP routes already enforce structurally via
    ``main._authenticate_proposal_submitter`` -> ``_verify_agent_token``
    (403 ``not_agent_token`` for a non-agent-jwt caller). This mirrors that
    same structural check for the MCP transport.
    """
    token = get_access_token()
    if token is None:
        raise ToolError("no access token provided")
    if is_interactive_token(token):
        raise ToolError("proposals tools require a bot (agent-jwt) token")
    bot_sub = try_resolve_email(token)
    if bot_sub is None:
        raise ToolError("unable to resolve caller identity from token claims")
    return bot_sub


@asynccontextmanager
async def _map_proposal_errors() -> AsyncIterator[None]:
    """Translate the service layer's proposal exception shapes into
    ``ToolError``.

    ``AccessDeniedError``'s message is the fixed, uniform, anti-
    enumeration string (exceptions.py) and is passed through verbatim --
    same posture ``providers.comms``'s own error mapper uses. Unlike that
    mapper, a bare ``ValueError`` here IS passed through verbatim too,
    not genericized: ``service.create_proposal``'s ``ValueError``s are
    caller-input-shape problems (missing ``action.target_id``, an
    unsupported ``kind``, ...) that ``main.py``'s existing HTTP route
    already surfaces to the caller unwrapped
    (``except ValueError as exc: ... "detail": str(exc)``) -- matching
    that established, client-safe precedent for the SAME underlying
    function, not comms.py's different call sites' different risk
    profile. This includes ``exceptions.InvalidProposalActionError``
    (TECH-7711, a supported ``kind`` with a malformed ``action``): a
    ``ValueError`` subclass whose ``str()`` is the same sanitized message
    the REST route returns as ``detail``. This tool returns it as the JSON
    text of ``exc.structured()``: ``{code, message, errors: [{path, rule,
    message}], omitted}`` (REST carries the same keys beside ``field_errors``).
    ``RateLimitExceededError`` (TECH-5875, per-bot submission
    rate limit) and ``HoldAlreadyDecidedError`` (a withdraw racing an
    already-claimed hold) are both specific-by-design (see their own
    docstrings in exceptions.py) and pass through unwrapped too, as does
    ``ProposalImmutableError`` (TECH-8951, a changed resubmission of an open
    ``gmail_send``-style proposal; it names only the bot's own hold).

    ``exceptions.ProposalTargetUnavailableError`` (Argus review round-3 B1)
    is raised by ``service.create_proposal`` when the configured
    ``plugins.ProposalJudge``'s server-side target-fingerprint fetch fails
    (an unconfigured credential, a transport failure, or a target-side
    error) -- its ``detail`` is already sanitized by the judge, so internal
    credential names, transport internals, and raw upstream error payloads
    are never leaked to the tool caller.
    """
    try:
        yield
    except AccessDeniedError as exc:
        raise ToolError(str(exc)) from None
    except InvalidProposalActionError as exc:
        # A refused ``action``: the structured form as JSON text, so an agent can
        # read each ``{path, rule, message}`` (``message`` repeats the sentence
        # the plain error carried).
        raise ToolError(json.dumps(exc.structured())) from None
    except (
        RateLimitExceededError,
        HoldAlreadyDecidedError,
        ProposalImmutableError,
        ValueError,
    ) as exc:
        raise ToolError(str(exc)) from None
    except ProposalTargetUnavailableError as exc:
        raise ToolError(exc.detail) from None


def _parse_proposal_id(proposal_id: str) -> uuid.UUID:
    try:
        return uuid.UUID(proposal_id)
    except (ValueError, AttributeError, TypeError) as exc:
        raise ToolError(
            f"invalid_request: proposal_id is not a valid UUID: {proposal_id!r}"
        ) from exc


@proposals_server.tool
async def submit(
    kind: str,
    action: dict[str, Any],
    rationale: str,
    confidence: str,
    importance: str,
    impact: str,
    target_fingerprint: str = "",
    agent_key: str | None = None,
    labels: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Submit a proposal for a bot-initiated action needing human (or
    TECH-5877 auto-judge) approval before it takes effect. Same body shape
    and validation as ``POST /proposals`` -- see ``service.create_proposal``.

    Paperclip agents: before submitting an Arcana brain proposal, read
    skills/paperclip/references/arcana-brain-proposals.md for payloads,
    citation rules, and current document-update support.

    FIRST call ``proposals_schema(kind)`` for the kind you are about to submit
    (``catalog_candidate``, ``site_catalog_match`` or ``applied_brief``): it returns the
    JSON Schema, its version, a guide to the action fields and valid examples. Follow it exactly; a
    submission that does not match is refused with 422 and a list of
    ``{path, rule}`` errors.

    ``action`` must contain ``target_id`` and ``action_type`` (both
    strings) -- these are the create-time dedup key, together with
    ``kind`` and the calling bot's own identity: resubmitting with the
    SAME ``(kind, target_id, action_type)`` updates the existing pending
    row in place rather than creating a duplicate. A different bot
    proposing the identical ``(kind, target_id, action_type)`` gets its
    own separate row. Exception: an open ``gmail_send`` proposal is never
    edited in place -- an identical resubmission returns it unchanged, a
    changed one fails with ``proposal ... cannot be changed by
    resubmission``; withdraw it and submit again for a new proposal.

    ``kind="gmail_send"`` (propose an email; ``action_type`` must be exactly
    ``send_email``, ``target_id`` must start with ``gmail:``)::

        {"target_id": "gmail:<token>", "action_type": "send_email",
         "to": ["a@example.com"], "cc": [], "bcc": [], "subject": "Hi",
         "body": "Hello", "attachments": []}

    Required: ``to`` (1-50 bare ``user@host.tld`` addresses, <=254 chars each,
    no names/``<>``/commas/spaces), ``subject`` (<=998), ``body`` (<=12000).
    Optional: ``cc``, ``bcc`` (50 recipients max across all three) and
    ``attachments`` (<=10 Google Drive file ID strings, not objects).
    No other fields (no ``from``); no control or invisible characters in
    addresses or subject. ``action`` is capped at 16 KiB.
    Never auto-approved: only the owner's own decision approves it. On
    approval the approvals service (not you) sends it once as the owner via
    an internal rh-google-mcp route; agents have no send tool. Via
    ``proposals_get`` you see only the proposal status: ``applied`` means
    approved, not delivered. The send result is shown to the owner on the
    decision page, not to you. A failed or unconfirmed send is final and
    never retried -- submit a NEW proposal. A changed resubmission of an
    open one is refused: withdraw and resubmit.

    ``kind="catalog_candidate"`` (propose a change to the opportunity catalog;
    reviewed by Arcadia, TECH-9214; call ``proposals_schema`` first, and
    ``catalog_get(target_key)`` to see whether the target exists and its version)::

        {"target_id": "concept:<slug>" | "pair:<concept-slug>:<MARKET>"
                       | "capability_map:<concept-slug>",
         "action_type": "create" | "upsert" | "delete",
         "payload": {...}, "base_version": 3, "reason": "...",
         "fact_check": [{"round": 1, "agreement_score": 80}],
         "citations": [{"revision_id": "...", "offset": 0, "length": 40, "quote": "..."}]}

    ``create``/``upsert`` carry ``payload`` (Arcadia's candidate payload schema:
    a concept for ``concept:<slug>``, a concept-market version for ``pair:...``, a
    capability map for ``capability_map:<slug>`` (``upsert`` only; read the rubric with
    ``catalog_capabilities``; a concept's ``taxonomy_area_code`` comes from ``catalog_taxonomy``)),
    a non-empty ``fact_check`` log (no minimum score) and, optionally, up to 10
    ``citations`` that each must resolve to YOUR OWN stored sources (same
    citation shape and check as Arcana brain proposals). ``base_version``
    (integer >= 1) is allowed on ``upsert`` only, naming the catalog version you
    edited; Arcadia requires it when it already holds that pair. ``delete``
    needs only ``target_id`` and ``reason`` and carries NO ``payload`` (ignore
    the ``DeletePayload`` branch of the payload schema's top-level ``anyOf``).
    A submission failing any check is refused with
    the reason. Content from health systems is refused. Never auto-approved:
    Arcadia's reviewers decide, not the owner. The proposal stays ``pending``
    until they do; then ``proposals_get`` shows ``status`` ``applied``,
    ``rejected`` or ``changes_requested``, plus the reviewers' ``decision_note``
    and ``external_ref`` (the Arcadia candidate id); the reviewer is never named.
    ``changes_requested`` closes the proposal: submit a NEW one with the changes.
    An open one is never edited in place (withdraw and resubmit). ``action`` is
    capped at 256 KiB.

    ``kind="site_catalog_match"`` (BLU-18; a site agent returns ONE catalog match
    for ONE site; checked and decided by Arcadia; call ``proposals_schema`` first)::

        {"target_id": "site-match:<site-slug>:<concept-slug>:<MARKET>:r<seq>",
         "action_type": "rank", "payload": {...}}

    ``payload`` carries ``schema_version``, ``ranking_request_id``, ``site_slug``,
    ``target_key``, ``row_version``, ``agent_score``, ``proposed_call``,
    ``rationale`` and cited ``need`` and ``risk`` lines, plus optional
    ``follow_up_questions`` and ``client_summary_draft`` (``proposals_schema`` is
    authoritative; citations are offsets into text Arcadia holds; no quote field,
    no person names). The board checks structure only and does
    not run the brain citation check or the health-system screen on this kind;
    Arcadia checks the rest. Never auto-approved, never decided by the owner,
    never edited in place (withdraw and resubmit). ``proposals_get`` shows
    ``applied`` (staff accepted) or ``rejected`` (dismissed or superseded) with
    the ``decision_note``; the reviewer is never named. ``action`` is capped at
    64 KiB.

    ``kind="applied_brief"`` (BLU-133; a site agent's applied brief for ONE site and ONE
    catalog opportunity, only for a task Arcadia sent that asks for one; checked and decided
    by Arcadia; call ``proposals_schema`` first)::

        {"target_id": "applied-brief:<site-slug>:<concept-slug>:<MARKET>",
         "action_type": "draft", "payload": {...}}

    ``payload`` carries ``schema_version``, ``request_id``, ``site_slug``, ``target_key``,
    ``row_version`` (copied from the task), ``mode``, ``site_knowledge_as_of``, ``rows``,
    ``facts``, ``open_questions`` and ``summary``, plus ``outside_research_as_of`` when outside
    research was done (``proposals_schema`` is authoritative; citations are offsets into text
    Arcadia holds, no quote field, no person names). The board checks structure only and does
    not run the brain citation check or the health-system screen on this kind. Never
    auto-approved, never decided by the owner, never edited in place (withdraw and resubmit).
    ``proposals_get`` shows ``applied`` or ``rejected`` with the ``decision_note``; the reviewer
    is never named. ``action`` is capped at 64 KiB.

    Cross-brain (TECH-7665, off unless the board enables it): for
    ``arcana_source_add`` and ``site_account_add``, ``action.target`` may name ANOTHER agent's
    brain (a board agent id or sub). Any agent may propose. Owners must approve before apply,
    except that an operator-allowlisted judge rule may stand in for the owners' approvals for
    ``arcana_source_add``; ``site_account_add`` always requires human approval. An unknown or
    inactive target is an opaque ``target_not_found``. A cross-brain proposal takes no citations
    (refused at submit, TECH-7721).

    The document kinds ``arcana_source_add``, ``arcana_source_revise`` and ``site_account_add``
    permit up to 4 MiB serialized ``action`` data; the MCP transport caps the whole request body
    at 4 MiB, so the usable size is slightly lower. Other action-size limits are documented by
    their proposal kind.

    ``confidence``/``importance``/``impact`` must each be ``"low"``,
    ``"medium"``, or ``"high"``. ``priority`` is always server-derived --
    there is no caller-supplied priority. Rate-limited per bot (TECH-5875).
    Immediately judged by the TECH-5877 kind-scoped deterministic rules
    engine -- a proposal that clears it resolves synchronously in this
    call's own response (``status`` will already be a terminal one, e.g.
    ``"applied"``), not left sitting at ``"pending"``.

    ``labels``: optional small mapping (TECH-8080 PR9) for the routine's
    decision log. Supported keys: ``lane``, ``source_type``, ``evidence_type``.
    Values must be strings matching ``^[a-z][a-z0-9_]{0,31}$`` (1-32 chars,
    no nesting). Unknown keys are rejected with 422. Absent labels are omitted
    from responses.

    ``target_fingerprint`` is DEPRECATED, OPTIONAL, and ignored (bug
    fix): the value actually stored is computed server-side, by
    re-fetching the target's current fingerprint at submission time --
    see ``service.create_proposal``'s own docstring. Omit it, or pass
    ``""``, with no error; a caller that still sends a non-empty value
    (for backward compatibility with existing callers) gets no special
    treatment either -- it's accepted and silently ignored either way.

    ``agent_key``: optional key when running multiple agents under one token.
    Resolves to a registered agent row for best-effort attribution
    (``sender_agent_id``).
    """
    bot_sub = _require_bot_sub()
    if agent_key is not None and not isinstance(agent_key, str):
        raise ToolError("invalid_request: agent_key must be a string")
    if not isinstance(action, dict):
        raise ToolError("invalid_request: action must be an object")
    try:
        kind = service.validate_proposal_string_field(
            "kind", kind, max_length=service.MAX_PROPOSAL_KIND_LENGTH
        )
    except ValueError as exc:
        raise ToolError(f"invalid_request: {exc}") from exc
    action_limit = service.max_proposal_action_bytes(kind)
    if service.proposal_action_serialized_bytes(action) > action_limit:
        raise ToolError(f"invalid_request: action exceeds {action_limit} bytes serialized")
    try:
        rationale = service.validate_proposal_string_field("rationale", rationale)
        target_fingerprint = service.validate_proposal_string_field(
            "target_fingerprint", target_fingerprint, required=False
        )
        labels = service.validate_proposal_labels(labels)
        for action_field in ("target_id", "action_type"):
            if action_field in action:
                service.validate_proposal_string_field(
                    f"action.{action_field}",
                    action.get(action_field),
                    max_length=service.MAX_PROPOSAL_ACTION_FIELD_LENGTH,
                )
        for level_name, level_value in (
            ("confidence", confidence),
            ("importance", importance),
            ("impact", impact),
        ):
            if not isinstance(level_value, str):
                raise ValueError(f"{level_name} must be a string")
            service.validate_hold_level(level_value, level_name)
    except ValueError as exc:
        raise ToolError(f"invalid_request: {exc}") from None

    # _require_bot_sub() above already raised if get_access_token() were
    # None (Argus review round-1 suggestion) -- but re-guard this second,
    # independent contextvar lookup explicitly rather than assuming that
    # guarantee still holds (Argus review round-2 suggestion): an
    # unguarded second call would raise an unhandled AttributeError, not a
    # clean ToolError, if a future FastMCP contextvar regression ever made
    # this call return None where the earlier one didn't.
    token = get_access_token()
    if token is None:
        raise ToolError("no access token provided")
    token_owner_sub = service.resolve_proposal_owner_sub(token)
    async with get_session_factory()() as session:
        agent, owner_sub = await service.resolve_proposal_agent_and_owner(
            session,
            bot_sub=bot_sub,
            agent_key=agent_key,
            token_owner_sub=token_owner_sub,
        )

    if owner_sub is None:
        raise ToolError(
            "owner_sub_unresolvable: no owner_sub claim on the bot's token, and no "
            "registered board agent to fall back to"
        )

    async with (
        get_session_factory()() as session,
        _map_proposal_errors(),
    ):
        return await service.create_proposal(
            session,
            kind=kind,
            proposed_by_bot_id=bot_sub,
            owner_sub=owner_sub,
            action=action,
            rationale=rationale,
            confidence=confidence,
            importance=importance,
            impact=impact,
            judge=plugins.get_proposal_judge(),
            target_fingerprint=target_fingerprint,
            sender_agent_id=agent.id if agent else None,
            labels=labels,
        )


@proposals_server.tool
async def schema(kind: str) -> dict[str, Any]:
    """Read-only: the schema an agent must follow to submit a proposal of
    ``kind`` (TECH-9214). Call it before ``proposals_submit``. Available to any
    bot that can submit proposals.

    For ``kind="site_catalog_match"`` returns the same keys with the version-1
    payload schema (the root object), a guide and one ``rank`` example.

    For ``kind="applied_brief"`` returns the same keys with the version-1 payload
    schema (the root object), a guide and one ``draft`` example.

    For ``kind="catalog_candidate"`` returns ``{"kind", "schema_version",
    "schema_sha256", "schema_source", "schema", "guide", "examples"}``:
    ``schema`` is Arcadia's JSON Schema for the ``action.payload`` (a concept,
    a concept-market row, or a delete: use ``$defs/ConceptPayload`` for a
    ``concept:<slug>`` target and ``$defs/ConceptMarketPayload`` for a
    ``pair:<slug>:<MARKET>`` target, ``$defs/CapabilityMapPayload`` for a
    ``capability_map:<slug>`` target), ``guide`` explains the actions,
    ``target_id`` forms and required fields, and ``examples`` holds a valid
    ``create``, ``upsert`` and ``delete`` action, a ``create`` of a new concept
    with the version 5 brief fields, a version 6 ``create`` carrying a first
    page, and a capability map ``upsert``. Call it again before each
    new submission: ``schema_version`` is how you notice a change.
    A kind with no published schema raises ``invalid_request`` naming the kinds that have one.
    """
    _require_bot_sub()
    try:
        kind = service.validate_proposal_string_field(
            "kind", kind, max_length=service.MAX_PROPOSAL_KIND_LENGTH
        )
    except ValueError as exc:
        raise ToolError(f"invalid_request: {exc}") from exc
    found = proposal_schemas.schema_for_kind(kind)
    if found is None:
        raise ToolError(
            "invalid_request: no schema is published for this kind; "
            f"kinds with a schema: {', '.join(sorted(proposal_schemas.SCHEMAS))}"
        )
    return found


@proposals_server.tool
async def get(proposal_id: str) -> dict[str, Any]:
    """Poll a single proposal's current status/decision outcome by id --
    the synchronous ``proposals_submit`` response is otherwise the only
    place a bot ever learns what happened to its own proposal (e.g. if a
    human decided it later). Sender-only: an unknown ``proposal_id`` and
    one that exists but belongs to a DIFFERENT bot both raise the same
    uniform ``access_denied`` error. Omits ``decided_by_actor_id`` when
    the proposal was decided by a human -- that reviewer's identity is
    never disclosed to the submitting bot.
    """
    bot_sub = _require_bot_sub()
    hold_id = _parse_proposal_id(proposal_id)
    async with get_session_factory()() as session, _map_proposal_errors():
        return await service.get_proposal_for_bot(
            session, hold_id=hold_id, requesting_bot_sub=bot_sub
        )


@proposals_server.tool
async def list_pending(
    limit: int = 50, order: Literal["created_at", "log"] = "created_at", since: str | None = None
) -> dict[str, Any]:
    """List the calling bot's OWN still-``pending`` proposals. Scoped to proposals
    THIS bot submitted -- never another bot's. ``limit`` is clamped to [1, 200];
    ``has_more`` is ``True`` if more pending proposals exist beyond the returned page.

    Ordering modes:
    - ``order="created_at"`` (default): Oldest first by ``created_at ASC, id ASC``.
      Returns ``proposals`` and ``has_more``. ``since`` is not permitted.
    - ``order="log"``: Incremental feed ordered by commit-ordered ``log_seq ASC``.
      Returns ``next_cursor`` alongside ``proposals`` and ``has_more``. When ``since``
      is provided, resumes pagination strictly after the watermark.

    Delivery contract for ``order="log"``: at-least-once, never-miss, per-bot monotonic.
    Consumer polling pattern:
    ```python
    cursor = load_watermark()                     # may be None
    while True:
        r = await proposals_list_pending(order="log", since=cursor, limit=200)
        for p in r["proposals"]:
            handle(p)                             # idempotent by proposal_id
        cursor = r.get("next_cursor") or cursor
        save_watermark(cursor)                    # opaque string, no payloads
        if not r["has_more"]:
            break
    ```

    A proposal briefly disappears from this list, WITHOUT appearing in
    ``proposals_list_history`` either, the moment a decide or the
    TECH-5877 auto-judge claims it (transient ``applying`` status) -- it
    reappears in ``list_history`` once that claim resolves to a terminal
    status. This is not an error; poll ``proposals_get`` by id during that
    window if you need the proposal's status specifically.
    """
    bot_sub = _require_bot_sub()
    if order not in ("created_at", "log"):
        raise ToolError("invalid order: must be 'created_at' or 'log'")
    if since is not None and order != "log":
        raise ToolError("since requires order='log'")
    async with get_session_factory()() as session, _map_proposal_errors():
        return await service.list_proposals_for_bot(
            session,
            requesting_bot_sub=bot_sub,
            statuses=("pending",),
            limit=limit,
            order=order,
            since=since,
            cursor_kind="pending",
        )


@proposals_server.tool
async def list_history(
    limit: int = 50, order: Literal["created_at", "log"] = "created_at", since: str | None = None
) -> dict[str, Any]:
    """List the calling bot's OWN already-actioned proposals -- every one
    that has left ``pending``/the transient ``applying`` state for good
    (``applied``, ``apply_failed``, ``rejected``, ``stale``, or
    ``withdrawn``). Scoped to proposals THIS bot submitted -- never another bot's.
    Omits ``decided_by_actor_id`` on any row decided by a human -- that reviewer's
    identity is never disclosed to the submitting bot.
    ``limit`` is clamped to [1, 200]; ``has_more`` is ``True`` if more actioned
    proposals exist beyond the returned page.

    Ordering modes:
    - ``order="created_at"`` (default): Oldest first by ``created_at ASC, id ASC``.
      Returns ``proposals`` and ``has_more``. ``since`` is not permitted.
    - ``order="log"``: Incremental feed ordered by commit-ordered ``log_seq ASC``.
      Returns ``next_cursor`` alongside ``proposals`` and ``has_more``. When ``since``
      is provided, resumes pagination strictly after the watermark.

    Delivery contract for ``order="log"``: at-least-once, never-miss, per-bot monotonic.
    Consumer polling pattern:
    ```python
    cursor = load_watermark()                     # may be None
    while True:
        r = await proposals_list_history(order="log", since=cursor, limit=200)
        for p in r["proposals"]:
            handle(p)                             # idempotent by proposal_id
        cursor = r.get("next_cursor") or cursor
        save_watermark(cursor)                    # opaque string, no payloads
        if not r["has_more"]:
            break
    ```

    A proposal in the transient ``applying`` status (claimed by a decide
    or the TECH-5877 auto-judge, not yet resolved) does not appear here
    either -- see ``proposals_list_pending``'s docstring for that gap.
    """
    bot_sub = _require_bot_sub()
    if order not in ("created_at", "log"):
        raise ToolError("invalid order: must be 'created_at' or 'log'")
    if since is not None and order != "log":
        raise ToolError("since requires order='log'")
    async with get_session_factory()() as session, _map_proposal_errors():
        return await service.list_proposals_for_bot(
            session,
            requesting_bot_sub=bot_sub,
            statuses=service.PROPOSAL_TERMINAL_STATUSES,
            limit=limit,
            order=order,
            since=since,
            cursor_kind="history",
        )


@proposals_server.tool
async def withdraw(proposal_id: str, reason: str | None = None) -> dict[str, Any]:
    """Retract the calling bot's own still-``pending`` proposal, most
    useful when the bot has since determined it's stale or simply wrong
    and wants it retracted before a human (or the TECH-5877 auto-judge)
    can decide it -- NOT for freeing up the create-time dedup key (a
    resubmission for the same target already updates the existing pending
    row in place; see ``service.withdraw_proposal``'s own docstring).
    Sender-only, same uniform ``access_denied`` posture as
    ``proposals_get``. Only a ``pending`` proposal can be withdrawn -- any
    other status (including the transient ``applying``, meaning a decide
    or the auto-judge has already claimed it) raises an error naming the
    hold's current status.
    """
    bot_sub = _require_bot_sub()
    hold_id = _parse_proposal_id(proposal_id)
    if reason is not None:
        if not isinstance(reason, str):
            raise ToolError("invalid_request: reason must be a string")
        if len(reason) > service.MAX_DECISION_REASON_LENGTH:
            raise ToolError(
                f"invalid_request: reason exceeds {service.MAX_DECISION_REASON_LENGTH} characters"
            )
    async with get_session_factory()() as session, _map_proposal_errors():
        return await service.withdraw_proposal(
            session, hold_id=hold_id, requesting_bot_sub=bot_sub, reason=reason
        )


# --- External resolution (TECH-9214) -----------------------------------------------
#
# A proposal of an externally resolved kind (``catalog_candidate``) is decided
# by an external system's reviewers, not by the owner. That system reports the
# outcome here. Admin tool: only a dedicated service identity may call it, and it
# can only close proposals of those kinds.

PROPOSAL_RESOLVE_EXTERNAL_ALLOWED_SUBS_ENV = "PROPOSAL_RESOLVE_EXTERNAL_ALLOWED_SUBS"


async def _require_resolver_sub() -> str:
    """The caller's sub, only for a verified agent-jwt service token that carries
    ``PROPOSAL_RESOLVE_EXTERNAL_SCOPE`` AND whose sub is listed in
    ``PROPOSAL_RESOLVE_EXTERNAL_ALLOWED_SUBS`` (comma separated, read on every
    call, default empty so nobody can resolve until an operator names the
    service identity). The scope is also enforced by ``TOOL_SCOPES``; checking
    it and the allowlist here keeps the tool closed if either layer slips. Every
    refusal that reaches this handler is audited (one the scope middleware stops
    first is only logged)."""
    token = get_access_token()
    if token is None:
        raise ToolError("no access token provided")
    sub = try_resolve_email(token)
    if is_interactive_token(token):
        reason = "not_agent_token"
    elif sub is None:
        raise ToolError("unable to resolve caller identity from token claims")
    elif PROPOSAL_RESOLVE_EXTERNAL_SCOPE not in scopes_for_token(token):
        reason = "missing_scope"
    elif sub not in {
        entry.strip()
        for entry in os.environ.get(PROPOSAL_RESOLVE_EXTERNAL_ALLOWED_SUBS_ENV, "").split(",")
        if entry.strip()
    }:
        reason = "sub_not_allowed"
    else:
        return sub
    async with get_session_factory()() as session:
        await service.audit_denied_resolve_external(
            session, actor_sub=sub or "unknown", reason=reason
        )
    raise ToolError("access_denied: not permitted to resolve proposals")


@proposals_server.tool
async def admin_resolve_external(
    proposal_id: str,
    outcome: Literal["applied", "rejected", "changes_requested"],
    external_ref: str,
    note: str | None = None,
) -> dict[str, Any]:
    """ADMIN (service identity only): report an external reviewer system's
    decision on a pending ``catalog_candidate`` proposal (TECH-9214). Requires
    the ``proposals:resolve_external`` scope AND a sub on
    ``PROPOSAL_RESOLVE_EXTERNAL_ALLOWED_SUBS``; interactive callers and bots are
    refused. Only a proposal of an externally resolved kind can be resolved.

    ``outcome``: ``applied`` (the catalog accepted it), ``rejected`` or
    ``changes_requested`` (both close the proposal; the bot submits a new one).
    ``external_ref`` is the external system's id (Arcadia's candidate id).
    ``note`` is shown to the submitting bot by ``proposals_get`` and is required
    for ``rejected`` and ``changes_requested``; never put a reviewer's name or
    contact in it, since the bot must not learn who decided.

    Idempotent on ``(proposal_id, outcome)``: repeating a recorded outcome
    returns the proposal with ``already_recorded: true`` and changes nothing.
    A different outcome after one is recorded, or a proposal that is withdrawn
    or otherwise not pending, fails with ``already_decided``. Errors are
    ``unknown_proposal``, ``not_externally_resolved``, ``already_decided`` and
    ``invalid_request``, prefixed to the message. Applies nothing and writes
    nothing outward.
    """
    resolver_sub = await _require_resolver_sub()
    hold_id = _parse_proposal_id(proposal_id)
    try:
        async with get_session_factory()() as session:
            return await service.resolve_external_proposal(
                session,
                resolver_sub=resolver_sub,
                hold_id=hold_id,
                outcome=outcome,
                note=note,
                external_ref=external_ref,
            )
    except ExternalResolutionError as exc:
        raise ToolError(f"{exc.code}: {exc}") from None


# --- Arcana private-brain source reads (TECH-7170 pilot) -----------------------
#
# The bot reads back ITS OWN stored source through the board; it never holds an
# Arcana key. ``bot_id`` is the verified token's own sub and is the ONLY
# authority passed on -- there is deliberately no brain/company/bot parameter.
# The board's service read token (``proposals:arcana_read``, held by the board,
# never by the bot) is used by ``rh_comms_plugins.arcana_read_http_client``,
# which exists only in the board-derived image; the base board image has no such
# package, so these tools then fail closed with a fixed message.

_ARCANA_READ_UNAVAILABLE = "arcana source reads are not available"
# Mirror the approvals package's own span bounds (arcana_contracts.MAX_SPAN_*)
# so an oversized request fails here, before any read. The package remains the
# authority: if these ever drift below its limits the only effect is an earlier,
# clearer rejection; above them, the package's own check still rejects.
_MAX_SPAN_OFFSET = 10_000_000
_MAX_SPAN_LENGTH = 100_000
_METADATA_FIELDS = (
    "brain_id",
    "logical_id",
    "revision_id",
    "sha256",
    "filename",
    "status",
    "created_at",
)
_SPAN_FIELDS = ("brain_id", "revision_id", "offset", "length", "text")


def _arcana_read_client() -> Any:
    try:
        from rh_comms_plugins import (  # type: ignore[import-not-found,unused-ignore]
            arcana_read_http_client,
        )
    except ImportError:
        raise ToolError(_ARCANA_READ_UNAVAILABLE) from None
    return arcana_read_http_client


def _project(value: Any, fields: tuple[str, ...]) -> dict[str, Any]:
    """Only the named fields, never whatever else the client object carries.
    A field the client no longer returns is drift against the approvals
    package: fail closed rather than hand the bot a silent ``None``."""
    missing = [name for name in fields if not hasattr(value, name)]
    if missing:
        logger.error("arcana read client result is missing fields: %s", ", ".join(missing))
        raise ToolError(_ARCANA_READ_UNAVAILABLE)
    return {name: getattr(value, name) for name in fields}


def _require_identifier(name: str, value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ToolError(f"invalid_request: {name} must be a non-empty string")


def _require_int(name: str, value: Any, *, minimum: int, maximum: int) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ToolError(f"invalid_request: {name} must be an integer in [{minimum}, {maximum}]")


@proposals_server.tool
async def arcana_source_metadata(logical_id: str) -> dict[str, Any]:
    """Look up the calling bot's OWN stored private-brain source by
    ``logical_id``. Returns ``{"exists": false}`` when it has none, else
    ``exists: true`` with its ``brain_id``, ``logical_id``, ``revision_id``,
    ``sha256``, ``filename``, ``status`` and ``created_at``.
    Scoped to the caller by its verified token; no other bot's or brain's
    source is ever reachable."""
    bot_sub = _require_bot_sub()
    _require_identifier("logical_id", logical_id)
    client = _arcana_read_client()
    try:
        found = await client.fetch_source_metadata(bot_sub, logical_id)
    except Exception:
        # Detail goes to the operator log only, never to the bot.
        logger.warning("arcana source metadata read failed", exc_info=True)
        raise ToolError(_ARCANA_READ_UNAVAILABLE) from None
    if found is None:
        return {"exists": False}
    return {**_project(found, _METADATA_FIELDS), "exists": True}


@proposals_server.tool
async def arcana_source_span(revision_id: str, offset: int, length: int) -> dict[str, Any]:
    """Read ``length`` characters of the calling bot's OWN stored source
    revision, starting at ``offset``. Offsets count Unicode code points over
    the STORED markdown, including its leading ``Source document: <filename>``
    marker line and blank line -- not over the body originally proposed. A
    revision that is not the caller's, or a span out of bounds, fails."""
    bot_sub = _require_bot_sub()
    _require_identifier("revision_id", revision_id)
    _require_int("offset", offset, minimum=0, maximum=_MAX_SPAN_OFFSET)
    _require_int("length", length, minimum=1, maximum=_MAX_SPAN_LENGTH)
    client = _arcana_read_client()
    try:
        span = await client.fetch_source_span(bot_sub, revision_id, offset, length)
    except Exception:
        # Detail goes to the operator log only, never to the bot.
        logger.warning("arcana source span read failed", exc_info=True)
        raise ToolError(_ARCANA_READ_UNAVAILABLE) from None
    return _project(span, _SPAN_FIELDS)
