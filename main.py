"""agent-comms-mcp entrypoint.

MCP service for permissioned, structured agent-to-agent communications.
Mounts the comms provider behind Okta OIDC (humans) + agent-jwt JWT (agents)
auth, with fail-closed per-tool scope enforcement.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import time
import uuid
from typing import Any, NoReturn

import mcp.types as mt
from fastmcp import FastMCP
from fastmcp.exceptions import ResourceError, ToolError
from fastmcp.server.dependencies import get_access_token
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools import ToolResult
from mcp.server.lowlevel.server import NotificationOptions
from mcp.shared.exceptions import McpError
from pydantic import AnyUrl
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response

import models
import plugins
import service
import subscriptions
from auth import build_auth_provider
from db import database_url, get_session_factory
from exceptions import (
    AccessDeniedError,
    AgentRetiredError,
    ConversationArchivedError,
    DelegatedDecisionRefusedError,
    ExternalResolutionError,
    HoldAlreadyDecidedError,
    HoldAwaitingAutoReviewError,
    HoldExpiredError,
    InvalidConversationStateError,
    InvalidOwnerReassignmentError,
    InvalidProposalActionError,
    ProposalDecisionValidationError,
    ProposalImmutableError,
    ProposalTargetUnavailableError,
    RateLimitExceededError,
)
from identity import AGENT_JWT_ISSUER, try_resolve_email
from observability import (
    configure_logging,
    log_scope_denial,
    log_tool_call,
    log_user_active,
)
from plugins import validate_configuration as validate_plugin_configuration
from providers.catalog import catalog_server
from providers.comms import (
    ResourceSubscribeDeniedError,
    authorize_resource_subscribe,
    comms_server,
)
from providers.proposals import proposals_server
from scopes import (
    PROPOSAL_APPLY_RECORD_SCOPE,
    PROPOSAL_DECIDE_DELEGATED_SCOPE,
    PROPOSAL_FORWARD_REFUSAL_SCOPE,
    PROPOSAL_SUBMIT_SCOPE,
    check_resource_scope,
    is_admin_caller,
    is_interactive_token,
    required_scope_for,
    required_scope_for_resource,
    safe_client_id,
    scopes_for_token,
)
from wake_delivery import wake_delivery_lifespan

configure_logging()

logger = logging.getLogger(__name__)

# Log configured per-bot proposal rate limit overrides once at startup, after
# logging is configured (TECH-8080).
service.log_proposal_rate_limit_overrides()

# Log configured proposal auto-approval kill switch and daily caps once at startup (TECH-8080 PR13).
service.log_proposal_auto_approve_config()


# Uniform denial messages — identical across denial categories so the scope
# registry cannot be enumerated by probing denial messages. The missing
# scope is logged server-side only (see ``log_scope_denial``).
_DENIAL_MESSAGE = "insufficient_scope: tool '{tool_name}' requires elevated permissions"
_RESOURCE_DENIAL_MESSAGE = "insufficient_scope: resource '{uri}' requires elevated permissions"

# Flat scope requirement for resources/list and resources/templates/list
# (see ScopeEnforcementMiddleware._gate_resource_listing) — every resource
# this service registers today requires comms:read (TECH-5903).
_LIST_RESOURCES_REQUIRED_SCOPE = "comms:read"


class ScopeEnforcementMiddleware(Middleware):
    """Enforce agent-jwt scopes on every tool dispatch.

    Runs *inside* ``ObservabilityMiddleware``: middleware are registered in
    outer→inner order, and observability is registered first. ToolErrors
    raised here propagate outward through ObservabilityMiddleware, which
    records them as failed ``tool_call`` events. **Do not reorder middleware
    registration** — moving scope enforcement outermost would hide scope
    denials from the observability log.

    Behavior:
      * Interactive callers (Okta OIDC) bypass the check — verified via
        ``is_interactive_token``.
      * agent-jwt Bearer callers must present a token whose ``scopes`` claim
        contains the scope listed in ``scopes.TOOL_SCOPES`` for the tool.
      * Any tool not present in ``TOOL_SCOPES`` is rejected for agent-jwt
        callers (fail-closed). New tools must be enrolled in the same PR
        that introduces them.
      * Missing auth context (no token, non-interactive) is rejected —
        FastMCP should never dispatch unauthenticated calls, but they must
        not be silently allowed if it ever does.

    Every denial branch emits a structured ``scope_denial`` event (see
    observability.py) and raises the uniform client-facing denial message.
    """

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        tool_name: str = context.message.name
        token = get_access_token()

        if is_interactive_token(token):
            # Okta-authenticated human — bypass scope enforcement.
            return await call_next(context)

        if token is None:
            self._deny(tool_name, reason="missing_token", client_id=None)

        required = required_scope_for(tool_name)
        if required is None:
            # Fail-closed: agent-jwt caller invoking a tool with no scope mapping.
            self._deny(tool_name, reason="tool_not_enrolled", client_id=safe_client_id(token))

        # agent-jwt tokens carry scopes in the ``scopes`` LIST claim, which
        # FastMCP's JWTVerifier does NOT map onto ``token.scopes`` — read the
        # raw claim via ``scopes_for_token`` (see scopes.py).
        if required not in scopes_for_token(token):
            self._deny(
                tool_name,
                reason="missing_scope",
                client_id=safe_client_id(token),
                required_scope=required,
            )

        return await call_next(context)

    async def on_read_resource(
        self,
        context: MiddlewareContext[mt.ReadResourceRequestParams],
        call_next: CallNext[mt.ReadResourceRequestParams, Any],
    ) -> Any:
        """Enforce agent-jwt scopes on resource reads (mirrors the tool path).

        Every resource ``providers.comms`` registers is enrolled in
        ``scopes.RESOURCE_SCOPES``/``RESOURCE_TEMPLATE_SCOPES`` (TECH-5903);
        an unenrolled resource URI is fail-closed for agent-jwt callers by
        default, same contract as an unenrolled tool.
        """
        uri = str(context.message.uri)
        token = get_access_token()

        if check_resource_scope(token, uri):
            return await call_next(context)

        # `check_resource_scope` only answers the yes/no authorization
        # question (it deliberately collapses "not enrolled" and "scope
        # missing" into a single False, per its own docstring); authorization
        # itself is already decided by this point (denied, since the early
        # return above didn't fire) -- everything below is reachable and
        # runs real side effects (structured denial logging, raising
        # `ResourceError`), it just re-derives WHICH denial reason to log,
        # since that breakdown isn't part of `check_resource_scope`'s
        # boolean return (Argus round-3 SUGGESTION: the prior wording of
        # this comment misleadingly called the block itself "dead code").
        if token is None:
            self._deny_resource(uri, reason="missing_token", client_id=None)

        required = required_scope_for_resource(uri)
        if required is None:
            self._deny_resource(
                uri, reason="resource_not_enrolled", client_id=safe_client_id(token)
            )

        self._deny_resource(
            uri,
            reason="missing_scope",
            client_id=safe_client_id(token),
            required_scope=required,
        )

    async def on_list_resources(
        self,
        context: MiddlewareContext[mt.ListResourcesRequest],
        call_next: CallNext[mt.ListResourcesRequest, Any],
    ) -> Any:
        """Gate ``resources/list`` on ``comms:read`` for agent-jwt callers.

        The listed metadata (URI/name/description) is static and
        non-sensitive, but this keeps "an agent-jwt token with zero scopes
        learns nothing" true even for listing, same interactive bypass as
        every other hook. Flat scope requirement (not per-resource) because
        every resource this service registers today requires the same
        ``comms:read`` scope (TECH-5903) — if a resource requiring a
        different scope is ever added, listing would need to become
        per-item filtering instead of an all-or-nothing gate.
        """
        return await self._gate_resource_listing("resources/list", call_next, context)

    async def on_list_resource_templates(
        self,
        context: MiddlewareContext[mt.ListResourceTemplatesRequest],
        call_next: CallNext[mt.ListResourceTemplatesRequest, Any],
    ) -> Any:
        """Gate ``resources/templates/list`` on ``comms:read`` — see ``on_list_resources``."""
        return await self._gate_resource_listing("resources/templates/list", call_next, context)

    @staticmethod
    async def _gate_resource_listing(
        pseudo_uri: str,
        call_next: CallNext[Any, Any],
        context: MiddlewareContext[Any],
    ) -> Any:
        """Shared body for ``on_list_resources``/``on_list_resource_templates``.

        ``pseudo_uri`` is a fixed, non-URI label (not a real resource URI —
        there is no single URI to attribute a *listing* denial to) fed to
        ``_deny_resource`` purely so its existing ``scope_denial`` logging
        and ``ResourceError`` shape are reused unchanged rather than
        duplicated for this call site.
        """
        token = get_access_token()

        if is_interactive_token(token):
            return await call_next(context)

        if token is None:
            ScopeEnforcementMiddleware._deny_resource(
                pseudo_uri, reason="missing_token", client_id=None
            )
        if token is None:
            # Not an `assert` (Argus round-2 BLOCKING catch, same reasoning
            # as the `_okta_server is None` check above): assertions are
            # stripped under `python -O`/`-OO`, which would silently let
            # `None` flow into `scopes_for_token` below instead of failing
            # loudly here. `_deny_resource` is `NoReturn` so this branch is
            # unreachable in practice — but that guarantee lives entirely
            # in a separate function's annotation, not in this branch's own
            # control flow.
            raise RuntimeError("_deny_resource must have raised: token should be non-None here")

        if _LIST_RESOURCES_REQUIRED_SCOPE not in scopes_for_token(token):
            ScopeEnforcementMiddleware._deny_resource(
                pseudo_uri,
                reason="missing_scope",
                client_id=safe_client_id(token),
                required_scope=_LIST_RESOURCES_REQUIRED_SCOPE,
            )

        return await call_next(context)

    @staticmethod
    def _deny(
        tool_name: str,
        *,
        reason: str,
        client_id: str | None,
        required_scope: str | None = None,
    ) -> NoReturn:
        """Log a structured ``scope_denial`` event and raise a uniform ToolError."""
        log_scope_denial(
            tool=tool_name,
            reason=reason,
            client_id=client_id or "unknown",
            required_scope=required_scope,
        )
        raise ToolError(_DENIAL_MESSAGE.format(tool_name=tool_name))

    @staticmethod
    def _deny_resource(
        uri: str,
        *,
        reason: str,
        client_id: str | None,
        required_scope: str | None = None,
    ) -> NoReturn:
        """Resource-read analogue of ``_deny`` — raises ResourceError."""
        log_scope_denial(
            tool=uri,
            reason=reason,
            client_id=client_id or "unknown",
            required_scope=required_scope,
        )
        raise ResourceError(_RESOURCE_DENIAL_MESSAGE.format(uri=uri))


class ObservabilityMiddleware(Middleware):
    """Emit a structured ``tool_call`` event for every tool dispatch.

    Records wall-clock duration, success/failure, and a privacy-safe user
    identifier. Identity resolution is issuer-gated: agent-jwt tokens resolve
    strictly via ``try_resolve_email`` so
    forged email claims cannot poison ``log_user_active``; Okta tokens
    prefer the canonical ``upstream_claims.email`` threaded through the
    OIDCProxy, falling back to the shared resolver.

    Known gap (TECH-5965, filed from a TECH-5903 Argus round-1 SUGGESTION):
    this only hooks ``on_call_tool``. Resource
    *denials* are observable via ``ScopeEnforcementMiddleware``'s own
    ``scope_denial`` event (``_deny_resource``), but a successful resource
    read or list emits no equivalent of this class's ``tool_call`` event --
    that surface is invisible in metrics today. Not addressed in this PR;
    add ``on_read_resource``/``on_list_resources``/``on_list_resource_templates``
    hooks here before Phase B's subscription notifications make resource
    traffic volume-relevant.
    """

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        tool_name: str = context.message.name
        t0 = time.monotonic()
        error_type: str | None = None
        try:
            result: ToolResult = await call_next(context)
            return result
        except Exception as exc:
            error_type = type(exc).__name__
            raise
        finally:
            duration_ms = (time.monotonic() - t0) * 1000
            email: str | None = None
            try:
                token = get_access_token()
                if token is not None:
                    if token.claims.get("iss") == AGENT_JWT_ISSUER:
                        email = try_resolve_email(token)
                    else:
                        upstream: dict[str, Any] = token.claims.get("upstream_claims", {})
                        email = upstream.get("email") or try_resolve_email(token)
            except Exception:
                # WARN so a regression in claim extraction surfaces in
                # CloudWatch without flipping the ECS log level to DEBUG.
                logger.warning("Failed to extract user identity for observability", exc_info=True)
            log_tool_call(
                tool=tool_name,
                duration_ms=duration_ms,
                success=error_type is None,
                error_type=error_type,
                email=email,
            )
            if email:
                log_user_active(email)


# Built once and reused by the non-MCP approval HTTP routes below (TECH-5389
# PR2): mcp.custom_route registers plain Starlette routes OUTSIDE MultiAuth
# (verified against this server's own /health route, which self-documents
# that fact) -- so /approvals/{hold_id}/decide and /approvals/pending must
# self-verify their bearer token against the SAME provider instance FastMCP
# uses for /mcp, rather than a second, independently-configured one.
_auth_provider = build_auth_provider()

# The interactive-only gate below (TECH-5389 pluggable-auth-verification
# revision, plan doc §9/§15) must be structural by WHICH PROVIDER verified
# the token, not by inspecting claims on a token that was verified through
# the combined agent+interactive chain: MultiAuth.verify_token tries
# _auth_provider's sources -- the Okta server, then each agent-token
# verifier -- in order and returns the first success, so verifying against
# `_auth_provider.server` directly (bypassing MultiAuth's verifier chain
# entirely) means no agent-token verifier, default or a future TECH-5396
# plugin, is EVER consulted for authorization on this surface. `.server` is
# the exact same OktaOIDCProxy instance MultiAuth itself uses as its first
# source -- not a second, independently-constructed one.
_okta_server = _auth_provider.server
if _okta_server is None:
    # Not an `assert` (Argus round-1 BLOCKING catch): assertions are
    # stripped under `python -O`/`-OO`, which would silently boot with
    # `_okta_provider` unset and fail every approval request at runtime
    # instead of failing here at startup.
    raise RuntimeError("build_auth_provider() always sets server=Okta")
_okta_provider = _okta_server

mcp: FastMCP[Any] = FastMCP(
    "agent-comms-mcp",
    lifespan=wake_delivery_lifespan,
    instructions=(
        "Permissioned, structured agent-to-agent communications layer. "
        "Supports EA-style agents negotiating availability "
        "and coordinating tasks across users via scoped, structured "
        "messages — no free text except the 'note' type (info-barrier "
        "sensitive: posts immediately unless it would cross an ownership "
        "boundary, in which case it is held for human approval rather than "
        "denied — see comms_post_message and comms_get_hold_status). "
        "Register with comms_register, then use "
        "comms_start_conversation with conversation_type 'internal' (same "
        "verified owner, invite/accept same as the other types — the "
        "distinction is the ownership check, not the invite flow), "
        "'asymmetric' (owner sets intersect, invite/accept), or 'open' "
        "(unrestricted, invite/accept). "
        "comms_post_message negotiates availability (availability_request/"
        "response, counter_proposal, confirm, decline, needs_clarification) "
        "or coordinates a task (task_assign, task_report, task_complete, "
        "task_decline, task_cancel) within a conversation. comms_inbox / "
        "comms_get_conversation / comms_list_conversations read, and "
        "comms_accept / comms_decline_invite / comms_invite / comms_leave "
        "manage membership. comms_whoami returns the authenticated caller's "
        "identity, scopes, board status ('active', 'suspended', 'not_registered'), "
        "and sibling identity suggestions. agent_token_verifier reports the service "
        "caller's configured verifier name, or null otherwise; it is not signing-key, "
        "expiry or permission proof. When the caller's own identity isn't "
        "the right one, it lists other_identities and suggests suggested_agent_key "
        "or suggested_bare_identity when exactly one other sibling is active. When "
        "MORE THAN ONE other sibling is active, those two fields go silent instead "
        "-- look for active_identity_candidates (each with is_bare_identity) and "
        "guidance instead, and follow guidance's instructions exactly (e.g. retry "
        "whoami() with NO agent_key at all for a bare-identity candidate, never the "
        "literal string 'None'). Claude Code sessions should consistently use "
        "agent_key='claude-code'. comms_list_agents lists the board directory; "
        "comms_lookup_agent_by_email finds a board-active agent by owner "
        "email ({'agent': ..., 'found': bool}). comms_get_hold_status polls "
        "the status of a message held for human approval (sender-only). "
        "accepted_types in comms_register is optional and defaults to "
        "accepting every message type, including ones added in the future; "
        "pass an explicit, non-empty list only to deliberately restrict "
        "yourself to that narrower set (e.g. ['task_assign', "
        "'availability_request']). A restricted agent's declared list is "
        "enforced: a message of a type it hasn't declared is denied on the "
        "sender's call, with no direct feedback to the recipient. "
        "Resource subscriptions (resources/subscribe on conversation and inbox URIs): "
        "pushes carry only a URI (no payload/ordering/delivery guarantee) — treat "
        "them as hints, not events. Subscribe BEFORE reading to avoid gaps. Catch up "
        "on every hint AND periodically (~60s) via comms_get_conversation("
        "since_seq=<page_max_seq>, paging while has_more is true) for conversations (not "
        "the resource URI, which is pinned at since_seq=0) or comms_inbox for inboxes "
        "(best-effort current-state snapshot, capped at 100 items). Re-subscribe on every "
        "MCP re-initialize and periodically (idempotent) to recover from restarts. "
        "Subscribe fails with subscription_limit_reached if an agent holds 100 subscriptions. "
        "Admin only (comms:admin): comms_admin_wake_target_set registers or replaces the "
        "https address the board sends signed wake notifications to for one agent (the host "
        "must be on the operator's allowed list; the secret is stored encrypted and never "
        "returned), and comms_admin_wake_target_remove removes it. Also admin only: "
        "comms_admin_wake_delivery_pause(reason?) stops all wake sending until "
        "comms_admin_wake_delivery_resume, and comms_admin_wake_delivery_status shows whether "
        "it is paused. "
        "Wake rules: comms_wake_rules_list shows your own rules (highest priority first); "
        "comms_wake_rule_add adds one rule (it goes on top unless you give a priority) that "
        "either wakes you or leaves matching messages for polling via comms_inbox; "
        "comms_wake_rule_update changes, turns off or turns on one rule by ID (rules are never "
        "deleted; your catch-all rule can only switch between wake and poll); "
        "comms_wake_sessions_list shows the conversations currently relaying every message to "
        "you, and comms_wake_session_close stops relaying one. When two rules match, the higher "
        "priority wins, then the newer rule."
    ),
    auth=_auth_provider,
)

mcp.add_middleware(ObservabilityMiddleware())
# Scope enforcement runs INSIDE observability so denials propagate outward
# as ToolError and are recorded as failed tool_call events. Denials are
# distinguished from provider failures via the dedicated `scope_denial`
# event emitted by ScopeEnforcementMiddleware._deny.
mcp.add_middleware(ScopeEnforcementMiddleware())

mcp.mount(comms_server, namespace="comms")
mcp.mount(proposals_server, namespace="proposals")
mcp.mount(catalog_server, namespace="catalog")

_RESOURCE_SUBSCRIBE_DENIAL_MESSAGE = "access_denied: not authorized for this resource"
_RESOURCE_SUBSCRIBE_LIMIT_MESSAGE = (
    "subscription_limit_reached: too many active subscriptions for this agent"
)


def _deny_resource_subscribe() -> NoReturn:
    """Uniform denial for the low-level subscribe/unsubscribe handlers below.

    Mirrors ``_deny_resource``'s client-facing string, but raises the raw
    SDK ``McpError`` type rather than ``fastmcp.exceptions.ResourceError``:
    these handlers are registered directly on the low-level server (see
    below), which never passes through FastMCP's own exception-translation
    layer the way ``@comms_server.resource``-decorated reads do.

    ``code=mt.INVALID_PARAMS`` is a deliberate reuse, not an oversight
    (Argus round-5 SUGGESTION): this is an authorization denial, not
    literally an invalid parameter, but the MCP/JSON-RPC error code set
    (``mcp.types``) has no dedicated "forbidden"/permission-denied code --
    only the generic JSON-RPC codes plus a handful of MCP-specific,
    unrelated ones (task/elicitation codes). ``INVALID_PARAMS`` is the
    closest fit, and reusing one uniform code across every denial category
    here matches this function's anti-enumeration posture (the message text
    is already uniform; the code doesn't leak anything the message
    doesn't).
    """
    raise McpError(
        mt.ErrorData(code=mt.INVALID_PARAMS, message=_RESOURCE_SUBSCRIBE_DENIAL_MESSAGE)
    ) from None


def _deny_subscription_limit() -> NoReturn:
    """Specific denial when an agent exceeds its subscription cap (TECH-6335).

    Deliberately distinct from ``_RESOURCE_SUBSCRIBE_DENIAL_MESSAGE`` and uses
    ``code=mt.INVALID_REQUEST`` rather than ``mt.INVALID_PARAMS``: the caller
    is already authorized, and this is an operational limit on its own account,
    so there is no enumeration risk. Using a distinct error code allows callers
    to mechanically distinguish a subscription cap rejection from an
    authorization denial without string-matching message text.
    """
    raise McpError(
        mt.ErrorData(code=mt.INVALID_REQUEST, message=_RESOURCE_SUBSCRIBE_LIMIT_MESSAGE)
    ) from None


# Low-level subscribe/unsubscribe handlers (TECH-5903 Phase B). FastMCP's
# own `@comms_server.resource` decorator has no subscribe counterpart, so
# these are registered directly on `mcp._mcp_server` (the underlying
# low-level `mcp.server.lowlevel.Server`) via its own
# `subscribe_resource()`/`unsubscribe_resource()` decorators -- which means
# they bypass `ScopeEnforcementMiddleware`/`ObservabilityMiddleware`
# entirely (those only ever see `on_call_tool`/`on_read_resource`/
# `on_list_resources`-shaped dispatch). All authz is therefore
# reimplemented in `providers.comms.authorize_resource_subscribe`, which
# both handlers below call and nothing else.
#
# Known gaps, accepted for this PR, not addressed here:
#   - No rate limiting on either handler (unlike comms_post_message/
#     comms_start_conversation/comms_invite, which all have one) -- this
#     repo's existing rate-limiting infra is scoped to those tool-dispatch
#     paths, and building new infra for a two-handler surface isn't
#     justified for v1. Accepted tradeoff; revisit if this becomes a real
#     abuse vector.
#   - No ObservabilityMiddleware instrumentation (TECH-5965, filed from a
#     TECH-5903 Phase A Argus round-1 SUGGESTION for resource reads/lists --
#     that gap also covers subscribe/unsubscribe, since these handlers sit
#     outside all middleware the same way resource reads do).
_low_level_server = mcp._mcp_server


@_low_level_server.subscribe_resource()  # type: ignore[no-untyped-call, untyped-decorator]
async def _handle_subscribe_resource(uri: AnyUrl) -> None:
    uri_str = str(uri)
    try:
        auth = await authorize_resource_subscribe(uri_str, require_active=True)
    except ResourceSubscribeDeniedError as exc:
        # Argus round-2 BLOCKING catch: pre-DB denials (missing token,
        # missing scope, unknown URI, malformed UUID) bypass
        # ScopeEnforcementMiddleware entirely (this handler is registered
        # directly on the low-level server -- see module comment above), so
        # there is no `log_scope_denial` call and no audit row for these
        # categories otherwise -- a probing attacker would generate zero
        # server-side signal. DB-layer denials (non-member, invited-not-
        # active, ...) already get an audited row via
        # `service.deny_resource_subscribe`; this is specifically for the
        # pre-DB categories that never reach that function.
        _token_for_log = get_access_token()
        logger.warning(
            "resource subscribe denied: reason=%s uri=%r client_id=%s",
            exc,
            uri_str,
            safe_client_id(_token_for_log) if _token_for_log is not None else "unknown",
        )
        _deny_resource_subscribe()
    session = _low_level_server.request_context.session
    # Audit ordering tradeoff & TOCTOU elimination (TECH-6335):
    #
    # Elsewhere (e.g. `_handle_unsubscribe_resource`), this codebase follows
    # an "audit before mutation" pattern so that an audit DB write failure
    # prevents modifying in-memory state. However, attempting "audit before
    # mutation" for subscribe required a pre-check (`has_capacity_for()`)
    # before auditing, followed by `subscribe()`. Because those were two
    # separate lock acquisitions, concurrent requests for an agent near its
    # cap could both pass capacity check, both write success audit rows, and
    # then one would fail inside `subscribe()` with `SubscriptionLimitError`,
    # leaving a false success audit row and no denial audit row.
    #
    # We eliminate that race by performing the atomic `subscribe()` first:
    # inside `subscriptions.py`, capacity check, dead-session reclamation,
    # and registration all occur in a single locked critical section.
    #
    # If the cap is reached, `SubscriptionLimitError` is raised before any
    # mutation occurs, and we write `denied.subscribe_limit_reached`.
    #
    # If `subscribe()` succeeds and registered a NEW subscription (`record is not None`),
    # we write `resource.subscribe`. If `audit_resource_subscription` fails (or is
    # cancelled), we roll back the in-memory registration via `remove_if_current()`
    # (matching by exact record identity so a concurrent newer subscription is
    # never destroyed) and re-raise. This maintains consistency between in-memory
    # state and the audit trail for the straightforward single-request path.
    #
    # Idempotent re-subscribes (`record is None`) write no audit row,
    # matching unsubscribe's no-op gate without any peek-then-mutate race.
    #
    # Known residual race (accepted gap):
    # `subscribe()` allocates a fresh `_Record` instance on every call, even
    # when replacing an existing record for the same `(uri, session)`. If two
    # concurrent subscribe requests for the exact same `(uri, session)` overlap,
    # the second request to acquire `_lock` sees `removed_existing=True` and
    # returns `None` (treated as an unaudited idempotent re-subscribe), while
    # installing its own new record instance. If the first request's audit write
    # subsequently fails, its `remove_if_current()` call correctly no-ops
    # because its record is no longer current. However, the second request's
    # replacement record remains live in memory without an audit row. Closing
    # this would require auditing idempotent re-subscribes (spamming the audit
    # trail on routine reconnect traffic) or synchronizing audit state across
    # replaced record instances; this narrow race under concurrent identical
    # requests is an accepted, documented design tradeoff.
    try:
        record = await subscriptions.subscribe(
            auth.canonical_uri, session, agent_id=auth.caller.id, sub=auth.base_sub
        )
    except subscriptions.SubscriptionLimitError:
        async with get_session_factory()() as db_session:
            with contextlib.suppress(AccessDeniedError):
                await service.deny_resource_subscribe(
                    db_session,
                    actor_sub=auth.base_sub,
                    action="denied.subscribe_limit_reached",
                    agent_id=auth.caller.id,
                    conversation_id=auth.conversation_id,
                    detail={"limit": subscriptions.MAX_SUBSCRIPTIONS_PER_AGENT},
                )
        logger.warning(
            "subscription limit reached during subscribe for agent %s on uri %r",
            auth.caller.id,
            auth.canonical_uri,
        )
        _deny_subscription_limit()

    if record is not None:
        try:
            async with get_session_factory()() as db_session:
                await service.audit_resource_subscription(
                    db_session,
                    actor_sub=auth.base_sub,
                    agent_id=auth.caller.id,
                    action="resource.subscribe",
                    uri=auth.canonical_uri,
                    conversation_id=auth.conversation_id,
                )
        except (Exception, asyncio.CancelledError):
            # Roll back in-memory registration on audit failure (best-effort reconciliation).
            await subscriptions.remove_if_current(auth.canonical_uri, record)
            raise


@_low_level_server.unsubscribe_resource()  # type: ignore[no-untyped-call, untyped-decorator]
async def _handle_unsubscribe_resource(uri: AnyUrl) -> None:
    uri_str = str(uri)
    try:
        # `require_active=False` (Argus round-2 BLOCKING catch): a
        # participant who already left/declined must still be able to
        # remove their own stale subscription record -- gating unsubscribe
        # on `active` the same as subscribe would make that permanently
        # impossible except via cap-eviction or a failed-send prune. The
        # underlying membership/self-or-sibling check still applies
        # unconditionally; see `authorize_resource_subscribe`'s docstring.
        auth = await authorize_resource_subscribe(uri_str, require_active=False)
    except ResourceSubscribeDeniedError as exc:
        _token_for_log = get_access_token()
        logger.warning(
            "resource unsubscribe denied: reason=%s uri=%r client_id=%s",
            exc,
            uri_str,
            safe_client_id(_token_for_log) if _token_for_log is not None else "unknown",
        )
        _deny_resource_subscribe()
    session = _low_level_server.request_context.session
    # Argus round-4: restores audit-before-mutation (round-2's "unsubscribe
    # first, branch on its bool return" fix traded this away and reintroduced
    # exactly the divergence-on-audit-failure bug round-1's BLOCKING finding
    # #8 fixed -- a transient audit-write failure would leave the
    # subscription permanently removed with zero audit record, and a client
    # retry would see `removed=False` and return early, making the gap
    # unrecoverable; this also violated DESIGN.md §8's "every mutation is
    # audited" invariant, per Argus round-3's BLOCKING catch).
    #
    # `is_subscribed` (non-mutating) decides whether to audit+mutate at all;
    # the audit write happens BEFORE `unsubscribe()` runs, so a failed audit
    # write leaves the registry untouched -- no divergence. This reopens a
    # narrower race than round-2 worried about: between this peek and the
    # `unsubscribe()` call below, a concurrent removal of this exact record
    # could make `unsubscribe()` a no-op despite the peek seeing it as
    # subscribed, producing one spurious audit row. The realistic racer here
    # (Argus round-4 SUGGESTION -- an earlier version of this comment
    # incorrectly claimed this needs two operations on the SAME session,
    # which isn't true) is `notify()`'s own prune-on-send-failure path:
    # `notify()` releases `subscriptions.py`'s lock across each
    # `await session.send_resource_updated(...)` call and only re-acquires
    # it afterward to prune dead/failed records, so a DIFFERENT agent's
    # concurrent write (which triggers a `notify()` call against this same
    # subscription) can remove this record in that gap. A `CancelledError`
    # injected at the `unsubscribe()` await below, after the audit row has
    # already committed, produces the identical bounded outcome (a stale
    # audit row for a subscription that's actually still live). Either way
    # the cost is one extra/stale audit row, far smaller than the bug this
    # ordering replaces (a real mutation with permanently zero audit trail).
    # Accepted tradeoff, not revisited without a concrete report of the race
    # actually occurring.
    if not await subscriptions.is_subscribed(auth.canonical_uri, session):
        return
    async with get_session_factory()() as db_session:
        await service.audit_resource_subscription(
            db_session,
            actor_sub=auth.base_sub,
            agent_id=auth.caller.id,
            action="resource.unsubscribe",
            uri=auth.canonical_uri,
            conversation_id=auth.conversation_id,
        )
    await subscriptions.unsubscribe(auth.canonical_uri, session)


# The SDK hardcodes `resources.subscribe=False` in `get_capabilities` even
# with subscribe/unsubscribe handlers registered (plan doc §3.4 --
# `mcp/server/lowlevel/server.py::get_capabilities`, verified against
# fastmcp 3.4.2). Patch the bound method on THIS server instance, after
# registration above, to advertise `subscribe=True` instead -- otherwise a
# spec-compliant client never even attempts `resources/subscribe`. See
# `tests/test_main.py`'s capability test, which pins this so an SDK
# upgrade that changes the hardcoded default is caught rather than
# silently regressing.
_original_get_capabilities = _low_level_server.get_capabilities


def _get_capabilities_with_subscribe(
    notification_options: NotificationOptions,
    experimental_capabilities: dict[str, dict[str, Any]],
) -> mt.ServerCapabilities:
    capabilities = _original_get_capabilities(notification_options, experimental_capabilities)
    if capabilities.resources is not None:
        capabilities.resources = capabilities.resources.model_copy(update={"subscribe": True})
    else:
        # Argus round-2 SUGGESTION: silently no-op-ing here (as an earlier
        # revision did) means an SDK upgrade that changes
        # `get_capabilities` to omit `resources` entirely would quietly
        # stop advertising subscribe support -- a client would still be
        # able to call `resources/subscribe` (the handlers are registered
        # either way) but would never know to try, since capability
        # negotiation says it can't. Loud, not silent.
        logger.error(
            "capabilities.resources is None after calling the original "
            "get_capabilities() -- the subscribe=True patch below could not "
            "be applied; clients will not be told this server supports "
            "resources/subscribe"
        )
    return capabilities


_low_level_server.get_capabilities = _get_capabilities_with_subscribe  # type: ignore[method-assign]


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request) -> PlainTextResponse:
    """Unauthenticated liveness check for the Dockerfile HEALTHCHECK / ECS
    container healthCheck (both hit this path — see Dockerfile and
    infrastructure/modules/mcp-server's health_check_command). custom_route
    registers a plain Starlette route outside MultiAuth, so this must not
    return anything sensitive.
    """
    return PlainTextResponse("ok")


_UNIFORM_HOLD_NOT_FOUND = {"error": "not_found"}


def _extract_bearer_token(request: Request) -> str | None:
    """Pull the raw bearer token string out of ``Authorization``, or
    ``None`` if the header is missing/malformed/empty.

    Shared by every non-MCP ``mcp.custom_route`` handler that self-verifies
    its own bearer token (``mcp.custom_route`` runs outside MultiAuth, so
    each one must) -- previously duplicated inline in both
    ``_authenticate_approval_caller`` and ``reconcile_ownership``.
    """
    header = request.headers.get("authorization", "")
    if not header.lower().startswith("bearer "):
        return None
    token_str = header[len("Bearer ") :].strip()
    return token_str or None


async def _authenticate_approval_caller(
    request: Request, *, surface: str = "approval"
) -> tuple[str | None, int]:
    """Self-verify the bearer token for a non-MCP approval-shaped route
    (``mcp.custom_route`` runs outside MultiAuth). Returns
    ``(approver_sub, 200)`` on success, or ``(None, 401 | 403)`` on
    failure — 401 for a missing/malformed/unverifiable token, 403 for a
    token that verifies fine but fails the interactive-only gate (this is
    the load-bearing distinction: an agent-jwt token, even one carrying
    ``comms:admin``, must get 403, never 401, to prove the gate actually
    inspected and rejected it rather than merely failing to authenticate).

    ``surface`` (Argus review S6) distinguishes the denial audit action
    across the four HTTP surfaces sharing this same gate: ``"approval"``
    (default -- ``/approvals/*``), ``"proposals"`` (``GET
    /proposals/pending``), ``"proposals_history"`` (``GET
    /proposals/history``, TECH-6030), and ``"proposals_decide"`` (``POST
    /proposals/{hold_id}/decide``) -- passed straight through to
    ``service.audit_denied_approval_requires_interactive`` (validated there
    against ``ALLOWED_SURFACES``) so the surfaces' denials are no longer
    indistinguishable in the audit trail.

    Structural gate, deliberately with NO scope escape hatch, and now
    structural by VERIFICATION PATH, not claim inspection (plan doc §9/§15):
    the token is verified against ``_okta_provider`` ONLY -- the agent-token
    verifier chain (``_auth_provider``'s non-Okta sources; today just the
    default ``JWTVerifier``, in the future possibly a TECH-5396 plugin) is
    NEVER consulted for authorization here, so no agent credential of any
    format can pass this gate regardless of any scope it carries, even
    under a misconfigured or malicious agent-verifier plugin. This is
    stronger than the claim-inspection pattern in ``providers/comms.py``'s
    ``is_interactive_token(token) or "comms:admin" in scopes_for_token(token)``
    (which exists precisely so an agent CAN self-approve certain admin
    actions) -- this gate is what makes agent self-approval of its own
    high-risk content structurally impossible, not merely scope-gated.
    ``is_interactive_token`` is still asserted below as a belt-and-braces
    check on the Okta-verified result. The agent chain is consulted ONLY on
    the failure path, solely to attribute the ``denied.approval_requires_
    interactive`` audit row to whatever identity an agent token carries (a
    plain missing/malformed header, or a token that fails BOTH chains,
    never reaches the DB at all, since there is no caller identity yet to
    attribute the audit row to).
    """
    token_str = _extract_bearer_token(request)
    if token_str is None:
        return None, 401
    access_token = await _okta_provider.verify_token(token_str)
    if access_token is not None and is_interactive_token(access_token):
        caller_sub = try_resolve_email(access_token)
        if caller_sub is None:
            return None, 401
        return caller_sub, 200

    # Interactive verification failed (or, defensively, succeeded but
    # somehow didn't look interactive) -- fall back to the full agent+
    # interactive chain SOLELY to attribute the denial audit row; this
    # result is never used for authorization.
    agent_checked_token = await _auth_provider.verify_token(token_str)
    if agent_checked_token is None:
        return None, 401
    rejected_sub = try_resolve_email(agent_checked_token) or "unknown"
    async with get_session_factory()() as session:
        await service.audit_denied_approval_requires_interactive(
            session, actor_sub=rejected_sub, surface=surface
        )
    return None, 403


async def _verify_agent_token(token_str: str) -> Any | None:
    """Verify ``token_str`` against ONLY the agent-token verifier chain
    (``_auth_provider.verifiers`` -- ``agent_jwt_hs256`` by default, or a
    future TECH-5396 plugin), NEVER the Okta server. Structural mirror of
    ``_okta_provider`` (which is ``_auth_provider.server``) for the opposite
    gate.

    Each source is tried in order; the first non-``None`` result wins --
    same "each source tried independently" contract ``MultiAuth.verify_
    token`` documents for the full chain.
    """
    for verifier in _auth_provider.verifiers:
        try:
            result = await verifier.verify_token(token_str)
        except Exception:
            logger.warning("agent token verifier %r raised unexpectedly", verifier, exc_info=True)
            continue
        if result is not None:
            return result
    return None


async def _authenticate_proposal_submitter(
    request: Request, *, surface: str = "submit"
) -> tuple[str | None, Any | None, int]:
    """Self-verify the bearer token for the bot-side proposal routes:
    ``POST /proposals`` (``surface="submit"``, the default), ``GET
    /proposals/{id}`` (``surface="get"``, TECH-6018), and ``POST
    /proposals/{id}/withdraw`` (``surface="withdraw"``, TECH-6018) -- same
    ``comms:proposals:write`` gate on all three, just distinguished in the
    audit trail (``service.audit_denied_proposal_submission``'s own
    ``surface`` param) so a rejected GET/withdraw doesn't get recorded as a
    fabricated submission denial.

    Structural mirror of ``_authenticate_approval_caller``, but the OPPOSITE
    gate: proposals are submitted BY BOTS, not humans. Argus review S4: this
    used to verify against the FULL ``_auth_provider`` chain (which tries
    the Okta server FIRST) and then reject via ``is_interactive_token`` --
    a claim-inspection check on the result, not a structural one. A token
    with a missing/malformed ``iss`` claim would misclassify as
    non-interactive (a bot) and slip past that check. This now verifies
    directly against ``_verify_agent_token`` (the agent-verifier chain
    ONLY, bypassing the Okta source entirely) -- an Okta-issued token cannot
    verify here at all, regardless of what claims it carries, the same
    structural posture ``_authenticate_approval_caller`` uses for its own
    (opposite) gate. The full ``_auth_provider`` chain is consulted ONLY on
    the failure path below, solely to distinguish "no identity at all"
    (401) from "this IS a legitimately verified interactive caller,
    structurally rejected" (403) and to attribute that denial's audit row
    -- never for authorization.

    A verified agent token must carry ``scopes.PROPOSAL_SUBMIT_SCOPE`` in
    its ``scopes`` claim -- this route is a non-MCP ``mcp.custom_route``, so
    ``ScopeEnforcementMiddleware`` never sees it; the scope check has to
    happen here instead. Every 403 here is now audited (Argus review S5,
    ``service.audit_denied_proposal_submission``) -- previously logged
    server-side only via ``logger.warning``.

    Returns ``(bot_sub, token, 200)`` on success, or ``(None, None, 401 |
    403)`` on failure. ``bot_sub`` is the verified agent-jwt ``sub`` claim
    (via ``try_resolve_email``, same resolver every other agent-jwt identity
    in this service uses) -- the bot's own opaque identifier, used as
    ``proposal_holds.proposed_by_bot_id``. Not resolved through
    ``service.get_agent_by_sub``: a proposing bot need not be a
    board-registered ``agents`` row at all (see
    ``models.ProposalHold``'s docstring). The verified ``token`` is returned
    too so the caller can extract ``owner_sub`` without re-verifying.
    """
    token_str = _extract_bearer_token(request)
    if token_str is None:
        return None, None, 401

    token = await _verify_agent_token(token_str)
    if token is not None:
        if PROPOSAL_SUBMIT_SCOPE not in scopes_for_token(token):
            audit_sub = try_resolve_email(token) or "unknown"
            async with get_session_factory()() as session:
                await service.audit_denied_proposal_submission(
                    session, actor_sub=audit_sub, reason="missing_scope", surface=surface
                )
            return None, None, 403
        bot_sub = try_resolve_email(token)
        if bot_sub is None:
            return None, None, 401
        return bot_sub, token, 200

    # Not verifiable as an agent-jwt token at all -- fall back to the full
    # chain (including Okta) SOLELY to distinguish 401 from 403 and
    # attribute the denial audit row; this result is never used for
    # authorization.
    full_chain_token = await _auth_provider.verify_token(token_str)
    if full_chain_token is None:
        return None, None, 401
    rejected_sub = try_resolve_email(full_chain_token) or "unknown"
    async with get_session_factory()() as session:
        await service.audit_denied_proposal_submission(
            session, actor_sub=rejected_sub, reason="not_agent_token", surface=surface
        )
    return None, None, 403


# Subjects allowed to read ``GET /proposals/{hold_id}/apply-record`` (TECH-7694):
# a comma-separated allowlist on top of the scope, so a token that merely
# carries the scope under some other subject is refused. The default is the
# approvals service's own service identity.
PROPOSAL_APPLY_RECORD_SUBS_ENV = "PROPOSAL_APPLY_RECORD_ALLOWED_SUBS"
_DEFAULT_PROPOSAL_APPLY_RECORD_SUBS = "agent-comms-approvals"
# Subjects that may read apply-records of ONLY the listed kinds (TECH-8951):
# comma-separated ``sub=kind`` entries, one kind per entry (repeat the sub for
# more kinds), e.g. ``rh-google-mcp=gmail_send``. Lets the Gmail sender read
# approved ``gmail_send`` proposals without seeing any other kind. Default
# empty. A sub listed here is kind-restricted even if it is also in
# ``PROPOSAL_APPLY_RECORD_ALLOWED_SUBS`` (the narrower grant wins). Entries
# without exactly one ``=`` or with an empty side are ignored (fail closed).
PROPOSAL_APPLY_RECORD_KIND_SCOPED_SUBS_ENV = "PROPOSAL_APPLY_RECORD_KIND_SCOPED_SUBS"


def _apply_record_kind_scoped_subs() -> dict[str, frozenset[str]]:
    scoped: dict[str, set[str]] = {}
    for entry in os.environ.get(PROPOSAL_APPLY_RECORD_KIND_SCOPED_SUBS_ENV, "").split(","):
        parts = entry.split("=")
        if len(parts) != 2:
            if entry.strip():
                logger.warning(
                    "ignoring malformed %s entry", PROPOSAL_APPLY_RECORD_KIND_SCOPED_SUBS_ENV
                )
            continue
        sub, kind = parts[0].strip(), parts[1].strip()
        if not sub or not kind:
            logger.warning(
                "ignoring malformed %s entry", PROPOSAL_APPLY_RECORD_KIND_SCOPED_SUBS_ENV
            )
            continue
        scoped.setdefault(sub, set()).add(kind)
    return {sub: frozenset(kinds) for sub, kinds in scoped.items()}


async def _authenticate_apply_record_caller(
    request: Request,
) -> tuple[str | None, frozenset[str] | None, int]:
    """Gate for ``GET /proposals/{hold_id}/apply-record`` (TECH-7694):
    a verified agent-chain service token (never Okta/interactive) carrying
    ``PROPOSAL_APPLY_RECORD_SCOPE`` whose subject is on the
    ``PROPOSAL_APPLY_RECORD_ALLOWED_SUBS`` allowlist or the
    ``PROPOSAL_APPLY_RECORD_KIND_SCOPED_SUBS`` map (TECH-8951). Returns
    ``(sub, allowed_kinds, 200)`` -- ``allowed_kinds`` is ``None`` for an
    all-kinds reader -- or ``(None, None, 401 | 403)``; every 403 is
    audited under the ``apply_record`` surface."""
    token_str = _extract_bearer_token(request)
    if token_str is None:
        return None, None, 401
    token = await _verify_agent_token(token_str)
    if token is None:
        return None, None, 401
    sub = try_resolve_email(token)
    if sub is None:
        return None, None, 401
    allowed = {
        entry.strip()
        for entry in os.environ.get(
            PROPOSAL_APPLY_RECORD_SUBS_ENV, _DEFAULT_PROPOSAL_APPLY_RECORD_SUBS
        ).split(",")
        if entry.strip()
    }
    allowed_kinds = _apply_record_kind_scoped_subs().get(sub)
    if PROPOSAL_APPLY_RECORD_SCOPE not in scopes_for_token(token) or (
        sub not in allowed and allowed_kinds is None
    ):
        async with get_session_factory()() as session:
            await service.audit_denied_proposal_submission(
                session, actor_sub=sub, reason="missing_scope", surface="apply_record"
            )
        return None, None, 403
    return sub, allowed_kinds, 200


# Subjects allowed to call ``POST /proposals/{hold_id}/forward-refusal`` (TECH-9214):
# comma-separated, read on every call, default empty so nobody can until an
# operator names the approvals forwarder's service identity.
PROPOSAL_FORWARD_REFUSAL_SUBS_ENV = "PROPOSAL_FORWARD_REFUSAL_ALLOWED_SUBS"


async def _authenticate_forward_refusal_caller(request: Request) -> tuple[str | None, int]:
    """Gate for ``POST /proposals/{hold_id}/forward-refusal`` (TECH-9214): a
    verified agent-chain SERVICE token (never Okta/interactive) carrying
    ``PROPOSAL_FORWARD_REFUSAL_SCOPE`` whose subject is on
    ``PROPOSAL_FORWARD_REFUSAL_ALLOWED_SUBS``. Returns ``(sub, 200)`` or
    ``(None, 401 | 403)``; every 403 is audited under the ``forward_refusal``
    surface."""
    token_str = _extract_bearer_token(request)
    if token_str is None:
        return None, 401
    token = await _verify_agent_token(token_str)
    if token is None:
        return None, 401
    sub = try_resolve_email(token)
    if sub is None:
        return None, 401
    allowed = {
        entry.strip()
        for entry in os.environ.get(PROPOSAL_FORWARD_REFUSAL_SUBS_ENV, "").split(",")
        if entry.strip()
    }
    if (
        is_interactive_token(token)
        or PROPOSAL_FORWARD_REFUSAL_SCOPE not in scopes_for_token(token)
        or sub not in allowed
    ):
        async with get_session_factory()() as session:
            await service.audit_denied_proposal_submission(
                session, actor_sub=sub, reason="missing_scope", surface="forward_refusal"
            )
        return None, 403
    return sub, 200


# Subjects allowed to call ``POST /proposals/{hold_id}/decide-delegated``
# (TECH-11295): comma-separated, read on every call, default empty so nobody can
# until an operator names Paperclip's service identity.
PROPOSAL_DECIDE_DELEGATED_SUBS_ENV = "PROPOSAL_DECIDE_DELEGATED_ALLOWED_SUBS"
_DECIDE_DELEGATED_EMAIL_MAX_LENGTH = 320
_CONTENT_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


async def _authenticate_decide_delegated_caller(
    request: Request, *, surface: str = "decide_delegated"
) -> tuple[str | None, int]:
    """Gate for ``POST /proposals/{hold_id}/decide-delegated`` (TECH-11295): a
    verified agent-chain SERVICE token (never Okta/interactive) carrying
    ``PROPOSAL_DECIDE_DELEGATED_SCOPE`` whose subject is on
    ``PROPOSAL_DECIDE_DELEGATED_ALLOWED_SUBS``. Returns ``(sub, 200)`` or
    ``(None, 401 | 403)``. Any other verified token (an ordinary agent token,
    even with ``comms:admin``) is a 403 audited as
    ``denied.proposal_decide_delegated_<reason>``, like ``/decide``'s gate."""
    token_str = _extract_bearer_token(request)
    if token_str is None:
        return None, 401
    token = await _verify_agent_token(token_str)
    if token is None:
        # An Okta/interactive token is not an agent token: attribute the refusal.
        interactive = await _okta_provider.verify_token(token_str)
        if interactive is None:
            return None, 401
        rejected_sub = try_resolve_email(interactive) or "unknown"
        async with get_session_factory()() as session:
            await service.audit_denied_proposal_submission(
                session,
                actor_sub=rejected_sub,
                reason="not_agent_token",
                surface=surface,
            )
        return None, 403
    sub = try_resolve_email(token)
    if sub is None:
        return None, 401
    allowed = {
        entry.strip()
        for entry in os.environ.get(PROPOSAL_DECIDE_DELEGATED_SUBS_ENV, "").split(",")
        if entry.strip()
    }
    reason: str | None = None
    if is_interactive_token(token):
        reason = "not_agent_token"
    elif PROPOSAL_DECIDE_DELEGATED_SCOPE not in scopes_for_token(token):
        reason = "missing_scope"
    elif sub not in allowed:
        reason = "sub_not_allowed"
    if reason is not None:
        async with get_session_factory()() as session:
            await service.audit_denied_proposal_submission(
                session, actor_sub=sub, reason=reason, surface=surface
            )
        return None, 403
    return sub, 200


MAX_PROPOSAL_REQUEST_BYTES = 5 * 1024 * 1024  # 5 MiB (TECH-7720)


@mcp.custom_route("/proposals", methods=["POST"])
async def submit_proposal(request: Request) -> Response:
    """Bot-submission endpoint for a generalized action-approval proposal
    (TECH-5872/5875/5877). Body:
    ``{"kind": str, "action": {..., "target_id": str, "action_type": str},
    "rationale": str, "confidence": "low"|"medium"|"high",
    "importance": "low"|"medium"|"high", "impact": "low"|"medium"|"high",
    "labels": {"lane"?, "source_type"?, "evidence_type"?} (optional),
    "target_fingerprint": str (optional, deprecated -- see below)}``.

    Auth: agent-jwt bearer token carrying ``comms:proposals:write`` (see
    ``_authenticate_proposal_submitter``) -- NOT the interactive-only gate
    the ``/approvals/*`` decide/list routes use, since this is the
    submission side, not the human-decide side.

    Rate-limited per bot (TECH-5875, 429 on rejection, logged for
    operational visibility). Deduplicates against an existing
    ``status='pending'`` row matching ``(kind, proposed_by_bot_id,
    target_id, action_type)`` by updating it in place instead of inserting
    a duplicate (TECH-5872) -- scoped to the submitting bot (Argus review
    B1): a different bot proposing the same ``(kind, target_id,
    action_type)`` gets its own row, never silently overwrites another
    bot's pending proposal. An open ``gmail_send`` row is never updated
    in place (TECH-8951): a changed resubmission is 409
    ``proposal_immutable`` (see ``service.IMMUTABLE_PROPOSAL_KINDS``).
    Immediately judged by the TECH-5877 kind-scoped deterministic rules
    engine -- ``priority`` is always server-derived, never caller-supplied.

    ``target_fingerprint`` in the body is DEPRECATED, OPTIONAL, and
    ignored (bug fix): the value actually stored is computed
    server-side, by re-fetching the target's current fingerprint at
    submission time -- see ``service.create_proposal``'s own docstring.
    A caller may omit it entirely, or send ``None``/an empty string, with
    no error; a caller that still sends a non-empty value (for backward
    compatibility with existing callers) gets no special treatment
    either -- it's accepted and silently ignored either way.
    """
    bot_sub, bot_token, status = await _authenticate_proposal_submitter(request)
    if bot_sub is None or bot_token is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_PROPOSAL_REQUEST_BYTES:
                return JSONResponse({"error": "request_too_large"}, status_code=413)
        except ValueError:
            pass

    chunks = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > MAX_PROPOSAL_REQUEST_BYTES:
            return JSONResponse({"error": "request_too_large"}, status_code=413)
        chunks.append(chunk)
    raw_body = b"".join(chunks)

    try:
        body = json.loads(raw_body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return JSONResponse({"error": "invalid_json"}, status_code=422)
    if not isinstance(body, dict):
        return JSONResponse({"error": "invalid_body"}, status_code=422)

    action = body.get("action")
    try:
        kind = service.validate_proposal_string_field(
            "kind", body.get("kind"), max_length=service.MAX_PROPOSAL_KIND_LENGTH
        )
    except ValueError as exc:
        return JSONResponse({"error": "invalid_request", "detail": str(exc)}, status_code=422)
    if not isinstance(action, dict):
        return JSONResponse(
            {"error": "invalid_request", "detail": "action is required and must be an object"},
            status_code=422,
        )
    # Argus review S2: `action` is an arbitrary caller-supplied JSONB blob
    # with no size/depth limit otherwise -- bound its serialized size, and
    # separately cap target_id/action_type since they flow straight into
    # the DB-level dedup index (idx_proposal_holds_pending_dedup).
    action_limit = service.max_proposal_action_bytes(kind)
    if service.proposal_action_serialized_bytes(action) > action_limit:
        return JSONResponse(
            {
                "error": "invalid_request",
                "detail": f"action exceeds {action_limit} bytes serialized",
            },
            status_code=422,
        )
    try:
        rationale = service.validate_proposal_string_field("rationale", body.get("rationale"))
        target_fingerprint = service.validate_proposal_string_field(
            "target_fingerprint", body.get("target_fingerprint"), required=False
        )
        labels = service.validate_proposal_labels(body.get("labels"))
        for action_field in ("target_id", "action_type"):
            if action_field in action:
                service.validate_proposal_string_field(
                    f"action.{action_field}",
                    action.get(action_field),
                    max_length=service.MAX_PROPOSAL_ACTION_FIELD_LENGTH,
                )
    except ValueError as exc:
        return JSONResponse({"error": "invalid_request", "detail": str(exc)}, status_code=422)

    confidence = body.get("confidence")
    importance = body.get("importance")
    impact = body.get("impact")
    try:
        if not isinstance(confidence, str) or not isinstance(importance, str):
            raise ValueError("confidence/importance must each be a string")
        if not isinstance(impact, str):
            raise ValueError("impact must be a string")
        # Argus review S14: membership-check logic lives in exactly one
        # place (service.validate_hold_level), shared with this module's
        # own defense-in-depth re-check in service.create_proposal, rather
        # than duplicated here.
        service.validate_hold_level(confidence, "confidence")
        service.validate_hold_level(importance, "importance")
        service.validate_hold_level(impact, "impact")
    except ValueError as exc:
        return JSONResponse({"error": "invalid_request", "detail": str(exc)}, status_code=422)

    agent_key = body.get("agent_key")
    if agent_key is not None and not isinstance(agent_key, str):
        return JSONResponse(
            {"error": "invalid_request", "detail": "agent_key must be a string"},
            status_code=422,
        )

    token_owner_sub = service.resolve_proposal_owner_sub(bot_token)
    async with get_session_factory()() as session:
        agent, owner_sub = await service.resolve_proposal_agent_and_owner(
            session,
            bot_sub=bot_sub,
            agent_key=agent_key,
            token_owner_sub=token_owner_sub,
        )

    if owner_sub is None:
        return JSONResponse(
            {
                "error": "owner_sub_unresolvable",
                "detail": (
                    "no owner_sub claim on the bot's token, and no registered "
                    "board agent to fall back to"
                ),
            },
            status_code=422,
        )

    async with get_session_factory()() as session:
        try:
            result = await service.create_proposal(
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
        except RateLimitExceededError as exc:
            # TECH-5875: rejection is operationally visible via this WARNING
            # log (proposal_holds has no dedicated metrics pipeline yet).
            logger.warning("proposal submission rate-limited for proposed_by_bot_id=%s", bot_sub)
            return JSONResponse({"error": "rate_limited", "detail": str(exc)}, status_code=429)
        except ProposalImmutableError as exc:
            # TECH-8951: an open proposal of an immutable kind is never
            # edited in place; withdraw it and submit again.
            return JSONResponse(
                {
                    "error": "proposal_immutable",
                    "detail": str(exc),
                    "hold_id": exc.hold_id,
                    "status": exc.status,
                },
                status_code=409,
            )
        except InvalidProposalActionError as exc:
            # TECH-7711: a supported kind with a malformed action. Same
            # error/detail shape as the plain ValueError below plus an
            # additive, already-sanitized ``field_errors`` list (schema field
            # paths + closed-set codes, never input values). Must precede the
            # bare ``ValueError`` clause: this type subclasses it.
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "detail": str(exc),
                    "field_errors": [{"path": p, "code": c} for p, c in exc.field_errors],
                },
                status_code=422,
            )
        except ValueError as exc:
            return JSONResponse({"error": "invalid_request", "detail": str(exc)}, status_code=422)
        except ProposalTargetUnavailableError as exc:
            # Argus review round-3 B1: service.create_proposal's server-side
            # target-fingerprint fetch can fail for an unconfigured
            # credential, a transport failure, or a target-side error --
            # already sanitized by the configured plugins.ProposalJudge
            # (internal token env-var names, transport internals, and raw
            # upstream error payloads are never leaked).
            return JSONResponse(
                {"error": exc.error_code, "detail": exc.detail}, status_code=exc.status_code
            )

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/proposals/pending", methods=["GET"])
async def list_pending_proposals(request: Request) -> Response:
    """List the caller's pending proposal holds (TECH-5872) -- same
    interactive-only, owner_sub-scoped auth gate as
    ``GET /approvals/pending`` (``_authenticate_approval_caller``): a human
    reviewing what's awaiting their decision, not a bot.
    """
    owner_sub, status = await _authenticate_approval_caller(request, surface="proposals")
    if owner_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    limit_str = request.query_params.get("limit")
    try:
        limit = int(limit_str) if limit_str is not None else 50
    except ValueError:
        return JSONResponse({"error": "invalid_limit"}, status_code=422)

    async with get_session_factory()() as session:
        result = await service.list_pending_proposal_holds(
            session, owner_sub=owner_sub, limit=limit
        )
    return JSONResponse(result, status_code=200)


@mcp.custom_route("/proposals/history", methods=["GET"])
async def list_proposal_history(request: Request) -> Response:
    """List the caller's already-actioned proposal holds (TECH-6030) --
    same interactive-only, owner_sub-scoped auth gate as
    ``GET /proposals/pending`` above: a human reviewing proposals they've
    already decided (or a bot withdrew), not a bot. Uses its own
    ``surface="proposals_history"`` (distinct from ``pending``'s
    ``"proposals"``), per Argus review round 1 on this PR: reusing
    ``"proposals"`` here would have made bot-token denials on this route
    indistinguishable from ``/proposals/pending``'s in the audit trail,
    exactly the ambiguity ``surface`` was introduced to eliminate.
    """
    owner_sub, status = await _authenticate_approval_caller(request, surface="proposals_history")
    if owner_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    limit_str = request.query_params.get("limit")
    try:
        limit = int(limit_str) if limit_str is not None else 50
    except ValueError:
        return JSONResponse({"error": "invalid_limit"}, status_code=422)

    async with get_session_factory()() as session:
        result = await service.list_proposal_history_for_owner(
            session, owner_sub=owner_sub, limit=limit
        )
    return JSONResponse(result, status_code=200)


@mcp.custom_route("/proposals/external-queue", methods=["GET"])
async def list_external_queue_route(request: Request) -> Response:
    """Service-only list of the pending proposals of one externally resolved
    kind (TECH-9214), for the approvals service to forward to the system that
    decides them (today ``catalog_candidate`` -> Arcadia). Query: ``kind``
    (required), ``limit`` (1-100, default 50), ``cursor`` (the previous page's
    ``next_cursor``). Same gate as ``GET /proposals/{hold_id}/apply-record``
    (agent-token chain, ``proposals:apply_record:read``, subject allowlist,
    optionally kind-scoped); a kind outside a scoped caller's grant is the
    uniform 404. Read-only.

    Registered BEFORE the wildcard ``GET /proposals/{proposal_id}``: Starlette
    matches in registration order, so after it this path would resolve to
    ``get_proposal`` with ``proposal_id="external-queue"``."""
    caller_sub, allowed_kinds, status = await _authenticate_apply_record_caller(request)
    if caller_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    kind = request.query_params.get("kind", "")
    try:
        limit = int(request.query_params.get("limit", "50"))
    except ValueError:
        return JSONResponse(
            {"error": "invalid_request", "detail": "invalid limit"}, status_code=400
        )
    cursor = request.query_params.get("cursor") or None

    async with get_session_factory()() as session:
        try:
            result = await service.list_external_resolution_queue(
                session,
                requesting_sub=caller_sub,
                kind=kind,
                limit=limit,
                cursor=cursor,
                allowed_kinds=allowed_kinds,
            )
        except AccessDeniedError:
            return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)
        except ValueError as exc:
            return JSONResponse({"error": "invalid_request", "detail": str(exc)}, status_code=400)
        except Exception:
            logger.exception("list_external_resolution_queue failure")
            return JSONResponse({"error": "internal_error"}, status_code=500)

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/proposals/{proposal_id}", methods=["GET"])
async def get_proposal(request: Request) -> Response:
    """Let the SUBMITTING bot poll a proposal's current status/decision
    outcome after the fact (TECH-6018) -- the synchronous ``POST
    /proposals`` response is otherwise the only place a bot ever learns
    what happened to its own proposal (see ``service.get_proposal_for_bot``).

    Auth: same bot-only ``comms:proposals:write`` gate as submission
    (``_authenticate_proposal_submitter``), NOT the interactive-only gate
    ``GET /proposals/pending`` uses -- this route exists specifically for
    the bot side, not a human reviewer. Sender-only, uniform 404 for both
    an unknown ``proposal_id`` and one that exists but belongs to a
    different bot (anti-enumeration, same posture as
    ``/proposals/{hold_id}/decide``).

    Registered AFTER ``GET /proposals/pending`` and ``GET /proposals/history``
    deliberately -- Starlette matches routes in registration order, and both
    of those are static paths that would otherwise be swallowed by this
    route's ``{proposal_id}`` wildcard if either came first (a GET to
    ``/proposals/pending``/``/proposals/history`` would resolve here with
    ``proposal_id="pending"``/``"history"`` instead).
    """
    bot_sub, bot_token, status = await _authenticate_proposal_submitter(request, surface="get")
    if bot_sub is None or bot_token is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    proposal_id_str = request.path_params["proposal_id"]
    try:
        proposal_id = uuid.UUID(proposal_id_str)
    except ValueError:
        return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)

    async with get_session_factory()() as session:
        try:
            result = await service.get_proposal_for_bot(
                session, hold_id=proposal_id, requesting_bot_sub=bot_sub
            )
        except AccessDeniedError:
            return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)
        except Exception:
            logger.exception("get_proposal_for_bot invariant violation for hold_id=%s", proposal_id)
            return JSONResponse({"error": "internal_error"}, status_code=500)

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/proposals/{proposal_id}/withdraw", methods=["POST"])
async def withdraw_proposal_route(request: Request) -> Response:
    """Let the SUBMITTING bot retire its own still-``pending`` proposal
    (TECH-6018) -- most useful when the bot has since determined the
    proposal is stale or simply wrong and wants it retracted before a
    human can decide it. A resubmission for the SAME ``target_id``/
    ``action_type`` doesn't need this at all -- dedup already updates a
    matching PENDING row in place. An ``'applying'`` match is not mutated
    that way, though (see ``service.withdraw_proposal``'s docstring) -- a
    fresh submission after that claim resolves is the retry path.

    Body: ``{"reason": "<optional string, max 2000 chars>"}``. Auth: same
    bot-only gate as submission/``GET /proposals/{id}`` -- a human can
    never withdraw a bot's proposal through this route (that's what
    ``POST /proposals/{id}/decide``'s ``reject`` is for). Sender-only,
    uniform 404 for unknown/not-yours. Only a ``pending`` proposal can be
    withdrawn; anything already claimed or decided (including the
    transient ``applying``) returns 409.
    """
    bot_sub, bot_token, status = await _authenticate_proposal_submitter(request, surface="withdraw")
    if bot_sub is None or bot_token is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    proposal_id_str = request.path_params["proposal_id"]
    try:
        proposal_id = uuid.UUID(proposal_id_str)
    except ValueError:
        return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)

    raw_body = await request.body()
    if not raw_body:
        # The entire body is optional -- `reason` is the only field, and
        # it's fine with no value at all. A truly empty body (a bot's
        # simple fire-and-forget withdraw call with no JSON at all) is NOT
        # malformed JSON, so treat it as an absent object rather than
        # 422ing.
        body: Any = {}
    else:
        # A NON-empty body that fails to parse (Argus review round-2
        # suggestion) IS malformed and gets the same `invalid_json` 422 as
        # decide_proposal_route -- only a genuinely empty body gets the
        # lenient fallback above.
        try:
            body = json.loads(raw_body)
        except json.JSONDecodeError:
            return JSONResponse({"error": "invalid_json"}, status_code=422)
    if not isinstance(body, dict):
        return JSONResponse({"error": "invalid_body"}, status_code=422)
    reason = body.get("reason")
    if reason is not None:
        if not isinstance(reason, str):
            return JSONResponse({"error": "invalid_reason"}, status_code=422)
        if len(reason) > service.MAX_DECISION_REASON_LENGTH:
            return JSONResponse(
                {
                    "error": "invalid_reason",
                    "detail": f"reason exceeds {service.MAX_DECISION_REASON_LENGTH} characters",
                },
                status_code=422,
            )

    async with get_session_factory()() as session:
        try:
            result = await service.withdraw_proposal(
                session, hold_id=proposal_id, requesting_bot_sub=bot_sub, reason=reason
            )
        except AccessDeniedError:
            return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)
        except HoldAlreadyDecidedError as exc:
            return JSONResponse({"error": "already_decided", "status": exc.status}, status_code=409)
        except Exception:
            logger.exception("withdraw_proposal invariant violation for hold_id=%s", proposal_id)
            return JSONResponse({"error": "internal_error"}, status_code=500)

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/proposals/{hold_id}/apply-record", methods=["GET"])
async def get_proposal_apply_record_route(request: Request) -> Response:
    """Service-only read of what the board recorded about a proposal hold's
    decision (TECH-7694), for the approvals service's pre-apply re-check and
    rh-google-mcp's internal ``/internal/gmail/send-approved`` route, which the
    approvals service calls to send (TECH-8951, ``gmail_send`` only).
    Auth: ``_authenticate_apply_record_caller`` (scope + subject allowlist,
    optionally kind-scoped). A hold of a kind the caller may not read is the
    same uniform 404 as an unknown one.
    Unknown hold: uniform 404. Read-only; never mutates the hold."""
    caller_sub, allowed_kinds, status = await _authenticate_apply_record_caller(request)
    if caller_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    try:
        hold_id = uuid.UUID(request.path_params["hold_id"])
    except ValueError:
        return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)

    async with get_session_factory()() as session:
        try:
            result = await service.get_proposal_apply_record(
                session, hold_id=hold_id, requesting_sub=caller_sub, allowed_kinds=allowed_kinds
            )
        except AccessDeniedError:
            return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)
        except Exception:
            logger.exception("get_proposal_apply_record failure for hold_id=%s", hold_id)
            return JSONResponse({"error": "internal_error"}, status_code=500)

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/proposals/{hold_id}/forward-refusal", methods=["POST"])
async def forward_refusal_route(request: Request) -> Response:
    """Service-only: the approvals service's catalog forwarder reports that
    Arcadia REFUSED a pending ``catalog_candidate`` it forwarded (TECH-9214).
    Body: ``{"note": str (required, <= 2000 chars; what the submitting agent
    reads as ``decision_note``), "code": str (optional, Arcadia's error code),
    "errors": [{"path", "rule", "message"}] (optional, at most 20 kept)}``.

    Closes the proposal as ``rejected`` (decision source ``external``) and stores
    ``code``/``errors`` as the structured ``external_refusal`` field that
    ``proposals_get`` returns to the submitting bot. 200 with ``already_recorded``
    on a repeat; 404 ``unknown_proposal`` for an unknown hold or a kind the owner
    decides; 409 ``already_decided`` for a proposal that is not pending (withdrawn,
    decided by someone else); 400 ``invalid_request``. Auth:
    ``_authenticate_forward_refusal_caller`` (service token, scope
    ``proposals:forward_refusal``, subject allowlist). Applies nothing and writes
    nothing outward."""
    caller_sub, status = await _authenticate_forward_refusal_caller(request)
    if caller_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    try:
        hold_id = uuid.UUID(request.path_params["hold_id"])
    except ValueError:
        return JSONResponse({"error": "unknown_proposal"}, status_code=404)

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse({"error": "invalid_json"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse(
            {"error": "invalid_request", "detail": "body must be an object"}, status_code=400
        )

    async with get_session_factory()() as session:
        try:
            result = await service.record_forward_refusal(
                session,
                forwarder_sub=caller_sub,
                hold_id=hold_id,
                note=body.get("note"),
                code=body.get("code"),
                errors=body.get("errors"),
            )
        except ExternalResolutionError as exc:
            http_status = {"unknown_proposal": 404, "already_decided": 409}.get(exc.code, 400)
            payload: dict[str, Any] = {"error": exc.code, "detail": str(exc)}
            if exc.status is not None:
                payload["status"] = exc.status
            return JSONResponse(payload, status_code=http_status)
        except Exception:
            logger.exception("record_forward_refusal failure for hold_id=%s", hold_id)
            return JSONResponse({"error": "internal_error"}, status_code=500)

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/proposals/{hold_id}/decide", methods=["POST"])
async def decide_proposal_route(request: Request) -> Response:
    """Human decide endpoint for a pending proposal hold (TECH-5873).

    Body: ``{"decision": "approve" | "reject", "decision_note": "<optional,
    max 2000 chars; required for reject unless non-'other' decision_reason_code supplied>",
    "decision_reason_code": "<optional, closed vocabulary: not_now, wrong_target,
    incorrect_facts, insufficient_evidence, duplicate, policy, human_will_handle,
    other>"}``. Same hard
    interactive-token gate as ``/approvals/{hold_id}/decide``
    (``_authenticate_approval_caller``) -- a bot can never reach this
    route at all, which is what makes a bot self-approving its own
    proposal structurally impossible (see ``service.decide_proposal``'s
    docstring). Unknown-hold and not-your-hold are a UNIFORM 404
    (anti-enumeration, same as ``/approvals/*``).

    ``approve`` re-fetches the target's live state and compares its
    fingerprint against the one recorded at submission time before
    writing anything; a mismatch resolves the hold as ``"stale"`` rather
    than applying a write against drifted state. A write failure resolves
    the hold as ``"apply_failed"`` (with ``apply_error`` populated) rather
    than raising -- both are 200 responses, not errors, since the hold
    itself was successfully decided.
    """
    approver_sub, status = await _authenticate_approval_caller(request, surface="proposals_decide")
    if approver_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    hold_id_str = request.path_params["hold_id"]
    try:
        hold_id = uuid.UUID(hold_id_str)
    except ValueError:
        return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse({"error": "invalid_json"}, status_code=422)
    if not isinstance(body, dict):
        return JSONResponse({"error": "invalid_body"}, status_code=422)
    decision = body.get("decision")
    if decision not in ("approve", "reject"):
        return JSONResponse(
            {"error": "invalid_decision", "detail": "decision must be 'approve' or 'reject'"},
            status_code=422,
        )
    decision_note = body.get("decision_note")
    if decision_note is not None:
        if not isinstance(decision_note, str):
            return JSONResponse({"error": "invalid_decision_note"}, status_code=422)
        if len(decision_note) > service.MAX_DECISION_REASON_LENGTH:
            max_len = service.MAX_DECISION_REASON_LENGTH
            return JSONResponse(
                {
                    "error": "invalid_decision_note",
                    "detail": f"decision_note exceeds {max_len} characters",
                },
                status_code=422,
            )
    decision_reason_code = body.get("decision_reason_code")
    if decision_reason_code is not None and (
        not isinstance(decision_reason_code, str)
        or decision_reason_code not in models.DECISION_REASON_CODES
    ):
        codes = models.DECISION_REASON_CODES
        return JSONResponse(
            {
                "error": "invalid_decision_reason_code",
                "detail": f"decision_reason_code must be one of {codes!r}",
            },
            status_code=400,
        )
    if decision == "reject":
        has_note = isinstance(decision_note, str) and bool(decision_note.strip())
        has_code = decision_reason_code is not None and decision_reason_code != "other"
        if not (has_note or has_code):
            return JSONResponse(
                {
                    "error": "decision_note_required",
                    "detail": (
                        "decision_note is required and must be non-empty to reject "
                        "unless a decision_reason_code other than 'other' is supplied"
                    ),
                },
                status_code=400,
            )

    async with get_session_factory()() as session:
        try:
            result = await service.decide_proposal(
                session,
                approver_sub=approver_sub,
                hold_id=hold_id,
                decision=decision,
                decision_note=decision_note,
                decision_reason_code=decision_reason_code,
                judge=plugins.get_proposal_judge(),
            )
        except AccessDeniedError:
            return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)
        except HoldAlreadyDecidedError as exc:
            return JSONResponse({"error": "already_decided", "status": exc.status}, status_code=409)
        except ProposalDecisionValidationError as exc:
            return JSONResponse({"error": "invalid_request", "detail": str(exc)}, status_code=400)
        except Exception:
            logger.exception("decide_proposal invariant violation for hold_id=%s", hold_id)
            return JSONResponse({"error": "internal_error"}, status_code=500)

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/proposals/service-read", methods=["POST"])
async def service_read_proposals_route(request: Request) -> Response:
    """Per-id read for the delegated-decision service (TECH-11295). Body
    ``{"ids": [<hold id>, ...]}`` (1-50). Same gate as ``decide-delegated``
    (audited under ``service_read``). No listing: the caller names the ids.
    See ``service.read_proposals_for_service`` for what each entry holds."""
    caller, status = await _authenticate_decide_delegated_caller(request, surface="service_read")
    if caller is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse({"error": "invalid_json"}, status_code=422)
    ids = body.get("ids") if isinstance(body, dict) else None
    if not isinstance(ids, list) or not ids or not all(isinstance(i, str) for i in ids):
        return JSONResponse({"error": "invalid_ids"}, status_code=422)
    if len(ids) > service.MAX_SERVICE_READ_IDS:
        return JSONResponse(
            {"error": "too_many_ids", "max": service.MAX_SERVICE_READ_IDS}, status_code=422
        )
    entries: list[dict[str, Any] | uuid.UUID] = []
    for raw in ids:
        try:
            entries.append(uuid.UUID(raw))
        except ValueError:
            entries.append({"id": raw[:64], "found": False, "error": "not_found"})
    async with get_session_factory()() as session:
        try:
            found = await service.read_proposals_for_service(
                session, hold_ids=[e for e in entries if isinstance(e, uuid.UUID)]
            )
        except Exception:
            logger.exception("service_read failure")
            return JSONResponse({"error": "internal_error"}, status_code=500)
    it = iter(found)
    proposals = [next(it) if isinstance(e, uuid.UUID) else e for e in entries]
    return JSONResponse({"proposals": proposals}, status_code=200)


@mcp.custom_route("/proposals/{hold_id}/decide-delegated", methods=["POST"])
async def decide_proposal_delegated_route(request: Request) -> Response:
    """A service identity records a person's decision (TECH-11295). Body:
    ``{"decision": "approve" | "reject", "on_behalf_of_email": str,
    "expected_content_digest": "sha256:<hex>", "decision_note"?: str,
    "decision_reason_code"?: str}``. Caller: an agent-chain service token with
    ``proposals:decide_delegated`` on ``PROPOSAL_DECIDE_DELEGATED_ALLOWED_SUBS``
    (``_authenticate_decide_delegated_caller``). Checks, in order: the person is
    an owner of the proposal (uniform 404), the kind is delegable and not
    cross-brain (400 ``kind_not_delegable``), the content digest matches
    (409 ``content_changed``, no state change), then the same decision path as
    ``/decide`` (``service.decide_proposal_delegated``). Wire contract:
    ``docs/DELEGATED-DECISIONS.md``."""
    relayed_by_sub, status = await _authenticate_decide_delegated_caller(request)
    if relayed_by_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    try:
        hold_id = uuid.UUID(request.path_params["hold_id"])
    except ValueError:
        return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse({"error": "invalid_json"}, status_code=422)
    if not isinstance(body, dict):
        return JSONResponse({"error": "invalid_body"}, status_code=422)
    decision = body.get("decision")
    if decision not in ("approve", "reject"):
        return JSONResponse(
            {"error": "invalid_decision", "detail": "decision must be 'approve' or 'reject'"},
            status_code=422,
        )
    on_behalf_of_email = body.get("on_behalf_of_email")
    if (
        not isinstance(on_behalf_of_email, str)
        or "@" not in on_behalf_of_email
        or len(on_behalf_of_email) > _DECIDE_DELEGATED_EMAIL_MAX_LENGTH
    ):
        return JSONResponse({"error": "invalid_on_behalf_of_email"}, status_code=422)
    expected_digest = body.get("expected_content_digest")
    if not isinstance(expected_digest, str) or not _CONTENT_DIGEST_RE.match(expected_digest):
        return JSONResponse({"error": "invalid_expected_content_digest"}, status_code=422)
    decision_note = body.get("decision_note")
    if decision_note is not None and (
        not isinstance(decision_note, str)
        or len(decision_note) > service.MAX_DECISION_REASON_LENGTH
    ):
        return JSONResponse({"error": "invalid_decision_note"}, status_code=422)
    decision_reason_code = body.get("decision_reason_code")
    if decision_reason_code is not None and (
        not isinstance(decision_reason_code, str)
        or decision_reason_code not in models.DECISION_REASON_CODES
    ):
        codes = models.DECISION_REASON_CODES
        return JSONResponse(
            {
                "error": "invalid_decision_reason_code",
                "detail": f"decision_reason_code must be one of {codes!r}",
            },
            status_code=400,
        )
    if decision == "reject":
        has_note = isinstance(decision_note, str) and bool(decision_note.strip())
        has_code = decision_reason_code is not None and decision_reason_code != "other"
        if not (has_note or has_code):
            return JSONResponse(
                {
                    "error": "decision_note_required",
                    "detail": (
                        "decision_note is required and must be non-empty to reject "
                        "unless a decision_reason_code other than 'other' is supplied"
                    ),
                },
                status_code=400,
            )

    async with get_session_factory()() as session:
        try:
            result = await service.decide_proposal_delegated(
                session,
                relayed_by_sub=relayed_by_sub,
                on_behalf_of_email=on_behalf_of_email,
                hold_id=hold_id,
                decision=decision,
                decision_note=decision_note,
                decision_reason_code=decision_reason_code,
                expected_content_digest=expected_digest,
                judge=plugins.get_proposal_judge(),
            )
        except AccessDeniedError:
            return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)
        except DelegatedDecisionRefusedError as exc:
            http_status = 409 if exc.code == "content_changed" else 400
            return JSONResponse({"error": exc.code}, status_code=http_status)
        except HoldAlreadyDecidedError as exc:
            return JSONResponse({"error": "already_decided", "status": exc.status}, status_code=409)
        except ProposalDecisionValidationError as exc:
            return JSONResponse({"error": "invalid_request", "detail": str(exc)}, status_code=400)
        except Exception:
            logger.exception("decide_proposal_delegated failure for hold_id=%s", hold_id)
            return JSONResponse({"error": "internal_error"}, status_code=500)

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/approvals/{hold_id}/decide", methods=["POST"])
async def decide_approval(request: Request) -> Response:
    """Human decide endpoint for a held message (TECH-5389 PR2 §9).

    Body: ``{"decision": "approve" | "reject", "reason": "<optional, max
    2000 chars>"}``. Hard interactive-token gate (no agent-jwt escape
    hatch, see ``_authenticate_approval_caller``); the caller's verified
    sub must equal the held message's sender agent's frozen ``owner_sub``.
    Unknown-hold and not-your-hold are a UNIFORM 404 (anti-enumeration,
    matching the MCP tools' uniform ``AccessDeniedError`` posture).
    """
    approver_sub, status = await _authenticate_approval_caller(request)
    if approver_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    hold_id_str = request.path_params["hold_id"]
    try:
        hold_id = uuid.UUID(hold_id_str)
    except ValueError:
        return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)

    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse({"error": "invalid_json"}, status_code=422)
    if not isinstance(body, dict):
        return JSONResponse({"error": "invalid_body"}, status_code=422)
    decision = body.get("decision")
    if decision not in ("approve", "reject"):
        return JSONResponse(
            {"error": "invalid_decision", "detail": "decision must be 'approve' or 'reject'"},
            status_code=422,
        )
    reason = body.get("reason")
    if reason is not None:
        if not isinstance(reason, str):
            return JSONResponse({"error": "invalid_reason"}, status_code=422)
        if len(reason) > service.MAX_DECISION_REASON_LENGTH:
            return JSONResponse(
                {
                    "error": "invalid_reason",
                    "detail": f"reason exceeds {service.MAX_DECISION_REASON_LENGTH} characters",
                },
                status_code=422,
            )

    async with get_session_factory()() as session:
        try:
            result = await service.decide_hold(
                session,
                approver_sub=approver_sub,
                hold_id=hold_id,
                decision=decision,
                reason=reason,
                ownership_client=service.get_ownership_client_factory()(session),
                active_checker=plugins.get_active_checker(),
            )
        except AccessDeniedError:
            return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)
        except AgentRetiredError as exc:
            return JSONResponse({"error": "agent_retired", "detail": str(exc)}, status_code=409)
        except HoldExpiredError:
            return JSONResponse({"error": "expired"}, status_code=410)
        except HoldAwaitingAutoReviewError:
            return JSONResponse({"error": "awaiting_auto_review"}, status_code=409)
        except HoldAlreadyDecidedError as exc:
            return JSONResponse({"error": "already_decided", "status": exc.status}, status_code=409)
        except InvalidConversationStateError:
            return JSONResponse({"error": "conversation_not_active"}, status_code=409)
        except ConversationArchivedError:
            return JSONResponse({"error": "conversation_archived"}, status_code=409)
        except RuntimeError:
            logger.exception("decide_hold invariant violation for hold_id=%s", hold_id)
            return JSONResponse({"error": "internal_error"}, status_code=500)

    # TECH-5903 Phase B: private keys service.decide_hold's approve path
    # attaches for this handler only -- popped and consumed here, AFTER the
    # session above closed (post-commit, matching
    # service._fire_approval_notifier's posture), never sent to the caller.
    notify_conversation_id = result.pop("_notify_conversation_id", None)
    notify_active_agent_ids = result.pop("_notify_active_agent_ids", None)
    notify_inbox_agent_ids = result.pop("_notify_inbox_agent_ids", None)
    if notify_conversation_id is not None:
        # Argus round-2 BLOCKING catch: the approval already committed
        # successfully above -- a ValueError converting one of these
        # caller-controlled-shape strings back to a UUID must not turn a
        # genuinely successful decision into an uncaught 500. (A caller that
        # retries after a 500 would hit HoldAlreadyDecidedError's 409
        # instead and never see the success it already achieved.)
        # Notification delivery is best-effort here, same posture as
        # `_fire_approval_notifier` -- log and move on, still return 200.
        try:
            conversation_uuid = uuid.UUID(notify_conversation_id)
            active_agent_uuids = {uuid.UUID(a) for a in notify_active_agent_ids or []}
            inbox_agent_uuids = [uuid.UUID(a) for a in notify_inbox_agent_ids or []]
        except (ValueError, TypeError):
            logger.exception(
                "decide_approval: failed to parse notification UUIDs for hold_id=%s; "
                "decision already committed, skipping notification",
                hold_id,
            )
        else:
            await subscriptions.notify_conversation_event(
                conversation_uuid,
                active_agent_ids=active_agent_uuids,
                inbox_agent_ids=inbox_agent_uuids,
            )

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/approvals/pending", methods=["GET"])
async def list_pending_approvals(request: Request) -> Response:
    """List the caller's pending approval holds, INCLUDING the held text
    (TECH-5389 PR2 §10) -- same auth gate as the decide endpoint. Owner-
    filtered implicitly: only holds whose sender agent's ``owner_sub``
    matches the caller's verified sub are ever returned.
    """
    owner_sub, status = await _authenticate_approval_caller(request)
    if owner_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    limit_str = request.query_params.get("limit")
    try:
        limit = int(limit_str) if limit_str is not None else 50
    except ValueError:
        return JSONResponse({"error": "invalid_limit"}, status_code=422)

    async with get_session_factory()() as session:
        result = await service.list_pending_approval_holds(
            session, owner_sub=owner_sub, limit=limit
        )
    return JSONResponse(result, status_code=200)


@mcp.custom_route("/approvals/{hold_id}/conversation", methods=["GET"])
async def get_hold_conversation(request: Request) -> Response:
    """Participant list ("To") for one pending hold's conversation
    (TECH-5751) -- same auth gate as the decide endpoint. Unknown-hold and
    not-your-hold are a uniform 404 (anti-enumeration, matching
    ``decide_approval``/``list_pending_approvals``). Scoped to a still-
    pending hold, same as the decide endpoint: 410 if expired, 409 if
    already decided or still awaiting auto-review.
    """
    approver_sub, status = await _authenticate_approval_caller(request)
    if approver_sub is None:
        return JSONResponse({"error": "unauthorized"}, status_code=status)

    hold_id_str = request.path_params["hold_id"]
    try:
        hold_id = uuid.UUID(hold_id_str)
    except ValueError:
        return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)

    async with get_session_factory()() as session:
        try:
            result = await service.get_hold_conversation_participants(
                session, approver_sub=approver_sub, hold_id=hold_id
            )
        except AccessDeniedError:
            return JSONResponse(_UNIFORM_HOLD_NOT_FOUND, status_code=404)
        except HoldExpiredError:
            return JSONResponse({"error": "expired"}, status_code=410)
        except HoldAwaitingAutoReviewError:
            return JSONResponse({"error": "awaiting_auto_review"}, status_code=409)
        except HoldAlreadyDecidedError as exc:
            return JSONResponse({"error": "already_decided", "status": exc.status}, status_code=409)
        except RuntimeError:
            logger.exception(
                "get_hold_conversation_participants invariant violation for hold_id=%s", hold_id
            )
            return JSONResponse({"error": "internal_error"}, status_code=500)

    return JSONResponse(result, status_code=200)


@mcp.custom_route("/admin/agents/reconcile-ownership", methods=["POST"])
async def reconcile_ownership(request: Request) -> Response:
    """Admin-triggered run of TECH-5593 item 4's ownership reconciliation
    backstop (``service.reconcile_agent_ownership``) -- for agents that
    never make another verified tool call after registration, so the
    per-request ownership write-through (``providers.comms._resolve_caller_agent``)
    never fires for them and their cached ``owner_sub`` can drift forever.
    This repo has no in-process scheduler (see that function's own
    docstring), so wiring this to run periodically -- an external
    scheduler hitting this endpoint, or an in-process one a future PR
    adds -- is an operational decision, not something this route decides.

    Auth: an interactive (Okta) caller (on ``INTERACTIVE_ADMIN_EMAILS`` when
    that variable is set) OR an agent-jwt token carrying
    ``comms:admin`` -- same elevated-scope convention the remaining
    ``comms:admin`` tools (``set_agent_shared``, ``deregister_agent``,
    ``admin_register``) use; ``providers.comms.register`` no longer
    requires this scope for ``is_shared=True`` at first registration
    (TECH-6002), verified against the FULL ``_auth_provider`` chain
    (unlike ``_authenticate_approval_caller``'s Okta-only verification for
    hold decisions). That stricter, no-escape-hatch gate exists specifically
    to make an agent's self-approval of its OWN high-risk content
    structurally impossible; reconciliation has no analogous self-dealing
    risk to guard against here -- it only triggers a read-then-
    conditionally-write pass against the platform's own configured
    ``OwnershipClient``, which an agent cannot direct toward a
    self-chosen outcome.
    """
    token_str = _extract_bearer_token(request)
    if token_str is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    access_token = await _auth_provider.verify_token(token_str)
    if access_token is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    if not is_admin_caller(access_token):
        return JSONResponse({"error": "forbidden"}, status_code=403)

    limit_str = request.query_params.get("limit")
    try:
        limit = (
            int(limit_str) if limit_str is not None else service.DEFAULT_RECONCILIATION_BATCH_SIZE
        )
    except ValueError:
        return JSONResponse({"error": "invalid_limit"}, status_code=422)
    # Reject non-positive values here rather than relying solely on
    # service.reconcile_agent_ownership's own internal clamp (Argus round-1
    # BLOCKING catch): Postgres treats a negative SQL LIMIT as LIMIT ALL, so
    # a value like -1 must surface as a clear 422 at this layer, not
    # silently get clamped deep inside the service call with no feedback to
    # the caller that their input was invalid.
    if limit < 1:
        return JSONResponse({"error": "invalid_limit"}, status_code=422)

    async with get_session_factory()() as session:
        result = await service.reconcile_agent_ownership(
            session,
            ownership_client=service.get_ownership_client_factory()(session),
            limit=limit,
        )
    return JSONResponse(result, status_code=200)


@mcp.custom_route("/admin/agents/{sub}/ownership", methods=["POST"])
async def set_agent_ownership(request: Request) -> Response:
    """Apply an already-approved owner reassignment to the board's own
    ``agents`` row (TECH-7824), called by the approvals service right after
    its registry CAS commits (see ``service.apply_owner_reassignment`` for
    the semantics, including how ``owner_sub`` is handled).

    Auth: an agent-jwt (service) token carrying ``comms:admin`` ONLY --
    deliberately narrower than ``reconcile_ownership``: interactive (Okta)
    sessions are NOT admitted. The approvals service is the only intended
    caller, and letting any employee session rewrite a bot's owner here would
    bypass the registry's human approval. (``scopes_for_token`` returns no
    scopes for a non-agent-jwt token, so the scope check alone excludes
    interactive callers.) The registry is already authoritative and has been
    committed by a human-approved decision, so the board applies
    unconditionally.

    ``sub`` is the bare board identity (URL-encoded). Unknown/non-active
    agents get a uniform 404.
    """
    token_str = _extract_bearer_token(request)
    if token_str is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    access_token = await _auth_provider.verify_token(token_str)
    if access_token is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    if "comms:admin" not in scopes_for_token(access_token):
        return JSONResponse({"error": "forbidden"}, status_code=403)

    try:
        body = await request.json()
    except ValueError:  # json.JSONDecodeError and UnicodeDecodeError
        return JSONResponse({"error": "invalid_json"}, status_code=422)
    if not isinstance(body, dict):
        return JSONResponse({"error": "invalid_body"}, status_code=422)
    new_owner_email = body.get("new_owner_email")
    if not isinstance(new_owner_email, str):
        return JSONResponse({"error": "invalid_new_owner_email"}, status_code=422)
    for key in ("new_owner_sub", "expected_previous_owner_email"):
        if body.get(key) is not None and not isinstance(body[key], str):
            return JSONResponse({"error": f"invalid_{key}"}, status_code=422)
    approved_by = body.get("approved_by")
    if not isinstance(approved_by, str) or not approved_by.strip():
        return JSONResponse({"error": "invalid_approved_by"}, status_code=422)
    if body.get("source") != service.OWNER_REASSIGNMENT_SOURCE:
        return JSONResponse({"error": "invalid_source"}, status_code=422)

    # Audit actor: the caller's verified agent-jwt ``sub`` (same resolver every
    # other route here uses; interactive tokens are rejected above), never a
    # body field.
    actor_sub = try_resolve_email(access_token) or "unknown"
    async with get_session_factory()() as session:
        try:
            result = await service.apply_owner_reassignment(
                session,
                actor_sub=actor_sub,
                sub=request.path_params["sub"],
                new_owner_email=new_owner_email,
                new_owner_sub=body.get("new_owner_sub"),
                expected_previous_owner_email=body.get("expected_previous_owner_email"),
                approved_by=approved_by.strip(),
            )
        except AccessDeniedError:
            return JSONResponse({"error": "not_found"}, status_code=404)
        except InvalidOwnerReassignmentError as exc:
            return JSONResponse(
                {"error": "invalid_owner_reassignment", "detail": str(exc)}, status_code=422
            )
    return JSONResponse(result, status_code=200)


def _cli() -> None:
    """Entry point for the ``agent-comms-mcp`` console script."""
    # Fail fast on a missing/malformed DATABASE_URL at process start rather
    # than lazily on the first tool call that touches the DB (db.get_engine
    # builds the engine lazily so DB-less unit tests can import this module
    # freely). This does not open a connection — it only validates the URL
    # is present and well-formed via db.database_url()'s require_env check.
    database_url()
    # Same fail-fast posture for the pluggable risk-scorer seam
    # (plugins.py): an unknown RISK_SCORER name or a bad import path must
    # crash at boot, not lazily on the first high-risk message.
    validate_plugin_configuration()
    # Same posture for the OwnershipClient seam (TECH-5396 open question 1) --
    # lives in service.py, not plugins.py, since AgentTableOwnershipClient's
    # registry entry needs service.py's own types.
    service.validate_ownership_client_configuration()

    # Bind loopback by default; docker-compose overrides MCP_HOST=0.0.0.0
    # to reach the port mapping from the host.
    mcp.run(
        transport="streamable-http",
        host=os.environ.get("MCP_HOST", "127.0.0.1"),
        port=int(os.environ.get("MCP_PORT", "8080")),
    )


if __name__ == "__main__":
    _cli()
