"""Pluggable risk-scoring seam (TECH-5389).

Follows this codebase's existing ``OwnershipClient`` seam (see
``service.py``): a ``Protocol`` interface, a verdict type callers pattern-
match on, and a same-transaction-safe implementation resolved by the caller
and passed in as a parameter — never looked up ad hoc inside ``service.py``.

Resolution mechanism (env-var config, fail-fast at startup, no plugin
framework): ``resolve_plugin`` looks up an env var's value in a registry by
name; if the value contains a ``:`` it is instead treated as an import path
(``"pkg.module:factory"``) and resolved via ``importlib``, so a company can
plug in a private implementation from its own package on ``PYTHONPATH``
without forking this repo. Either path raises ``RuntimeError`` on an unknown
name / bad import / wrong shape — callers MUST call ``validate_configuration``
at process start (see ``main._cli``) so a misconfigured ``RISK_SCORER`` is
loud at boot, not on the first high-risk message.

PR2 (TECH-5389) adds two more seams, same mechanism: the auto-approver
(``AutoApprover``/``AUTO_APPROVERS``/``AUTO_APPROVER_ENV_VAR``) and the
approval-request notifier (``ApprovalNotifier``/``APPROVAL_NOTIFIERS``/
``APPROVAL_NOTIFIER_ENV_VAR``), both resolved via the same
``resolve_plugin`` helper the risk scorer already uses. TECH-5998 adds a
fourth: the docs verifier (``DocsVerifier``/``DOCS_VERIFIERS``/
``DOCS_VERIFIER_ENV_VAR``), same mechanism again -- see that seam's own
section below for why it is a distinct stage from ``RiskScorer`` rather
than an extension of it.

``resolve_plugin``'s single-name resolution rule (registry lookup or
``pkg.module:factory`` import path) is factored out into
``resolve_plugin_name`` so a call site that needs to resolve MULTIPLE names
(TECH-5396's ``AGENT_TOKEN_VERIFIERS``, a comma-separated list) can reuse it
without duplicating the lookup/import logic. That seam's registry lives in
``auth.py``, not here — ``service.py`` imports this module, and this module
must stay fastmcp-free, so a ``TokenVerifier`` registry cannot live here.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import json
import logging
import os
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from typing import TYPE_CHECKING, Any, NamedTuple, Protocol

import httpx
import structlog

from schemas import CONVERSATION_TYPES, DOC_BACKED_INSTRUCTION_KINDS

if TYPE_CHECKING:
    # Avoids a runtime circular import: service.py imports this module to
    # get RiskScorer/MessageRiskContext, so this module must not import
    # service.py back at runtime — only its OwnershipClient TYPE for
    # annotations, which both modules already do via
    # ``from __future__ import annotations`` (deferred evaluation).
    from directory import DirectoryProvider
    from service import OwnershipClient

logger = logging.getLogger(__name__)
# Structured event logging for the notifier seam only (LogOnlyNotifier's
# "safe in a bare deployment" default and WebhookNotifier's failure path)
# — unlike service.py, which never imports structlog (see its own
# docstring: that module's logger exists solely for CloudWatch-visible
# diagnostics), this module's notifier seam is asked by the plan doc for a
# real structured ``approval_escalated`` event, and structlog is already a
# pinned dependency (observability.py).
_notify_log = structlog.get_logger(module=__name__)

RISK_SCORER_ENV_VAR = "RISK_SCORER"
DEFAULT_RISK_SCORER = "boundary_v1"

# The former ``schemas.MessageSchema.boundary_safe=False`` set — now
# scorer-private policy data instead of a schema field. Any message type
# NOT in this set is exempt from ownership-boundary scoring entirely (no
# lookup, always low risk) -- the cheap common path.
#
# SYNC HAZARD: if this frozenset gains (or loses) a member, `models.py`'s
# ``idx_messages_conversation_id_free_text`` partial index WHERE clause
# and a new Alembic migration must be updated to match -- there is no way
# to derive a partial index predicate from a Python frozenset at
# migration-authoring time, so this is a manual sync point (see
# ``models.py``'s own mirrored comment on that index).
BARRIER_SENSITIVE_TYPES: frozenset[str] = frozenset({"note", "instruction_share", "docs"})
# ``instruction_request`` is deliberately NOT included here (TECH-5822) --
# it carries no content (schemas.InstructionRequestV1 has only a ``kind``
# enum field, nothing free-text or link-shaped to inspect), so it gets the
# same treatment as any other non-sensitive type: the universal
# shared-recipient check still applies, but there is no boundary-crossing
# CONTENT risk to score.
# ``docs`` (TECH-5998) IS included, despite already passing through its own
# dedicated ``DocsVerifier`` stage before reaching this scorer at all (see
# that Protocol's docstring, and service._verify_docs_message) -- grounding/
# cleanliness verification answers "is this summary true and free of
# unintended content," not "is the RECEIVING party allowed to have it,"
# which is exactly the question this scorer (and, on a crossing, the
# ordinary human-approval-hold path) still needs to answer. A message
# passing the docs verifier is not thereby exempt from the same ownership-
# boundary treatment ``note``/``instruction_share`` already get.

# Canonical instruction-text registry (TECH-5822): the codebase's source of
# truth for what each doc-backed ``InstructionKind`` is ALLOWED to say.
# Content verification itself lives downstream, in agent-comms-approvals'
# RHAutoApprover rule (it hashes an incoming instruction_share's ``text``
# and compares against the value loaded here) -- this repo only owns the
# canonical text and its hash, the same "code-owns-the-vocabulary, deploy-
# side-owns-the-judgment" split as the link-backed kinds' allowlist, which
# lives entirely in agent-comms-approvals (the ``INSTRUCTION_LINK_ALLOWLIST``
# env var read by that repo's ``rh_comms_plugins`` package) -- there is no
# identifier of that name anywhere in this repo; it's named here only to
# point at where the analogous control actually lives.
# Lives inside the `providers` PACKAGE (not alongside this py-module) and is
# loaded via `importlib.resources`, not `Path(__file__)` -- Argus round 2,
# TECH-5822 BLOCKING: this repo's `pyproject.toml` ships `plugins.py` etc. as
# bare `py-modules`, which setuptools has no package-data mechanism for, so a
# file sitting next to `plugins.py` (the round-1 shape) is silently dropped
# from any built wheel. `providers` IS a real package (`packages = [...]` in
# pyproject.toml, with `[tool.setuptools.package-data]` covering this exact
# file) and `importlib.resources` resolves correctly whether the package is
# installed from a wheel, run from a Docker `COPY . .` checkout, or run
# in-place from a git clone -- unlike `Path(__file__)`, which only ever
# worked for the last two.
#
# Argus round 3 SUGGESTION: this is a public export (see __all__) whose
# type changed from `pathlib.Path` (round 1) to
# `importlib.resources.abc.Traversable` (round 2) -- Traversable supports
# only `.open()`/`.read_text()`/`.read_bytes()`/`.is_file()`/`.joinpath()`/
# `.name`, NOT `.exists()`, `.parent`, `os.fspath()`, or filesystem-path
# `str()`. Nothing in THIS repo calls those (only `.open()`, in
# `_read_instruction_registry` below), but any downstream consumer (e.g. a
# future agent-comms-approvals import) that assumes `Path` semantics will
# get an `AttributeError` at runtime with no import-time warning. Confirmed
# not a live issue today: agent-comms-approvals vendors its own copy of the
# registry rather than importing this constant (see that repo's
# rh_comms_plugins/instruction_registry.py module docstring).
INSTRUCTION_REGISTRY_PATH: Traversable = files("providers").joinpath("instruction_registry.json")


def normalize_instruction_text(text: str) -> str:
    """Whitespace-collapse + lowercase -- the exact, load-bearing
    normalization recipe applied before hashing an ``instruction_share``
    doc-backed ``text`` for comparison against its registry entry's
    ``sha256``. Exported (not just used internally) so agent-comms-approvals'
    ``RHAutoApprover`` rule -- which performs the actual comparison at
    hold-review time, this repo only owns the canonical vocabulary -- can
    import this exact function rather than reimplementing it from a
    docstring/PR-description description, which is what let a
    reimplementation silently diverge before this function existed.

    No separate ``.strip()`` call (Argus round 2 SUGGESTION): ``str.split()``
    with no argument already splits on every whitespace run, including
    leading/trailing ones, and discards the resulting empty tokens, so
    ``" ".join(text.split())`` can never itself produce a leading or
    trailing space for ``.strip()`` to remove -- it would always be a no-op.
    """
    return " ".join(text.split()).lower()


def _load_instruction_registry_hashes(raw: dict[str, Any]) -> dict[str, str]:
    """Build ``kind -> sha256`` from a decoded ``instruction_registry.json``.

    Raises ``RuntimeError`` (not a bare ``assert`` -- see
    ``schemas._check_message_type_literal_matches_schemas``'s docstring for
    why this codebase avoids asserts for fail-loud invariants) if:
    - the registry's keys don't exactly match
      ``schemas.DOC_BACKED_INSTRUCTION_KINDS``;
    - any entry is malformed (not a dict, or missing ``sha256``/``text``);
    - any entry's stored ``sha256`` doesn't match
      ``sha256(normalize_instruction_text(entry["text"]))`` -- this
      self-consistency check is what actually guarantees the registry is
      internally correct at boot, rather than only checking key-set shape
      and trusting the stored hash blindly. Factored out from the
      file-loading call below so a test can exercise both guards against a
      deliberately-broken dict without touching the real file on disk.
    """
    registry_kinds = frozenset(raw)
    if registry_kinds != DOC_BACKED_INSTRUCTION_KINDS:
        raise RuntimeError(
            "instruction_registry.json's keys and "
            "schemas.DOC_BACKED_INSTRUCTION_KINDS have drifted out of sync -- "
            f"registry-only: {registry_kinds - DOC_BACKED_INSTRUCTION_KINDS}, "
            f"kinds-only: {DOC_BACKED_INSTRUCTION_KINDS - registry_kinds}"
        )
    hashes: dict[str, str] = {}
    for kind, entry in raw.items():
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("text"), str)
            or not isinstance(entry.get("sha256"), str)
        ):
            raise RuntimeError(
                f"instruction_registry.json entry for {kind!r} is malformed -- "
                "expected a dict with string 'text' and 'sha256' keys, "
                f"got: {entry!r}"
            )
        expected_hash = hashlib.sha256(
            normalize_instruction_text(entry["text"]).encode("utf-8")
        ).hexdigest()
        if entry["sha256"] != expected_hash:
            raise RuntimeError(
                f"instruction_registry.json entry for {kind!r} has a stale/wrong "
                f"sha256 -- stored={entry['sha256']!r}, "
                f"recomputed-from-text={expected_hash!r}. Recompute and update "
                "the stored hash whenever the canonical text changes."
            )
        hashes[kind] = entry["sha256"]
    return hashes


def _read_instruction_registry() -> dict[str, str]:
    with INSTRUCTION_REGISTRY_PATH.open("r", encoding="utf-8") as f:
        raw = json.load(f)
    return _load_instruction_registry_hashes(raw)


# Loaded and drift-checked at import time (module-level call right below),
# same fail-loud-at-boot posture as
# ``schemas._check_message_type_literal_matches_schemas`` -- a missing or
# out-of-sync registry entry must break the process at startup, not silently
# leave a doc-backed kind unverifiable downstream.
INSTRUCTION_TEXT_HASHES: dict[str, str] = _read_instruction_registry()


class RiskVerdict(NamedTuple):
    """A risk scorer's decision for one message.

    ``reason`` is enum-coded (e.g. ``"boundary_crossing"``) and ``None``
    when not high risk. ``detail`` carries audit-only extras (e.g.
    ``{"bypass": "shared_sender"}``) and is never shown to the caller.
    """

    high_risk: bool
    reason: str | None
    detail: dict[str, Any] | None


class RiskScoringInfraError(Exception):
    """Raised by a ``RiskScorer.score()`` on any infrastructure failure —
    an ownership lookup error, an empty owner set, or an unrecognized
    ``conversation_type`` row. The caller (``service._score_message_risk``)
    must map every instance to a hard denial, never a silent post — a
    scorer implementation returns a ``RiskVerdict`` only when scoring
    itself succeeded.

    ``cause`` is an enum-coded string (e.g. ``"ownership_unverified"``,
    ``"unknown_conversation_type"``) for the caller's audit detail.
    """

    def __init__(self, cause: str) -> None:
        self.cause = cause
        super().__init__(cause)


class MessageRiskContext(NamedTuple):
    """Everything a ``RiskScorer`` needs to score one message.

    Primitives plus the injected ``OwnershipClient`` — no payload in v1
    (the v1 rule is type/topology-based, not content-based); adding
    ``payload`` later is additive.
    """

    conversation_type: str
    conversation_id: uuid.UUID | None
    sender_agent_id: uuid.UUID
    other_agent_ids: list[uuid.UUID]
    message_type: str
    schema_version: int
    ownership_client: OwnershipClient


class RiskScorer(Protocol):
    async def score(self, ctx: MessageRiskContext) -> RiskVerdict:
        """Return a verdict, or raise ``RiskScoringInfraError`` on any
        infrastructure failure. Never raise for a genuine high-risk
        finding — that is a normal ``RiskVerdict(high_risk=True, ...)``."""
        ...


class BoundaryCrossingScorer:
    """``boundary_v1`` — DESIGN.md §9 Axis 2's ownership-boundary rule,
    relocated here from ``state_machine.is_boundary_crossing_safe`` +
    ``service._enforce_boundary_crossing`` (TECH-5389 PR1).

    - A message type not in ``BARRIER_SENSITIVE_TYPES`` is never high risk
      on its own — but for ``asymmetric`` this is no longer checked first
      (Argus round 1 fix, TECH-5786 PR follow-up): the shared-recipient
      check below runs regardless of message type, since it must catch
      every send to a shared recipient, not just sensitive-type ones. Only
      ``internal``/``open`` skip the ownership lookup entirely for a
      non-sensitive type.
    - An unrecognized ``conversation_type`` (e.g. a legacy pre-rename row)
      is checked FIRST, for every message type, and raises
      ``RiskScoringInfraError("unknown_conversation_type")`` — matching the
      pre-existing default-deny posture this scorer replaces (a
      boundary-safe message posted into an unrecognized conversation type
      was denied too, not just a sensitive one).
    - ``internal``: never high risk. This is safe BY CONSTRUCTION, not by
      runtime recheck (TECH-5735): admission (``_authorize_conversation_open``)
      and the invite gate (``_authorize_invite_owner_freeze``) both refuse
      to ever admit an ``is_shared`` agent into an `internal` conversation
      — the one thing that could make an already-equal owner set drift
      after open for that dimension, so there is nothing here to recheck
      for it. (A per-message runtime check would not have helped anyway:
      the exposure this ticket closes is at INVITE time — ``comms_accept``
      grants full conversation history the moment a participant is
      admitted — not at each subsequent message send.) This does NOT mean
      equality is unconditionally frozen forever: two accepted residual
      gaps remain outside this scorer's reach — (1) two already-admitted,
      already-non-shared participants' ``owner_sub``s can independently
      drift apart via ``write_through_ownership``/``reconcile_agent_ownership``,
      and (2) ``set_agent_shared`` can flip an already-admitted
      participant's ``is_shared`` to ``True`` after the conversation
      opened. Neither is checked here or anywhere else at send time — see
      ``docs/DESIGN.md`` §9's "Accepted residual gap (TECH-5735)" notes.
    - ``open``: high risk iff the message type is sensitive.
    - ``asymmetric``: every message (ANY type, not just a sensitive one)
      resolves every other participant's ownership info first, to run the
      shared-recipient check below before any type-based short-circuit.
      Two ``is_shared`` special cases are checked BEFORE the ordinary
      owner-set comparison is consulted at all, and BEFORE the
      ``BARRIER_SENSITIVE_TYPES`` filter for the shared-recipient case
      specifically:

      - A shared RECIPIENT (any participant in ``other_agent_ids`` with
        ``is_shared=True``) always forces ``high_risk=True``
        (``reason="boundary_crossing"``, ``detail={"reason":
        "shared_recipient"}``) — symmetric to, but the opposite effect of,
        the shared-sender bypass below. This is checked FIRST, for EVERY
        message type, and wins even when the sender is ALSO shared: sending
        TO a shared agent must always get flagged for review (the whole
        point of the DESIGN.md §5 `is_shared` semantics — a shared agent
        spans ownership boundaries, so traffic reaching it is exactly the
        boundary-crossing traffic this scorer exists to catch), and a
        message must never be able to launder its way past that by routing
        through a sender who also happens to be shared, or by using a
        non-sensitive message type. There is no such thing as a
        "shared-to-shared bypass" here.
      - Once no OTHER participant is shared, the ``BARRIER_SENSITIVE_TYPES``
        filter applies as usual (non-sensitive → low risk, no further
        lookup), and for a sensitive type a shared SENDER (``is_shared``)
        bypasses the check (``detail={"bypass": "shared_sender"}``) —
        `asymmetric`-only, since `internal` admission never lets a shared
        initiator bypass its own pairwise check either.

      Because the shared-recipient check must inspect every other
      participant's ``is_shared`` flag regardless of the sender's own status
      OR the message type, this scorer now always resolves every other
      participant's ownership info for every `asymmetric` message — not just
      sensitive-type ones, and the shared-sender bypass no longer
      short-circuits before those lookups the way it used to (it only skips
      resolving their OWNER SETS into the superset comparison, once it's
      confirmed none of them are shared). A lookup failure, or an
      empty owner set for the sender or any other non-shared participant,
      raises ``RiskScoringInfraError`` rather than resolving the crossing
      question at all — an ownership-service outage must fail closed, not be
      silently treated as safe OR flood the approval queue (deferred to
      PR2) with unscorable holds.
    """

    async def score(self, ctx: MessageRiskContext) -> RiskVerdict:
        if ctx.conversation_type not in CONVERSATION_TYPES:
            raise RiskScoringInfraError("unknown_conversation_type")
        if ctx.conversation_type == "internal":
            return RiskVerdict(high_risk=False, reason=None, detail=None)
        if ctx.conversation_type == "open":
            if ctx.message_type not in BARRIER_SENSITIVE_TYPES:
                return RiskVerdict(high_risk=False, reason=None, detail=None)
            return RiskVerdict(high_risk=True, reason="boundary_crossing", detail=None)

        # asymmetric from here on: sequential, not asyncio.gather -- the
        # injected OwnershipClient shares this call's AsyncSession, which
        # SQLAlchemy's AsyncSession does not support across concurrent
        # coroutines (see service._owner_sets_for's own docstring).
        other_infos: list[dict[str, Any]] = []
        try:
            for agent_id in ctx.other_agent_ids:
                other_infos.append(await ctx.ownership_client.get_agent_owners(agent_id))
        except Exception as exc:
            raise RiskScoringInfraError("ownership_unverified") from exc

        # Shared-RECIPIENT check runs BEFORE the BARRIER_SENSITIVE_TYPES
        # filter below and regardless of message type (Argus round 1 fix,
        # TECH-5786 PR follow-up): the filter used to run first and return
        # low-risk for any non-`note` type with no ownership lookup at all,
        # so `availability_request`/`task_assign`/etc. crossed an ownership
        # boundary to a shared recipient with ZERO review -- directly
        # contradicting this PR's own stated intent ("shared-recipient
        # traffic ALWAYS forces boundary-crossing review") and DESIGN.md
        # §6's framing of exactly those types as where "judgment crosses
        # the boundary." Takes priority over the shared-sender bypass
        # below too, and over the ordinary owner-set comparison -- see the
        # class docstring. Deliberately does not touch `other_infos`'
        # "owners" sets at all: a shared agent's set is a roster, not the
        # point here.
        # Explicit `is True` (Argus round 2, TECH-5786 PR follow-up), not
        # bare truthiness: the current DB-backed OwnershipClient always
        # returns a real bool, but a future malformed or HTTP-backed
        # response with `None`/`0`/a missing key must not silently be
        # treated as "not shared" for a check this security-relevant.
        if any(info.get("is_shared") is True for info in other_infos):
            return RiskVerdict(
                high_risk=True,
                reason="boundary_crossing",
                detail={"reason": "shared_recipient"},
            )

        if ctx.message_type not in BARRIER_SENSITIVE_TYPES:
            return RiskVerdict(high_risk=False, reason=None, detail=None)

        try:
            sender_info = await ctx.ownership_client.get_agent_owners(ctx.sender_agent_id)
        except Exception as exc:
            raise RiskScoringInfraError("ownership_unverified") from exc

        if sender_info.get("is_shared") is True:
            return RiskVerdict(high_risk=False, reason=None, detail={"bypass": "shared_sender"})
        sender_owners = frozenset(sender_info.get("owners") or [])
        if not sender_owners:
            raise RiskScoringInfraError("empty_owner_set")

        other_owner_sets = [frozenset(info.get("owners") or []) for info in other_infos]
        if any(not owners for owners in other_owner_sets):
            raise RiskScoringInfraError("empty_owner_set")

        other_owners = frozenset().union(*other_owner_sets) if other_owner_sets else frozenset()
        if other_owners <= sender_owners:
            return RiskVerdict(high_risk=False, reason=None, detail=None)
        return RiskVerdict(high_risk=True, reason="boundary_crossing", detail=None)


RISK_SCORERS: dict[str, Callable[[], RiskScorer]] = {
    DEFAULT_RISK_SCORER: BoundaryCrossingScorer,
}


def resolve_plugin_name(env_var: str, registry: dict[str, Callable[[], Any]], name: str) -> Any:
    """Resolve a single plugin ``name`` to a constructed instance.

    ``name`` is looked up in ``registry`` by name; if it contains a ``:`` it
    is instead treated as an import path (``"pkg.module:factory"``),
    resolved via ``importlib`` and called with no arguments. Raises
    ``RuntimeError`` for an unknown name or a failed import — never returns
    a partially-broken plugin. ``env_var`` is only used to make the error
    message identify which knob was misconfigured.

    Factored out of ``resolve_plugin`` so other call sites needing the same
    registry-name-or-import-path resolution (e.g. ``auth.py``'s
    ``AGENT_TOKEN_VERIFIERS``, which resolves a comma-separated LIST of
    names rather than a single env-var value) share this implementation
    instead of duplicating it.

    ``name`` is expected to be operator-controlled deployment configuration
    (an environment variable's value) at every current call site, never
    request input or a database row -- this function itself does not
    enforce that, it trusts its callers, so a hypothetical future caller
    passing anything else would need its own justification for why that's
    still safe (see DESIGN.md's "Trust model for `pkg.module:factory` import
    paths").
    """
    if ":" in name:
        module_path, _, attr = name.partition(":")
        try:
            module = importlib.import_module(module_path)
            factory = getattr(module, attr)
        except Exception as exc:
            raise RuntimeError(f"{env_var}: failed to import plugin {name!r}: {exc}") from exc
    else:
        factory = registry.get(name)
        if factory is None:
            raise RuntimeError(f"{env_var}: unknown plugin {name!r} (known: {sorted(registry)})")
    return factory()


def resolve_plugin(env_var: str, registry: dict[str, Callable[[], Any]], default: str) -> Any:
    """Resolve ``env_var`` (defaulting to ``default``) to a constructed
    plugin instance.

    See ``resolve_plugin_name`` for the actual name-to-instance resolution
    rule (registry lookup or ``pkg.module:factory`` import path). An env
    var set to the empty string is NOT treated as absent -- it resolves as
    an unknown plugin name (same as a typo), which crashes/errors exactly
    like it always has. Two of this module's seams
    (``APPROVAL_NOTIFIER``/``ACTIVE_CHECKER``) have deliberately fail-open
    defaults and rely on that crash as a safety net for an operator who
    left an env var blank by accident (Argus review round-4 B1) --
    treating an empty string as absent here would silently and uniformly
    replace that crash with a fail-open default for every seam this
    function resolves, not just the one (``PROPOSAL_JUDGE``) that
    actually wants it; see ``get_proposal_judge`` for that seam's own,
    narrowly-scoped empty-string tolerance instead.
    """
    name = os.environ.get(env_var, default)
    return resolve_plugin_name(env_var, registry, name)


_risk_scorer: RiskScorer | None = None


def get_risk_scorer() -> RiskScorer:
    """Return the process-wide configured ``RiskScorer``, resolving it on
    first use (mirrors ``db.get_engine``'s lazy-singleton pattern). A
    resolution failure is not cached — the next call retries against the
    same (still-broken) configuration, exactly as ``get_engine`` does for a
    bad ``DATABASE_URL``."""
    global _risk_scorer
    if _risk_scorer is None:
        _risk_scorer = resolve_plugin(RISK_SCORER_ENV_VAR, RISK_SCORERS, DEFAULT_RISK_SCORER)
    return _risk_scorer


def _plugin_display_name(instance: Any, registry: dict[str, Callable[[], Any]]) -> str:
    """Recover a human/audit-readable name for a resolved plugin instance.

    Reverse-looks-up ``instance``'s class against ``registry`` (the common
    case: resolved by registry name) so ``approval_holds.risk_scorer`` /
    ``.auto_approver`` record the SAME string the ``RISK_SCORER``/
    ``AUTO_APPROVER`` env var was set to, per the plan doc's data-model
    section. Falls back to a synthesized ``module:qualname`` import-path-
    shaped string for anything not found in the registry (an
    import-path-configured plugin, or a test-injected fake) — not
    necessarily byte-identical to a caller's configured import path, but
    equally recoverable/auditable.
    """
    cls = type(instance)
    for name, factory in registry.items():
        if factory is cls:
            return name
    return f"{cls.__module__}:{cls.__qualname__}"


def risk_scorer_name(scorer: RiskScorer) -> str:
    """Audit-readable name for a resolved ``RiskScorer`` instance."""
    return _plugin_display_name(scorer, RISK_SCORERS)


def auto_approver_name(approver: AutoApprover) -> str:
    """Audit-readable name for a resolved ``AutoApprover`` instance."""
    return _plugin_display_name(approver, AUTO_APPROVERS)


def notifier_name(notifier: ApprovalNotifier) -> str:
    """Audit-readable name for a resolved ``ApprovalNotifier`` instance."""
    return _plugin_display_name(notifier, APPROVAL_NOTIFIERS)


def validate_configuration() -> None:
    """Fail fast at process start if any of the six seams resolved by this
    module don't resolve, five of which crash at boot on misconfiguration
    (see below for the sixth's, ``PROPOSAL_JUDGE``'s, exception).
    ``OWNERSHIP_CLIENT`` is the sixth board-wide seam (the only one living
    in ``service.py``) and is validated separately, by
    ``service.validate_ownership_client_configuration()``; ``PROPOSAL_JUDGE``
    is the seventh board-wide seam (added by TECH-5872/TECH-5877).

    Called from ``main._cli()`` beside the existing ``db.database_url()``
    fail-fast call — an unknown registry name, a bad import path, or (for
    ``APPROVAL_NOTIFIER=webhook``) a missing webhook env var must crash at
    boot, not lazily on the first high-risk message.

    Unlike every other seam here, an unset (or empty-string) ``PROPOSAL_JUDGE``
    is not itself a misconfiguration worth crashing over -- ``escalate_all_proposals``
    is a safe, inert default for a bare/OSS deployment (see that class's own
    docstring) -- but silently falling back to it is exactly the kind of
    "silently inert" failure mode this repo's own docs already criticize
    other unset-by-default knobs for. Emit a startup WARNING instead, so an
    operator who meant to configure a real judge finds out at boot, not
    after every proposal quietly stops auto-applying. The empty-string
    case matters in practice: a deployment's env-var passthrough (e.g.
    ``docker-compose.yml``'s ``PROPOSAL_JUDGE: ${PROPOSAL_JUDGE:-}``) sets
    this var to an empty string, not absent, whenever the operator hasn't
    configured a real judge on the host -- see ``get_proposal_judge``'s
    own empty-string handling, which this check's ``not os.environ.get(...)``
    already matches (``not ""`` is ``True``, same as ``not None``).
    """
    get_risk_scorer()
    get_auto_approver()
    get_approval_notifier()
    get_active_checker()
    get_directory_provider()
    get_docs_verifier()
    proposal_judge_env = os.environ.get(PROPOSAL_JUDGE_ENV_VAR)
    if not proposal_judge_env:
        logger.warning(
            "%s is not set (or is set to an empty string); falling back to %r, "
            "which never auto-approves or applies any proposal",
            PROPOSAL_JUDGE_ENV_VAR,
            DEFAULT_PROPOSAL_JUDGE,
        )
    judge = get_proposal_judge()
    from proposal_apply_http_client import (
        HttpApplyProposalJudge,
        validate_proposal_apply_configuration,
    )

    if isinstance(judge, HttpApplyProposalJudge):
        validate_proposal_apply_configuration()


# --- Seam 2: the auto-approver (TECH-5389 PR2) -------------------------------

AUTO_APPROVER_ENV_VAR = "AUTO_APPROVER"
DEFAULT_AUTO_APPROVER = "escalate_all"


class AutoDecision(NamedTuple):
    """An auto-approver's decision for one hold.

    ``cleared=True`` means "post now, no human needed"; ``detail`` carries
    audit-only extras (mirrors ``RiskVerdict.detail``).
    """

    cleared: bool
    detail: dict[str, Any] | None


class ParticipantInfo(NamedTuple):
    """One other conversation participant, as seen by a ``HoldContext``.

    Same FIELD NAMES as ``service.get_hold_conversation_participants``'s
    HTTP response entries (``agent_id``/``display_name``/``role``/
    ``status``), kept here as a typed value rather than a dict since this
    travels in-process through the ``AutoApprover`` seam, not over HTTP --
    but NOT the same membership: that HTTP endpoint returns every
    active/invited participant including the sender/inviter, while this
    always EXCLUDES the sender/inviter (see ``HoldContext.participants``'s
    own docstring). Also note ``agent_id`` is a ``uuid.UUID`` here vs a
    ``str`` in the HTTP response, and that response has no ``sub`` field
    at all (``sub`` added here, TECH-5755, same reasoning as
    ``HoldContext.sender_sub``: an ``AutoApprover`` that needs to map a
    participant to an external system's own identity for that agent --
    e.g. confirming a message recipient is a specific Arc site's
    orchestrator bot -- has no DB session of its own to resolve
    ``agent_id`` -> ``sub`` another way).
    """

    agent_id: uuid.UUID
    display_name: str
    role: str
    status: str
    sub: str


class TaskReplyFact(NamedTuple):
    """Structural fact: the held message answers a ``task_assign`` the
    conversation's creator delivered. States no trust; the approver judges."""

    assigner_agent_id: uuid.UUID
    task_assign_seq: int


class HoldContext(NamedTuple):
    """Everything an ``AutoApprover`` needs to review one hold.

    Unlike ``MessageRiskContext``, this DOES carry the payload — per the
    plan doc, the risk flag stays light and the expensive judgment belongs
    here.

    ``participants`` (TECH-5754) is the OTHER active/invited conversation
    participants (never includes ``sender_agent_id``/the inviter) — who
    this hold's message is actually addressed to, or who is already in the
    conversation being invited into. Additive: existing ``AutoApprover``
    implementations (``EscalateAllAutoApprover``) ignore it. Sorted by
    ``Agent.sub`` in codepoint order, consistently across every producer
    path (``service.py``'s SQL sites pin ``COLLATE "C"`` specifically so
    they can't drift from the ``start_conversation`` path's plain Python
    sort under a non-C Postgres locale) — an ``AutoApprover`` that builds a
    prompt from this list should preserve that order rather than
    re-sorting, for stable/cacheable prompts across repeated holds.

    ``sender_sub`` (TECH-5755) is the sender's own ``Agent.sub`` — the
    agent-jwt subject this agent registered with, board-wide-unique. For a
    real RH-internal bot this is the same string as its Arc ``bot_id``
    (``RHAgentVerifier`` normalizes an rh-auth service token's ``sub``
    straight through as the board identity at registration — see
    ``rh_comms_plugins.auth``, ``agent-comms-approvals``), which is what
    lets an ``AutoApprover`` map a hold back to an Arc site without a DB
    session of its own (this Protocol's only input is this NamedTuple).
    Additive, same as ``participants``: existing implementations ignore
    it. Threaded straight through from the already-loaded sender ``Agent``
    row at all three producer paths (``initiator``/``sender``/``inviter``
    in ``service.py`` — no extra query needed, same reasoning as
    ``participants``'s own docstring above).
    """

    hold_id: uuid.UUID
    conversation_id: uuid.UUID
    conversation_type: str
    sender_agent_id: uuid.UUID
    owner_sub: str
    message_type: str
    schema_version: int
    payload: dict[str, Any]
    risk_reason: str
    participants: list[ParticipantInfo]
    sender_sub: str
    task_reply: TaskReplyFact | None = None


class AutoApprover(Protocol):
    async def review(self, ctx: HoldContext) -> AutoDecision:
        """Return a decision for this hold. Never raise for an ordinary
        "not clearing this" outcome — that is ``AutoDecision(cleared=False, ...)``."""
        ...


class EscalateAllAutoApprover:
    """``escalate_all`` — v1 auto-approver: always escalates to a human.

    Returns ``cleared=False`` unconditionally, but is invoked inline, for
    real, on every high-risk post (``service.post_message`` /
    ``service.start_conversation``) — not dead code. See the plan doc's
    "sync-now/async-later accommodation" (§3) for why the hold-status
    vocabulary already contains ``pending_auto`` even though v1 never
    observes a committed row in that state.
    """

    async def review(self, ctx: HoldContext) -> AutoDecision:
        return AutoDecision(cleared=False, detail=None)


AUTO_APPROVERS: dict[str, Callable[[], AutoApprover]] = {
    DEFAULT_AUTO_APPROVER: EscalateAllAutoApprover,
}

_auto_approver: AutoApprover | None = None


def get_auto_approver() -> AutoApprover:
    """Return the process-wide configured ``AutoApprover`` (lazy singleton,
    mirrors ``get_risk_scorer``)."""
    global _auto_approver
    if _auto_approver is None:
        _auto_approver = resolve_plugin(
            AUTO_APPROVER_ENV_VAR, AUTO_APPROVERS, DEFAULT_AUTO_APPROVER
        )
    return _auto_approver


# --- Seam 3: the approval-request notifier (TECH-5389 PR2) ------------------

APPROVAL_NOTIFIER_ENV_VAR = "APPROVAL_NOTIFIER"
DEFAULT_APPROVAL_NOTIFIER = "log_only"
APPROVAL_WEBHOOK_URL_ENV_VAR = "APPROVAL_WEBHOOK_URL"
APPROVAL_WEBHOOK_SECRET_ENV_VAR = "APPROVAL_WEBHOOK_SECRET"
APPROVAL_WEBHOOK_SIGNATURE_HEADER = "X-Approval-Signature"
_WEBHOOK_TIMEOUT_SECONDS = 5.0


@dataclass(frozen=True)
class ApprovalNotification:
    """Pointer-not-content payload handed to ``ApprovalNotifier.notify_escalated``.

    Deliberately excludes the held message's payload/text — this is the
    one place approval data leaves the service's trust boundary (per the
    plan doc §4). Everything a human needs to ROUTE and RENDER a link to
    the real approval surface (``GET /approvals/pending`` /
    ``comms_get_hold_status``) is here; the actual content is fetched
    through that authenticated, owner-matched surface instead.
    """

    hold_id: str
    conversation_id: str
    conversation_type: str
    sender_agent_id: str
    sender_display_name: str
    owner_sub: str
    owner_email: str
    message_type: str
    risk_reason: str
    expires_at: str
    created_at: str


class ApprovalNotifier(Protocol):
    async def notify_escalated(self, notification: ApprovalNotification) -> None:
        """Best-effort notification that a hold entered ``pending_human``.

        Callers (``service._fire_notifier``) invoke this post-commit and
        treat any exception as non-fatal — see that function's docstring
        for the exact failure semantics (log + ``approval.notify_failed``
        audit row, never a rollback, never a failed tool response)."""
        ...


class LogOnlyNotifier:
    """``log_only`` — the default. Zero required config, no accidental
    egress to a half-configured URL: safe in a bare deployment."""

    async def notify_escalated(self, notification: ApprovalNotification) -> None:
        # Omit owner_email (PII) from the log record -- the log-only path has
        # no authenticated audience the way the webhook path's HTTPS
        # destination does, so it shouldn't carry the same PII by default.
        fields = asdict(notification)
        del fields["owner_email"]
        _notify_log.info("approval_escalated", **fields)


class WebhookNotifier:
    """``webhook`` — ``POST``s the notification JSON to
    ``APPROVAL_WEBHOOK_URL``, HMAC-SHA256-signed (keyed by
    ``APPROVAL_WEBHOOK_SECRET``) via the ``X-Approval-Signature`` header.

    Both env vars are required when this notifier is selected, validated
    at construction time (i.e. by ``validate_configuration`` at startup,
    the same fail-fast pass every other plugin misconfiguration goes
    through) rather than lazily on the first escalation. No retries in v1
    (ratified — see the plan doc §17).
    """

    def __init__(self) -> None:
        url = os.environ.get(APPROVAL_WEBHOOK_URL_ENV_VAR)
        secret = os.environ.get(APPROVAL_WEBHOOK_SECRET_ENV_VAR)
        if not url or not secret:
            raise RuntimeError(
                f"{APPROVAL_NOTIFIER_ENV_VAR}=webhook requires both "
                f"{APPROVAL_WEBHOOK_URL_ENV_VAR} and {APPROVAL_WEBHOOK_SECRET_ENV_VAR} "
                "to be set"
            )
        if not url.startswith("https://"):
            # Argus round-1 BLOCKING catch: the notification payload
            # carries owner_email/owner_sub (PII). Plain http:// leaks it
            # in cleartext; an unscheme-restricted URL is also an SSRF
            # vector (e.g. a cloud metadata address). Fail fast at
            # construction, same fail-closed posture as the missing-env
            # check above.
            raise RuntimeError(
                f"{APPROVAL_WEBHOOK_URL_ENV_VAR} must be an https:// URL, got {url!r}"
            )
        self._url = url
        self._secret = secret.encode("utf-8")

    async def notify_escalated(self, notification: ApprovalNotification) -> None:
        body = json.dumps(asdict(notification)).encode("utf-8")
        signature = hmac.new(self._secret, body, hashlib.sha256).hexdigest()
        # Pinned explicitly even though it matches httpx's own current
        # default (False) -- an SSRF-via-redirect vector if a future httpx
        # release ever flips that default. Do not change without
        # re-reading the class docstring's SSRF note above.
        async with httpx.AsyncClient(
            timeout=_WEBHOOK_TIMEOUT_SECONDS, follow_redirects=False
        ) as client:
            response = await client.post(
                self._url,
                content=body,
                headers={
                    "Content-Type": "application/json",
                    APPROVAL_WEBHOOK_SIGNATURE_HEADER: signature,
                },
            )
            response.raise_for_status()


APPROVAL_NOTIFIERS: dict[str, Callable[[], ApprovalNotifier]] = {
    DEFAULT_APPROVAL_NOTIFIER: LogOnlyNotifier,
    "webhook": WebhookNotifier,
}

_approval_notifier: ApprovalNotifier | None = None


def get_approval_notifier() -> ApprovalNotifier:
    """Return the process-wide configured ``ApprovalNotifier`` (lazy
    singleton, mirrors ``get_risk_scorer``)."""
    global _approval_notifier
    if _approval_notifier is None:
        _approval_notifier = resolve_plugin(
            APPROVAL_NOTIFIER_ENV_VAR, APPROVAL_NOTIFIERS, DEFAULT_APPROVAL_NOTIFIER
        )
    return _approval_notifier


# --- Seam 4 of this module (fifth board-wide seam; OWNERSHIP_CLIENT lives in
# service.py) -- the active checker (TECH-5703) ------------------------------
#
# Answers "is this board agent's owning registry still active?" for
# comms_list_agents/comms_lookup_agent_by_email filtering and for refusing
# new start_conversation/invite targets. Stateless, same shape as
# RiskScorer/AutoApprover/ApprovalNotifier above (not session-scoped like
# OwnershipClient) -- a real implementation talks to an external registry
# over HTTP and caches results in-process across requests, so it must
# outlive any single request's AsyncSession, exactly like WebhookNotifier
# above does for its own HTTP calls.
#
# The default, `always_active`, exactly preserves this board's behavior
# before this seam existed: no filtering, no invite refusal, until a
# deployment configures a real one via ACTIVE_CHECKER. This board has no
# registry of its own to consult by default -- a real, registry-backed
# implementation is expected to be supplied by whichever consumer deploys
# this board alongside an actual agent-ownership registry, via the same
# `pkg.module:factory` import-path mechanism AGENT_TOKEN_VERIFIERS/
# OWNERSHIP_CLIENT already use. Design note (TECH-5703 ticket): such an
# implementation should reuse whatever TTL/stale-serve cache its registry
# lookup already needs for auth-time resolution, not stand up a second,
# differently-tuned cache for this seam's slightly different question
# ("active or not" vs. "who owns this").

ACTIVE_CHECKER_ENV_VAR = "ACTIVE_CHECKER"
DEFAULT_ACTIVE_CHECKER = "always_active"


class ActiveChecker(Protocol):
    async def is_active(self, sub: str) -> bool:
        """True if ``sub`` is active, or unknown to whatever this checker
        consults (fail-open -- matches this board's own behavior before
        this seam existed, and matches an OAuth-registered/registry-less
        sub having no registry entry at all to report inactive). False
        ONLY for a sub this checker's backing registry has affirmatively
        reported inactive/retired. Must never raise for "don't know" --
        that case returns True, same as "no checker configured" does; a
        registry-availability failure should fail OPEN here (worst case: a
        retired agent stays briefly visible/reachable), not closed (which
        would make a registry outage silently hide or block healthy
        agents board-wide). ``service._is_active_safe`` enforces the
        fail-open contract at the call site too (catches, logs, returns
        True) as a backstop for an implementation that raises anyway --
        implementors should still treat "never raise" as the real contract,
        not rely on that backstop. ``comms_list_agents`` calls this
        concurrently across an entire page via ``asyncio.gather`` (up to
        ``limit``, capped at 200, calls in flight at once) -- a
        registry-backed implementation must be safe under that burst width
        (e.g. connection-pool-bounded), not written assuming one call at a
        time."""
        ...


class AlwaysActiveChecker:
    """``always_active`` -- the default. Every sub is active."""

    async def is_active(self, sub: str) -> bool:
        return True


ACTIVE_CHECKERS: dict[str, Callable[[], ActiveChecker]] = {
    DEFAULT_ACTIVE_CHECKER: AlwaysActiveChecker,
}

_active_checker: ActiveChecker | None = None


def get_active_checker() -> ActiveChecker:
    """Return the process-wide configured ``ActiveChecker`` (lazy
    singleton, mirrors ``get_risk_scorer``)."""
    global _active_checker
    if _active_checker is None:
        _active_checker = resolve_plugin(
            ACTIVE_CHECKER_ENV_VAR, ACTIVE_CHECKERS, DEFAULT_ACTIVE_CHECKER
        )
    return _active_checker


# --- Directory provider seam: backs comms_get_agent_profile /
# comms_search_agents / comms_lookup_agent. Default ``board`` answers from
# the board's own agents table (directory.BoardDirectoryProvider).

DIRECTORY_PROVIDER_ENV_VAR = "DIRECTORY_PROVIDER"
DEFAULT_DIRECTORY_PROVIDER = "board"


def _board_directory_provider() -> DirectoryProvider:
    # Lazy: directory.py imports service.py, which imports this module.
    from directory import board_provider_factory

    return board_provider_factory()


DIRECTORY_PROVIDERS: dict[str, Callable[[], DirectoryProvider]] = {
    DEFAULT_DIRECTORY_PROVIDER: _board_directory_provider,
}

_directory_provider: DirectoryProvider | None = None


def get_directory_provider() -> DirectoryProvider:
    """Return the process-wide configured ``DirectoryProvider`` (lazy
    singleton, mirrors ``get_active_checker``)."""
    global _directory_provider
    if _directory_provider is None:
        _directory_provider = resolve_plugin(
            DIRECTORY_PROVIDER_ENV_VAR, DIRECTORY_PROVIDERS, DEFAULT_DIRECTORY_PROVIDER
        )
    return _directory_provider


# --- Seam 5 of this module (sixth board-wide seam) -- the docs verifier
# (TECH-5998) ------------------------------------------------------------
#
# ``docs`` messages (schemas.DocsV1) carry a sender-authored summary plus a
# citation of the source document it was drawn from -- never the source
# document's own content. Two questions have to be answered before such a
# message is safe to treat like any other message type:
#
#   1. Is the summary actually grounded in the cited document (not
#      fabricated/hallucinated), and free of anything beyond what the
#      citation supports (no leaked, uncited content riding along)?
#   2. Is the RECEIVING party even allowed to have this information at
#      all (an ownership-boundary question, unrelated to whether the
#      summary is true)?
#
# This seam answers ONLY (1), and runs BEFORE (2) -- ``service.post_message``
# calls ``get_docs_verifier()`` immediately after payload validation, ahead
# of ``RiskScorer``/``_check_boundary_crossing`` entirely (see
# ``service._verify_docs_message``). A ``docs`` message that fails
# verification is rejected outright with a caller-visible reason (mirrors
# ``_deny_bad_schema``'s posture: this is a content-correctness problem the
# sender can fix by re-summarizing, not an access-control decision needing
# this board's uniform, deliberately-vague ``AccessDeniedError``). Only a
# message that PASSES this stage proceeds to the ordinary structural
# pipeline, where ``docs``'s ``BARRIER_SENSITIVE_TYPES`` membership (above)
# still applies -- passing verification here says nothing about whether a
# given recipient is allowed to receive it.
#
# This could not be folded into the existing ``RiskScorer`` seam:
# ``MessageRiskContext`` deliberately carries no payload ("the v1 rule is
# type/topology-based, not content-based" -- see that NamedTuple's
# docstring), and a real implementation of this judgment needs it (the
# summary text and its citation) plus the ability to fetch the cited
# source document, which this repo has no client for at all -- the same
# "code owns the vocabulary, deploy-side owns the judgment" split already
# used for ``instruction_share``'s canonical-hash/link-allowlist checks
# (see ``INSTRUCTION_REGISTRY_PATH``'s comment above and
# ``InstructionShareV1``'s docstring): a real ``DocsVerifier`` -- with
# whatever credential lets it read a document from ANY account, not just
# one bot's own site (unlike TECH-5979's per-bot-scoped ``arcana_query``
# tool) -- is expected to be supplied by whichever consumer deploys this
# board, via the same ``pkg.module:factory`` import-path mechanism
# ``AutoApprover``/``ActiveChecker`` already use, most likely alongside
# ``agent-comms-approvals``'s existing ``rh_comms_plugins`` package (where
# the instruction-share checks and the boundary-crossing scorer's own real
# deployment-side judgment already live). This repo does not attempt that
# implementation, and its own default fails CLOSED (below) rather than
# silently permitting every ``docs`` message once nothing is configured --
# unlike ``ActiveChecker``'s fail-open default (which preserves this
# board's PRE-EXISTING behavior from before that seam existed), there is
# no prior "docs messages just worked" behavior for this seam's default to
# preserve; the safe default is refusing all of them until a real verifier
# is wired up.

DOCS_VERIFIER_ENV_VAR = "DOCS_VERIFIER"
DEFAULT_DOCS_VERIFIER = "reject_all"


class DocsVerificationResult(NamedTuple):
    """A docs verifier's decision for one ``docs`` message.

    ``verified=True`` means the summary is grounded in its cited
    document(s) and clean of unintended content -- safe to proceed to the
    ordinary structural approval pipeline. ``detail`` carries audit-only
    extras (mirrors ``RiskVerdict.detail``/``AutoDecision.detail``) and is
    never shown to the sender; ``reason`` (e.g. ``"not_grounded"``,
    ``"contains_uncited_content"``, ``"no_verifier_configured"``) IS shown
    to the sender (unlike ``RiskVerdict.reason``) -- this is a
    correctness problem the sender can act on, not an access decision this
    board deliberately keeps opaque.

    ``reason`` MUST be a short, generic code or phrase (roughly 200
    characters or fewer) drawn from a small, implementation-defined
    vocabulary -- NEVER a substring, paraphrase, or excerpt of the cited
    source document's own content. A real verifier holds a privileged
    credential to read documents the sender itself cannot see (documents
    on a DIFFERENT account than the one the sender is scoped to, per
    TECH-5979's `arcana_query` contrast); a ``reason`` like ``"summary
    says X but source actually says Y"`` would leak that other account's
    confidential content straight back to the sender through the one
    channel this stage deliberately keeps sender-visible. Prefer a fixed
    enum-like value over any dynamically-constructed string.
    """

    verified: bool
    reason: str | None
    detail: dict[str, Any] | None


class DocsVerificationInfraError(Exception):
    """Raised by a ``DocsVerifier.verify()`` on any infrastructure failure
    -- e.g. the cited document's source system is unreachable, or the
    citation references an account/document that genuinely cannot be
    resolved. Mirrors ``RiskScoringInfraError``'s contract exactly: the
    caller (``service._verify_docs_message``) must map every instance to a
    hard, fail-closed denial, never a silent post -- an implementation
    returns a ``DocsVerificationResult`` only when verification itself
    (successfully) ran to completion, whether or not it passed.

    ``cause`` is an enum-coded string for the caller's audit detail, same
    convention as ``RiskScoringInfraError.cause``.
    """

    def __init__(self, cause: str) -> None:
        self.cause = cause
        super().__init__(cause)


class DocsVerificationContext(NamedTuple):
    """Everything a ``DocsVerifier`` needs to verify one ``docs`` message.

    Unlike ``MessageRiskContext`` (no payload in v1), this DOES carry the
    payload -- same rationale as ``HoldContext``'s own "unlike
    MessageRiskContext, this DOES carry the payload" docstring note: there
    is no correctness judgment to make here without the summary text and
    its citation. ``payload`` is the already schema-validated, normalized
    ``DocsV1`` dump (``schemas.validate_payload``'s return value) -- a
    real implementation can trust its SHAPE (bounded ``summary``, 1-5
    ``citations`` each with ``account_id``/``document_id``/``filename``)
    without re-validating it.

    Trusting the shape is not the same as trusting the CONTENT:
    ``payload["summary"]`` is sender-authored free text (schema-bounded to
    5000 characters, nothing more) that any real verifier will almost
    certainly embed in an LLM grounding-check prompt. Treat it as
    untrusted, potentially adversarial input in that prompt -- use role
    delimiters or an equivalent boundary marker, the same discipline
    already required of any user-supplied text reaching a model.

    Runs BEFORE a conversation row is necessarily loaded in the
    ``start_conversation`` path, so ``conversation_id`` is ``None`` there
    (mirrors ``MessageRiskContext.conversation_id``'s identical
    nullability and identical reason).
    """

    sender_agent_id: uuid.UUID
    sender_sub: str
    conversation_id: uuid.UUID | None
    payload: dict[str, Any]


class DocsVerifier(Protocol):
    async def verify(self, ctx: DocsVerificationContext) -> DocsVerificationResult:
        """Return a verdict, or raise ``DocsVerificationInfraError`` on any
        infrastructure failure. Never raise for a genuine failed-
        verification finding -- that is a normal
        ``DocsVerificationResult(verified=False, ...)``."""
        ...


class RejectAllDocsVerifier:
    """``reject_all`` -- the default. Every ``docs`` message fails
    verification, unconditionally.

    Deliberately NOT an ``EscalateAllAutoApprover``-style "hold for a
    human" default: there is no existing human-review UI in this repo (or
    known to it) that could show a reviewer the cited source document
    side-by-side with the summary to make this specific judgment, the way
    the existing high-risk-hold flow lets a human eyeball a plain ``note``.
    Refusing outright, with a clear ``reason``, is more honest than
    accepting a message into a queue no human-facing tool can actually
    adjudicate.
    """

    async def verify(self, ctx: DocsVerificationContext) -> DocsVerificationResult:
        return DocsVerificationResult(
            verified=False,
            reason="no_verifier_configured",
            detail=None,
        )


DOCS_VERIFIERS: dict[str, Callable[[], DocsVerifier]] = {
    DEFAULT_DOCS_VERIFIER: RejectAllDocsVerifier,
}

_docs_verifier: DocsVerifier | None = None


def get_docs_verifier() -> DocsVerifier:
    """Return the process-wide configured ``DocsVerifier`` (lazy
    singleton, mirrors ``get_risk_scorer``)."""
    global _docs_verifier
    if _docs_verifier is None:
        _docs_verifier = resolve_plugin(
            DOCS_VERIFIER_ENV_VAR, DOCS_VERIFIERS, DEFAULT_DOCS_VERIFIER
        )
    return _docs_verifier


def docs_verifier_name(verifier: DocsVerifier) -> str:
    """Audit-readable name for a resolved ``DocsVerifier`` instance --
    mirrors ``risk_scorer_name``/``auto_approver_name``/``notifier_name``."""
    return _plugin_display_name(verifier, DOCS_VERIFIERS)


# --- Seam 6 of this module (seventh board-wide seam) -- the proposal judge
# (TECH-5877/proposal-judge-arch migration) --------------------------------
#
# Answers all four questions in the ``proposal_holds`` pipeline (DESIGN.md's
# "proposal submission pipeline" section) that require RH-specific policy or
# an RH-external write: whether a submitted ``(kind, action)`` is admissible
# and how urgent it is (``classify``), what the target's current state digest
# is for staleness comparison (``fingerprint``), whether it should auto-apply
# or wait for a human (``judge``), and how to actually perform the write
# (``apply``). One seam, not two, because the auto-approval judgment and the
# write it triggers are deliberately coupled -- see the migration plan's
# rationale for why a judge/applier precondition mismatch is exactly the bug
# class this avoids.
#
# ``classify``/``fingerprint``/``judge``/``apply`` are called from
# different, carefully-ordered points in ``service.create_proposal``/
# ``service.decide_proposal``/``service._apply_or_finalize_proposal_hold`` --
# see those functions' own docstrings for the exact ordering contract (e.g.
# ``classify`` runs before the per-bot rate-limit attempt marker is
# committed, so a bad ``kind`` doesn't burn a slot). Every board call site
# wraps each of these four calls defensively: an implementation is
# contractually expected to never raise except where its own docstring
# says otherwise (``classify``'s ``ValueError``), but this board cannot
# trust a duck-typed plugin to honor that, so a raise -- or a
# contract-violating return value, like a ``priority`` outside
# ``models.PROPOSAL_HOLD_LEVELS`` or an unrecognized ``fingerprint().status``
# -- is always treated as a safe fail-closed outcome (a 422 for
# ``classify``, ``FINGERPRINT_UNAVAILABLE`` for ``fingerprint``, ``pending``
# for ``judge``, ``apply_failed`` for ``apply``) rather than propagating as
# an unhandled 500.
#
# Like every other seam in this module, this repo does not attempt an org-
# specific implementation: the default, ``escalate_all_proposals``, accepts
# any ``kind`` at ``low`` priority, never fingerprints a real target, never
# auto-approves, and never writes anywhere -- see
# ``EscalateAllProposalJudge``'s own docstring for why this is NOT a
# ``RejectAllDocsVerifier``-style submit-time rejection.

PROPOSAL_JUDGE_ENV_VAR = "PROPOSAL_JUDGE"
DEFAULT_PROPOSAL_JUDGE = "escalate_all_proposals"

PROPOSAL_APPLY_URL_ENV_VAR = "PROPOSAL_APPLY_URL"
PROPOSAL_APPLY_TOKEN_ENV_VAR = "PROPOSAL_APPLY_TOKEN"
PROPOSAL_APPLY_TLS_SNI_HOST_ENV_VAR = "PROPOSAL_APPLY_TLS_SNI_HOST"
PROPOSAL_APPLY_TIMEOUT_SECONDS_ENV_VAR = "PROPOSAL_APPLY_TIMEOUT_SECONDS"
PROPOSAL_APPLY_MAX_ATTEMPTS_ENV_VAR = "PROPOSAL_APPLY_MAX_ATTEMPTS"
PROPOSAL_APPLY_RETRY_BACKOFF_SECONDS_ENV_VAR = "PROPOSAL_APPLY_RETRY_BACKOFF_SECONDS"
PROPOSAL_APPLY_RETRY_BUDGET_SECONDS_ENV_VAR = "PROPOSAL_APPLY_RETRY_BUDGET_SECONDS"

# Discriminator values for ProposalFingerprint.status.
FINGERPRINT_DIGEST = "digest"
FINGERPRINT_NO_TARGET = "no_target"
FINGERPRINT_UNAVAILABLE = "unavailable"


class ProposalContext(NamedTuple):
    """Everything a ProposalJudge needs for one proposal, at any stage.

    ``hold_id`` is None at submit-time ``classify``/``fingerprint`` (the row
    is not inserted yet) and set for ``judge``/``apply``. ``target_id``/
    ``action_type`` are already extracted by the board
    (``service._extract_proposal_target``) -- those two fields are the ONE
    structural requirement the board imposes on an otherwise free-form
    ``action`` payload, because dedup and the DB-level partial unique index
    key on them. Everything else in ``action`` is opaque to the board.
    """

    kind: str
    action: dict[str, Any]
    target_id: str
    action_type: str
    rationale: str
    proposed_by_bot_id: str
    owner_sub: str
    hold_id: uuid.UUID | None
    # TECH-7665: the board sub of ANOTHER agent whose brain this proposal
    # writes to (cross-brain), else ``None`` (the proposer's own brain). The
    # board only ever sets this after it resolved the target and (for the
    # apply stage) after every required human owner approved.
    cross_brain_target_sub: str | None = None


class ProposalClassification(NamedTuple):
    """Submit-time admission + server-derived priority.

    ``priority`` MUST be one of ``models.PROPOSAL_HOLD_LEVELS``; the board
    re-validates (a plugin returning anything else is a contract violation
    that would otherwise hit the ``ck_proposal_holds_priority`` CHECK as a
    500).
    """

    priority: str


class ProposalTargetError(NamedTuple):
    """A submit-time target-unavailability outcome, already caller-safe.

    Authored by the plugin -- which alone knows whether a failure was a
    missing credential, a transport error, or a target-side rejection.
    ``detail`` is returned to the caller verbatim (truncated to 500 chars
    with ``"... [truncated]"`` by the board if exceeded) -- the plugin is
    responsible for it containing no credential names, URLs with query
    params, or upstream error payloads. ``log_detail`` is NEVER returned
    over the API; it lands in the board's WARNING log and audit row only,
    preserving the split between what an operator sees and what a caller
    sees.
    """

    status_code: int  # 403 | 404 | 422 | 500 | 503
    error_code: str  # "invalid_request" | "server_configuration_error" | ...
    detail: str
    log_detail: str | None


class ProposalFingerprint(NamedTuple):
    """Result of fetching the target's current state digest.

    ``status == FINGERPRINT_DIGEST``  -> ``digest`` is a stable string; the
        board stores it at submit time and compares it at apply time.
    ``status == FINGERPRINT_NO_TARGET`` -> there is no pre-existing target to
        fingerprint (e.g. an ``open_ticket``-style action whose ``target_id``
        is a PR URL, not a pre-existing ticket id). The board treats this
        status as "never stale" -- there is no exemption table on the board
        side for this anymore, the plugin simply reports it per-proposal.
    ``status == FINGERPRINT_UNAVAILABLE`` -> ``error`` explains why. At
        submit time the board raises ``exceptions.ProposalTargetUnavailableError``;
        at apply time it resolves the hold to ``apply_failed``.

    Never raises for any of these three -- an implementation raising is
    caught by the board's defensive wrapper and treated as UNAVAILABLE with
    a generic message.
    """

    status: str
    digest: str | None = None
    error: ProposalTargetError | None = None


class ProposalVerdict(NamedTuple):
    """A judge's verdict for one proposal.

    ``approved=True`` means "auto-apply now, no human needed"; ``False``
    means "hold for a human." There is deliberately NO ``rejected`` value: a
    judge never rejects on a bot's behalf. ``decision_note`` is persisted
    to ``proposal_holds.decision_note`` (truncated to ``MAX_DECISION_REASON_LENGTH``
    (2000 chars) with ``"... [truncated]"`` by the board if exceeded) and IS
    visible to the submitting bot, so it must be caller-safe.
    """

    approved: bool
    decision_note: str | None
    # Names the rule that approved. Only a cross-brain proposal looks at it: the board honours an
    # ``approved=True`` for one only when this name is on the operator's
    # ``CROSS_BRAIN_AUTO_APPROVE_RULES`` allowlist (default empty), in place of the required owners'
    # approvals. Anything else stays a human decision.
    rule: str | None = None


class ProposalApplyOutcome(NamedTuple):
    """The result of actually performing the external write.

    ``applied=True`` -> ``status="applied"``, ``applied_at`` stamped,
        ``result`` (when non-``None``) stored on
        ``proposal_holds.apply_result``.
    ``applied=False`` -> ``status="apply_failed"`` (unless ``indeterminate=True``,
        in which case the hold remains at ``status="applying"`` awaiting
        manual reconciliation), ``caller_error`` stored on
        ``proposal_holds.apply_error`` and returned over the API
        (truncated to 500 chars with ``"... [truncated]"`` by the board if
        exceeded). ``log_detail`` goes to the board's WARNING log + audit row
        only, never the API -- same split as ``ProposalTargetError`` above.
    ``indeterminate=True`` -> only meaningful alongside ``applied=False``: the
        external write may or may not have occurred (e.g. transport timeout or
        retry exhaustion). The hold must NOT be transitioned to a terminal
        status; it remains at ``applying`` so create-time dedup blocks
        resubmission, avoiding duplicate external writes.

    Returning ``applied=False`` is a NORMAL, queryable outcome, not an
    error condition. An implementation must not raise for it.
    """

    applied: bool
    result: dict[str, Any] | None
    caller_error: str | None
    log_detail: str | None
    indeterminate: bool = False


# --- Structured "malformed action for a supported kind" signal (TECH-7711) ---
#
# A ``classify()`` implementation reports "this kind is supported, but its
# ``action`` payload is malformed" by raising a ``ValueError`` SUBCLASS that
# carries this duck-typed attribute (no Protocol member, no import of this
# module required -- a plugin repo that does not depend on the board simply
# sets the attribute by name): a tuple of ``(path, code)`` string pairs.
#
# - ``path``: a dotted path of schema-declared field names and numeric list
#   indexes (``content``, ``citations.0.quote``), or ``action`` for the
#   whole payload. Never an attacker-supplied key or an input value. The
#   board re-validates every path (lowercase snake_case segments or 1-4
#   digit indexes, at most 8 segments, 128 characters) and replaces
#   anything else with ``action``.
# - ``code``: one of ``PROPOSAL_ACTION_ERROR_CODES``. The board replaces any
#   other string with ``invalid_value``.
#
# The board NEVER echoes the exception's own text (it may contain
# plugin-internal or caller-supplied detail) -- it rebuilds the caller-facing
# message from the sanitized ``(path, code)`` pairs only. A bare
# ``ValueError`` without this attribute keeps meaning "unsupported kind".
PROPOSAL_ACTION_ERRORS_ATTR = "proposal_action_errors"
PROPOSAL_ACTION_ERROR_CODES: frozenset[str] = frozenset(
    {
        "missing",
        "extra_field",
        "invalid_type",
        "too_short",
        "too_long",
        "out_of_range",
        "invalid_format",
        "invalid_value",
        "not_canonical",
        "digest_mismatch",
        "unsupported",
        # TECH-9214: content a kind refuses outright (e.g. health-system material
        # in a catalog_candidate).
        "prohibited_content",
    }
)

# Optional capability a judge MAY expose (never required by ``ProposalJudge``,
# read defensively with ``getattr``): ``supported_proposal_kinds``, an
# iterable of at most 32 kind strings matching ``[a-z][a-z0-9_]{0,63}``. When
# present and valid the board uses it to tell "unsupported kind" apart from
# "malformed action" for a bare ``ValueError`` and to list the supported
# kinds in the unsupported-kind message. Absent, ``None`` or malformed means
# "unknown" and the board keeps its generic unsupported-kind message.
PROPOSAL_SUPPORTED_KINDS_ATTR = "supported_proposal_kinds"


class ProposalJudge(Protocol):
    """Pluggable proposal judging and applying seam (TECH-5872/TECH-5877).

    The board defensively validates all return values and exceptions at
    the seam boundary:
    - ``classify()``: ``ValueError`` is wrapped into a board-controlled
      message and mapped to 422 -- "unsupported kind" for a bare
      ``ValueError``, "invalid action" (with sanitized field-level reasons)
      for a ``ValueError`` subclass carrying ``proposal_action_errors``
      (see ``PROPOSAL_ACTION_ERRORS_ATTR``).
    - ``fingerprint()``: ``error.detail`` is capped at 500 chars (truncated
      with ``"... [truncated]"``), ``error.error_code`` is capped at 64 chars,
      and ``error.status_code`` MUST be one of ``{403, 404, 422, 500, 503}`` -- any other
      value (e.g. 400, 409, 429, all reasonable-seeming choices) is silently
      replaced with a synthesized 500/``server_configuration_error`` rather
      than reaching the caller, with no signal to the plugin that this happened.
      Map LLM-API or upstream rate-limit errors to `503` (service temporarily
      unavailable), not `429`, to preserve the retryable signal within the
      `{403, 404, 422, 500, 503}` allowlist.
    - ``judge()``: ``decision_note`` is capped at 2000 chars (truncated
      with ``"... [truncated]"``).
    - ``apply()``: ``caller_error`` is capped at 500 chars (truncated
      with ``"... [truncated]"``), and ``result`` must be a JSON-serializable
      dict (or ``None``).

    Security note: ``log_detail``, ``caller_error``, and ``detail`` MUST NOT
    contain raw upstream payloads, credential-shaped strings (e.g. tokens, API
    keys, or passwords), or URL query parameters. The board enforces a
    defense-in-depth content scrub on caller-facing strings before truncation,
    stripping obviously-credential-shaped token patterns and URL query strings,
    but plugin authors must not rely on this as a replacement for plugin-side
    error sanitization discipline.
    """

    def classify(self, kind: str, action: dict[str, Any]) -> ProposalClassification:
        """Admit (or refuse) this ``kind`` and derive its priority.
        Synchronous and side-effect-free by contract -- called before the
        rate-limit attempt marker is committed, so it must not perform I/O.

        Raise a bare ``ValueError`` for an unsupported ``kind``, and ONLY
        for an unsupported ``kind``. The board wraps that exception into a
        board-controlled "unsupported proposal kind" message and maps it to
        422, preserving the original exception as ``__cause__`` for logging
        -- so a bare ``ValueError`` raised for a different reason would
        surface to the caller as a misleading "unsupported kind" error
        instead of whatever the real problem was.

        A malformed ``action`` on an otherwise-SUPPORTED ``kind`` is
        signalled by raising a ``ValueError`` subclass that carries a
        ``proposal_action_errors`` tuple of ``(path, code)`` pairs (see
        ``PROPOSAL_ACTION_ERRORS_ATTR`` / ``PROPOSAL_ACTION_ERROR_CODES``).
        The board maps it to the same 422 with a distinct "invalid action"
        message built ONLY from the sanitized pairs, never from the
        exception text. A judge may additionally expose an optional
        ``supported_proposal_kinds`` iterable (see
        ``PROPOSAL_SUPPORTED_KINDS_ATTR``); it is not a Protocol member.
        LLM response parsing failures --
        e.g. a `classify()` implementation synchronously parsing
        already-fetched LLM output embedded in `action`, NOT making a
        live LLM call itself (that would violate the "must not perform
        I/O" contract above) -- that raise `ValueError` must still be
        caught and re-raised as `RuntimeError` or a custom exception
        type, so they reach the broader `except Exception` handler with
        an accurate error message instead of being mistaken for an
        unsupported-kind rejection. Signal any other
        rejection some other way (e.g. treat a malformed ``action`` as still
        classifiable, deferring the real validation to
        ``fingerprint()``/``apply()``). Prefer deferring to `fingerprint()`
        over `apply()` -- `fingerprint()` runs before the rate-limit slot is
        committed and the hold row is created.
        """
        ...

    async def fingerprint(self, ctx: ProposalContext) -> ProposalFingerprint: ...

    async def judge(self, ctx: ProposalContext) -> ProposalVerdict: ...

    async def apply(self, ctx: ProposalContext) -> ProposalApplyOutcome: ...


class EscalateAllProposalJudge:
    """``escalate_all_proposals`` -- the v1 default. Accepts any kind at
    ``low`` priority, never fingerprints, never auto-approves, and never
    writes anything anywhere.

    Deliberately NOT a submit-time rejection of every kind (the shape
    ``RejectAllDocsVerifier`` uses for its own seam): a bare/OSS deployment
    of this board should still be able to accept, store, list, and
    human-decide proposals as a generic queue -- the storage/dedup/rate-
    limit/audit half of this pipeline is real, working, org-agnostic
    infrastructure. What it must NOT do without a configured judge is
    auto-approve anything or claim to have applied anything; ``apply()``
    therefore resolves the hold honestly to ``apply_failed`` with an
    explicit "no proposal judge is configured" message rather than
    silently succeeding.
    """

    def classify(self, kind: str, action: dict[str, Any]) -> ProposalClassification:
        return ProposalClassification(priority="low")

    async def fingerprint(self, ctx: ProposalContext) -> ProposalFingerprint:
        return ProposalFingerprint(status=FINGERPRINT_NO_TARGET)

    async def judge(self, ctx: ProposalContext) -> ProposalVerdict:
        return ProposalVerdict(approved=False, decision_note=None)

    async def apply(self, ctx: ProposalContext) -> ProposalApplyOutcome:
        return ProposalApplyOutcome(
            applied=False,
            result=None,
            caller_error="no proposal judge is configured for this deployment",
            log_detail=(
                f"PROPOSAL_JUDGE is unset; refusing to apply kind={ctx.kind!r} "
                f"action_type={ctx.action_type!r}"
            ),
        )


def build_rh_proposal_judge() -> ProposalJudge:
    """Factory for the board's PROPOSAL_JUDGE seam.

    Returns an HttpApplyProposalJudge wrapping Redesign Health's
    RHProposalJudge (from rh_comms_plugins.proposal_judge) for judgment,
    with apply() calling the approvals service over HTTP via
    proposal_apply_http_client.
    """
    from proposal_apply_http_client import build_rh_proposal_judge as _build

    return _build()


PROPOSAL_JUDGES: dict[str, Callable[[], ProposalJudge]] = {
    DEFAULT_PROPOSAL_JUDGE: EscalateAllProposalJudge,
    "rh_proposal_judge": build_rh_proposal_judge,
}

_proposal_judge: ProposalJudge | None = None


def get_proposal_judge() -> ProposalJudge:
    """Return the process-wide configured ``ProposalJudge`` (lazy
    singleton, mirrors ``get_risk_scorer``).

    Unlike every other seam here (which goes through ``resolve_plugin``
    uniformly, and treats an empty-string env var as an unknown plugin
    name -- see that function's own docstring), a ``PROPOSAL_JUDGE`` set
    to the empty string is treated the SAME as truly unset: both fall
    back to ``DEFAULT_PROPOSAL_JUDGE`` (with ``validate_configuration``
    emitting a WARNING for either case). This is deliberately handled
    HERE, not inside ``resolve_plugin`` itself (Argus review round-4 B1):
    doing it there would silently extend the same fail-open, empty-
    string-tolerant behavior to ``APPROVAL_NOTIFIER``/``ACTIVE_CHECKER``
    too, both of which have their own deliberately fail-open defaults and
    rely on an empty string crashing at boot exactly like a typo would.

    When resolving an RHProposalJudge instance or subclass, it is automatically
    wrapped in HttpApplyProposalJudge so that apply() always executes via the board's
    HTTP applier client and never touches the in-process deprecated shim.
    """
    global _proposal_judge
    if _proposal_judge is None:
        name = os.environ.get(PROPOSAL_JUDGE_ENV_VAR) or DEFAULT_PROPOSAL_JUDGE
        raw_judge = resolve_plugin_name(PROPOSAL_JUDGE_ENV_VAR, PROPOSAL_JUDGES, name)

        # BLOCKING #2 fix: unconditionally inspect the inheritance chain (MRO)
        # alongside isinstance() so subclasses or judges loaded from a shadowed
        # module object are always wrapped, never skipping wrapping.
        is_rh = any(
            getattr(base, "__name__", "") == "RHProposalJudge" for base in type(raw_judge).__mro__
        )
        if not is_rh:
            try:
                from rh_comms_plugins.proposal_judge import (  # type: ignore[import-not-found]
                    RHProposalJudge,
                )

                is_rh = isinstance(raw_judge, RHProposalJudge)
            except ImportError:
                pass

        if is_rh:
            from proposal_apply_http_client import HttpApplyProposalJudge

            if not isinstance(raw_judge, HttpApplyProposalJudge):
                _proposal_judge = HttpApplyProposalJudge(raw_judge)
            else:
                _proposal_judge = raw_judge
        else:
            _proposal_judge = raw_judge
    return _proposal_judge


def proposal_judge_name(judge: ProposalJudge) -> str:
    """Audit-readable name for a resolved ``ProposalJudge`` instance --
    mirrors ``risk_scorer_name``/``auto_approver_name``/``notifier_name``/
    ``docs_verifier_name``."""
    return _plugin_display_name(judge, PROPOSAL_JUDGES)


__all__ = [
    "ACTIVE_CHECKERS",
    "ACTIVE_CHECKER_ENV_VAR",
    "APPROVAL_NOTIFIERS",
    "APPROVAL_NOTIFIER_ENV_VAR",
    "APPROVAL_WEBHOOK_SECRET_ENV_VAR",
    "APPROVAL_WEBHOOK_URL_ENV_VAR",
    "AUTO_APPROVERS",
    "AUTO_APPROVER_ENV_VAR",
    "BARRIER_SENSITIVE_TYPES",
    "DEFAULT_ACTIVE_CHECKER",
    "DEFAULT_APPROVAL_NOTIFIER",
    "DEFAULT_AUTO_APPROVER",
    "DEFAULT_DIRECTORY_PROVIDER",
    "DEFAULT_DOCS_VERIFIER",
    "DEFAULT_PROPOSAL_JUDGE",
    "DEFAULT_RISK_SCORER",
    "DIRECTORY_PROVIDERS",
    "DIRECTORY_PROVIDER_ENV_VAR",
    "DOCS_VERIFIERS",
    "DOCS_VERIFIER_ENV_VAR",
    "FINGERPRINT_DIGEST",
    "FINGERPRINT_NO_TARGET",
    "FINGERPRINT_UNAVAILABLE",
    "INSTRUCTION_REGISTRY_PATH",
    "INSTRUCTION_TEXT_HASHES",
    "PROPOSAL_ACTION_ERRORS_ATTR",
    "PROPOSAL_ACTION_ERROR_CODES",
    "PROPOSAL_APPLY_MAX_ATTEMPTS_ENV_VAR",
    "PROPOSAL_APPLY_RETRY_BACKOFF_SECONDS_ENV_VAR",
    "PROPOSAL_APPLY_RETRY_BUDGET_SECONDS_ENV_VAR",
    "PROPOSAL_APPLY_TIMEOUT_SECONDS_ENV_VAR",
    "PROPOSAL_APPLY_TLS_SNI_HOST_ENV_VAR",
    "PROPOSAL_APPLY_TOKEN_ENV_VAR",
    "PROPOSAL_APPLY_URL_ENV_VAR",
    "PROPOSAL_JUDGES",
    "PROPOSAL_JUDGE_ENV_VAR",
    "PROPOSAL_SUPPORTED_KINDS_ATTR",
    "RISK_SCORERS",
    "RISK_SCORER_ENV_VAR",
    "ActiveChecker",
    "AlwaysActiveChecker",
    "ApprovalNotification",
    "ApprovalNotifier",
    "AutoApprover",
    "AutoDecision",
    "BoundaryCrossingScorer",
    "DocsVerificationContext",
    "DocsVerificationInfraError",
    "DocsVerificationResult",
    "DocsVerifier",
    "EscalateAllAutoApprover",
    "EscalateAllProposalJudge",
    "HoldContext",
    "LogOnlyNotifier",
    "MessageRiskContext",
    "ParticipantInfo",
    "ProposalApplyOutcome",
    "ProposalClassification",
    "ProposalContext",
    "ProposalFingerprint",
    "ProposalJudge",
    "ProposalTargetError",
    "ProposalVerdict",
    "RejectAllDocsVerifier",
    "RiskScorer",
    "RiskScoringInfraError",
    "RiskVerdict",
    "WebhookNotifier",
    "auto_approver_name",
    "build_rh_proposal_judge",
    "docs_verifier_name",
    "get_active_checker",
    "get_approval_notifier",
    "get_auto_approver",
    "get_directory_provider",
    "get_docs_verifier",
    "get_proposal_judge",
    "get_risk_scorer",
    "normalize_instruction_text",
    "notifier_name",
    "proposal_judge_name",
    "resolve_plugin",
    "resolve_plugin_name",
    "risk_scorer_name",
    "validate_configuration",
]
