# agent-comms-mcp: Design

Status: **agreed v1 plan** (2026-08-11), the spec of record for the comms layer.

## 1. What this is

A structured message board, exposed as an MCP server, for permissioned agent-to-agent
communication. First use case: a user's main agent delegates to a dedicated EA agent,
which negotiates meeting availability with other people's EA agents by exchanging
*judgments* (scored candidate slots). Raw calendar data never crosses that boundary.

This repo is only the comms layer. Out of scope, by explicit decision:

- **EA agent logic**: lives elsewhere.
- **Email/Slack transports**: external channels are handled by each user's main
 agent, which listens there and posts typed messages to this board as it deems fit.
 The board neither knows nor cares that a counterparty is being represented over
 email. It only ever sees typed messages from a registered agent.

### Core and immutable principle: generic infrastructure, never organization-specific policy

This repository is **bus, transport, and storage infrastructure only.** That is not a
stylistic preference or a current-state description; it is a permanent constraint on what
may ever be merged here, and it binds every pipeline this service grows -- the comms
pipeline, the proposal pipeline, and whatever comes next.

Three things must never live in this repo:

1. **Organization-specific business logic.** No knowledge of a particular company's
   teams, workflow state names, ticket identifier formats, bot fleet, tool inventory,
   escalation ladder, or naming conventions. `"TECH"`, `"In Progress"`, `"target:<repo>"`,
   `"linear_progress_update"` are examples of the kind of vocabulary that belongs behind a
   seam, not in `service.py`.
2. **Approve/deny judgment for any pipeline.** This repo decides *who may reach a
   decision point* (token scope, conversation membership, interactive-vs-agent gate,
   `owner_sub` match -- §4, §8) and *what happens to the row afterwards* (claim, state
   transition, audit, staleness comparison, idempotency). It never decides *whether a
   given payload is a good idea.* "Is this message safe to send across an ownership
   boundary," "is this summary grounded in its cited document," "is this proposed ticket
   mutation justified by the artifact it cites" are all judgments, and all belong
   elsewhere.
3. **Write-actions against external services.** No API client for Linear, GitHub, Slack,
   Jira, Google, Salesforce, an internal registry, or anything else that this service
   mutates on a caller's behalf. The board persists a decision; a SEPARATE, network-isolated
   deployment performs the write and reports a structured outcome back over HTTP -- never an
   in-process plugin call, unlike judgment (see the distinction below). The only outbound
   HTTP this repo's own process may initiate is transport-generic and pipeline-agnostic (e.g.
   `WebhookNotifier`'s signed POST to an operator-configured URL, which knows nothing
   about what is on the other end) or a call to a required seam's own HTTP-backed
   implementation (e.g. an action-performing seam's built-in HTTP client, calling
   whatever URL that seam's own env var points at) -- never a bespoke, pipeline-specific
   integration client living in this repo.

   **Wake delivery is the other allowed outbound call** (docs/WAKE-EVENTS.md). The board
   posts a signed notification to the address an agent system registered for one of its
   agents, and that address must match the operator's host allowlist
   (`WAKE_TARGET_ALLOWED_HOSTS`). The request is transport-generic: it carries only
   pointer fields (IDs, `seq`, message type, reason), never message content, and it is
   signed with a per-agent secret the receiving system itself supplied. The board holds
   no credential for the receiving system, writes nothing in it, and does not know or
   branch on what the receiver does with the event. It is a notification, not an action
   on an external service, so it does not cross the judgment-versus-action boundary below.
   Any outbound call to a registered address that carried content, or that used a
   credential for the receiving system, would not fit this exception.

   **Judgment vs. action -- the distinction that actually matters.** Not every
   org-specific plugin call needs to leave this process. `AUTO_APPROVER`'s real
   implementation (Arc-site lookups, an instruction registry, LLM content judges --
   all genuinely org-specific) runs in-process, imported into this repo's own derived
   image, exactly like `RISK_SCORER`/`ACTIVE_CHECKER`/`APPROVAL_NOTIFIER`/`DOCS_VERIFIER`.
   That's fine, because it only ever *judges* -- it may perform a read-only external
   lookup to inform its decision, but it never mutates anything outside this board's own
   tables. What crosses the line is a **write**: an actual mutation in another system
   (a Linear ticket, a GitHub comment). Any seam method that performs one MUST run in a
   genuinely separate, network-isolated deployment -- this repo calls it over HTTP, it
   never imports or executes that code itself, and it never holds the credential that
   write requires. `PROPOSAL_JUDGE` is the concrete example: `classify()`/`fingerprint()`/
   `judge()` are judgment (in-process, same as `AUTO_APPROVER`); `apply()` is action (HTTP
   call to `agent-comms-approvals`' own deployed service, never in-process -- see the
   historical note below for why this had to be corrected after initially shipping
   `apply()` in-process too).

**The mechanism is always the same for judgment, and it already exists.** §9's "Axis 2:
per-message risk scoring (pluggable)" is the template and the precedent: a `Protocol`
interface in `plugins.py`, a value type the caller pattern-matches on, a registry, a safe
built-in default, and resolution through `plugins.resolve_plugin` -- which accepts either a
registry name or a `"pkg.module:factory"` import path resolved via `importlib`, so a
deployment plugs in a private implementation from its own package on `PYTHONPATH` without
forking this repo. Every seam is validated at process start
(`plugins.validate_configuration()`, called from `main._cli()`), so a misconfiguration is
loud at boot rather than lazy on the first request that needs it. Seven seams follow this
in-process pattern today for their judgment methods: `RISK_SCORER`, `AUTO_APPROVER`,
`APPROVAL_NOTIFIER`, `ACTIVE_CHECKER`, `DOCS_VERIFIER`, `PROPOSAL_JUDGE`'s `classify`/
`fingerprint`/`judge` (all in `plugins.py`), plus `OWNERSHIP_CLIENT` (in `service.py`, for
the cycle reason documented there). A future judgment-only seam should look exactly like
these. A seam whose job is to perform a genuine external write -- like `PROPOSAL_JUDGE.
apply()` -- must NOT follow this in-process pattern; see the judgment-vs-action
distinction immediately below.

**Proposals must follow the identical flow shape as message risk-scoring -- submit,
score, approve, then act -- never a bespoke pipeline.** A proposal is submitted
(`create_proposal`), classified and judged by a plugin (`PROPOSAL_JUDGE.classify`/
`.judge`), and routed through the same approve-or-escalate-to-a-human state machine
every other risk-scored artifact here uses -- §9's Axis 2 is the template both share.
Approval, automatic or human, is a state transition this repo owns, claims, and
audits; it is never itself a judgment about whether the underlying action is a good
idea. Only after a hold reaches an approved state does this repo call
`PROPOSAL_JUDGE.apply()` -- an HTTP call to `agent-comms-approvals`' own separately
deployed service, never an in-process plugin invocation -- to perform the actual
external write, exactly once, under the same claim/idempotency guarantees as every
other terminal transition here.

A board-owned scorer is not itself a violation of the principle above --
`RISK_SCORER`'s production default, `BoundaryCrossingScorer` (`boundary_v1`), lives
in this repo's own `plugins.py` because its logic (conversation type, message type,
ownership-boundary topology) is genuinely generic. What must never live here is an
org-specific scorer or judge: one that knows a Linear team key, a GitHub PR
convention, or which bot may auto-approve what. Any future proposal `kind`, or any
future proposal-adjacent pipeline, must reuse this exact shape.

**Every built-in default must be safe in a bare deployment, and safe means inert, not
permissive.** `escalate_all` never clears a hold. `reject_all` denies every `docs`
message. `escalate_all_proposals` never auto-approves and never claims to have applied
anything. `always_active` and `log_only` are the two exceptions, and only because
"no retirement registry configured" and "no notification transport configured" have
genuinely non-restrictive correct answers. A default that guesses at policy -- that
auto-approves because the payload "looks fine," or that writes somewhere because a
credential happened to be present -- is a bug in this repo regardless of how convenient it
is for the deployment that wrote it.

**Where the org-specific half lives.** For an operator, judgment-only seams
(`RISK_SCORER`/`AUTO_APPROVER`/`APPROVAL_NOTIFIER`/`ACTIVE_CHECKER`/`DOCS_VERIFIER`, plus
`PROPOSAL_JUDGE`'s `classify`/`fingerprint`/`judge`) are all
`agent-comms-approvals`' `rh_comms_plugins` package, layered onto this
repo's published image by that repo's `Dockerfile.board-derived` and pointed at by env
vars set in `rh-data-platform`'s Terraform. That package deliberately does **not** import
`agent-comms-mcp` -- it implements each seam structurally (duck-typed), producing and
consuming value types by shape rather than by class identity, because a dependency edge
in that direction would be circular with the derived-image build chain. Preserve that:
when adding a judgment-only seam, do not design an interface that can only be implemented
by importing this package. Value types crossing a seam should be plain `NamedTuple`s of
primitives, dicts, and UUIDs; expected failures should be *returned* as typed outcomes
rather than *raised* as exceptions the other side cannot name.

`PROPOSAL_JUDGE.apply()` is the one exception, and deliberately does NOT follow the
pattern above: it is never imported into this repo's derived image, and its real
implementation is not resolved via `plugins.resolve_plugin` at all. It runs as an HTTP
endpoint inside `agent-comms-approvals`' own separately deployed service (the same one
`decision_page`/`ownership_api` already run in, reachable only over the tailnet), and
this repo's own `PROPOSAL_JUDGE` seam calls it as an HTTP client. Only that separate
deployment ever holds `GITHUB_TOKEN`/`LINEAR_API_TOKEN` or whatever other write-capable
credential a given `apply()` implementation needs.

**The test for a proposed change is mechanical, not a matter of taste.** Ask: *would a
different company, deploying this board for a completely different purpose, want this
code?* If the honest answer is no -- if the code encodes what *our* tickets look like,
what *our* bots are called, which of *our* systems is authoritative, or what *we* consider
an acceptable risk -- it belongs behind a seam. If the answer is yes -- schema validation,
membership, dedup, rate limiting, audit, state machines, idempotency, race prevention,
anti-enumeration, redaction -- it belongs here, and it should be built to be genuinely
generic rather than generic-looking.

**Historical note, kept deliberately.** The proposal pipeline
(TECH-5872/5875/5877/5873/6018/6030) originally shipped in violation of this principle:
`service.py` carried a `_PROPOSAL_RULES` registry of Linear/GitHub-specific auto-approval
rules, and this repo carried `linear_client.py`, `github_client.py`, `team_allowlist.py`,
`workflow_order.py`, and `citation_urls.py` outright. That was migrated behind the
`PROPOSAL_JUDGE` seam -- but the first attempt at that migration still shipped `apply()`
as an in-process plugin call (imported into this repo's own derived image, holding a live
`GITHUB_TOKEN`/`LINEAR_API_TOKEN` inside this repo's own container), which is the SAME
violation restated: a package-boundary fix (different git repo) without a runtime-boundary
fix (same process, same credential). Corrected by moving `apply()` specifically to run as
an HTTP endpoint inside `agent-comms-approvals`' own separately deployed service -- see the
judgment-vs-action distinction above. This section exists so the same drift is caught in review next
time rather than after the fact.

## 2. Why this shape (research summary)

Reviewed Aug 2026: shipping EA products (Lindy, Skej, Clara, historically
Amy/x.ai), Google A2A (Linux Foundation, spec v1.0), MCP auth spec (2025-06-18 /
2025-11-25), IBM ACP (merged into A2A), Cisco AGNTCY, ANP, Microsoft Entra Agent ID,
and the inter-agent security literature (Invariant Labs tool poisoning, Zenity
AgentFlayer, Simon Willison's "lethal trifecta", cross-agent injection propagation
studies).

Key findings that drove the design:

1. **No shipping product does open, structured, cross-owner agent negotiation.**
 Live patterns are (a) same-vendor calendar intersection server-side, or (b)
 natural-language email negotiation. The structured-with-consent lane is open.
2. **A2A has the right shapes but no consent model.** We borrow its task lifecycle
 (including protocol-native decline), its opaque-agent principle, and its
 don't-reveal-unauthorized-resources rule, without adopting the protocol.
3. **MCP's auth spec is the best normative security reference** (OAuth 2.1 resource
 server, audience-bound tokens, no token passthrough).
4. **Inter-agent messages are the top injection channel.** The consistent mitigation
 across all documented attacks: strictly typed, schema-validated messages, never
 free text into a privileged agent's context. Hence: **no free-text fields in v1.**
5. "Paperclip" (paperclip.ing) is an intra-company agent-orchestration platform
 (tickets, org charts, budgets), distinct in purpose from an EA or cross-user comms product. Its human
 approval gates and budget auto-pause are good prior art for the EA side, out of
 scope here.

## 3. Architecture decision: hub over peer-to-peer

One central board (this MCP server) that all EA agents connect to as clients, vs. per-agent
servers with discovery and signed cards. Rationale: one audit trail, no
discovery problem, and the borrowed A2A shapes keep a later migration to true
federation open.

## 4. Identity and permissions

**Everything roots in OAuth**: FastMCP `MultiAuth` = Okta `OIDCProxy`
for interactive humans + one or more pluggable agent-token verifiers for
headless agent tokens (`AGENT_TOKEN_VERIFIERS`, default: the built-in HS256
`JWTVerifier`, `iss="agent-jwt"` — see "Configuration: pluggable agent-token
verification" below).
Owner identity (`owner_sub`, `owner_email`) is always derived from verified token claims:
never accepted as a parameter. **Exception:** `comms_admin_register` (§5) -- the one
deliberate, audited, on-behalf-of exception to this invariant, for a target that has
never authenticated to this board yet.

**There is no board-level permission layer.** Holding a valid scoped token is
admission: token issuance is the permissioned ceremony, and it happens upstream of this
service. Agent rows are self-provisioned on first authenticated call via an idempotent
`register` tool (sets `display_name`, `accepted_types`). The `status` column
(`active`/`suspended`) is an ops kill-switch, not an admission-decision input: it is
never consulted by `may_assign` or the pairwise ownership-boundary check. It IS
consulted, though, by a handful of specific write/read gates a suspended agent hits
directly -- see §5 for exactly which ones (TECH-5736 made this column live for the
first time; before it, nothing ever wrote `"suspended"`, so those gates were inert by
construction, not by design). It is set to `suspended` only by the
comms:admin-gated `comms_deregister_agent` tool (TECH-5736); re-registration writes
`"active"` on an already-`active` row, but is refused outright (`agent_suspended`) on
a currently-`suspended` one, rather than silently reactivating it -- there is no
reactivate tool, by design (see §5).

**`agent_key`: stopgap for one-token-per-many-agents.** The board's
`sub` is keyed on the caller's verified token identity, which today is one Okta sub
per *human*, shared across every agent that human runs: the platform mints every
EA-managed agent acting for a given human the same agent-jwt token `sub`, because it
has no way yet to carry a distinct, verified per-agent identity in the token or in
message metadata. Without a fix, `register`'s idempotent upsert on `agents.sub`
collapses all of a human's agents into one row: the second `register` call silently
overwrites the first's `display_name`/`accepted_types` (observed: an agent named
"Pepper Pots" overwrote one named "Bond 007"). `register` accepts an optional
`agent_key`, appended to the verified base identity to form `sub`
(`f"{base_sub}::{agent_key}"`): a self-chosen partition *within* an already-verified
identity. It never substitutes for verified identity itself. `owner_sub`/`owner_email`
are still derived solely from the base identity, computed before this composition, so
they are unaffected by `agent_key`, and admission decisions (`may_assign`) stay keyed
on verified ownership. Two different owners can pass an identical `agent_key` string
without colliding, since the prefix differs. This is explicitly a stopgap: the durable
fix is for the platform to mint each agent its own distinct verified identity, at which
point `agent_key` should be removed.

**Org convention**: Claude Code sessions should consistently use
`agent_key="claude-code"`. Always passing the same key from first registration
onward avoids the stray-bare-identity failure mode (TECH-6368).

**Identity-fork and display-name collision guards (TECH-5736).** Because `agent_key`
is caller-chosen and easy to omit by accident, a caller who forgets it on a later call
would otherwise silently create a brand-new sibling row under the bare base identity
instead of erroring or re-binding the one they meant -- this is exactly the "Pepper
Pots overwrote Bond 007" failure mode inverted (a stray row instead of a clobber).
`register_agent` now refuses to create a new row when the caller's base identity
already owns at least one row under a *different* `agent_key` (including no
key at all), raising `identity_fork_detected`, unless the caller passes
`confirm_new_identity=True` to say explicitly "yes, this is a deliberate additional
identity." The existing sibling `agent_key`s are recorded server-side, in the audit
log only -- like `display_name_collision`'s colliding `sub`s below, they are never
included in the error message returned to the caller. Deliberately NOT filtered to
`status == "active"`: ALL siblings under a base identity count toward this check,
regardless of status. This closes a kill-switch bypass -- filtering to active-only
would let a caller suspend every existing identity under a base_sub (via
`comms_deregister_agent`) and then register a brand-new `agent_key` with the guard
silently skipped, since no *active* sibling would remain to trigger it. The
consequence is permanent: once any identity under a base_sub has ever been
registered and then suspended, every future new sibling under that base
permanently requires `confirm_new_identity=True`. There is no operator
remediation action that clears this condition -- deregistering a row doesn't
undo it; deregistering is what triggers it in the first place. `confirm_new_identity`
requires only the baseline `comms:write` scope, not `comms:admin`: it is not an
admission-decision input -- it doesn't affect who can bypass ownership checks, it's
just an acknowledgment flag that a registration is a deliberate new identity rather
than an accidental fork -- and any caller legitimately running multiple agents under
one token needs to be able to register a genuinely new sibling identity on purpose --
the guard it opts out of exists to catch an *accidental* fork (an omitted/typoed
`agent_key`), not to gate intentional multi-agent registration behind an elevated
scope.

Independently -- and NOT bypassable by `confirm_new_identity`, since it guards a
different invariant -- a new row whose `display_name` collides (case-insensitively)
with an existing ACTIVE row's `display_name` is rejected with `display_name_collision`
(the error message names only the fact of a collision, never the colliding `sub`s --
those are recorded server-side, in the audit log only, to avoid letting a
`comms:write`-only caller enumerate other agents' `sub`s by probing display names).
Both checks fire only when a genuinely new row is about to be created, never on
idempotent re-registration of an existing `sub` -- except that re-registration of a
`sub` that is currently `suspended` is refused outright (`agent_suspended`) rather
than silently reactivating it; see the `comms_deregister_agent` entry below for why.

Both guards are application-level read-then-insert checks in `register_agent`, but
they are backed asymmetrically at the DB level. The display-name-collision check's
`WHERE` predicate is backed by `idx_agents_lower_display_name_active`, a `UNIQUE`
partial index (`ON agents (lower(display_name)) WHERE status = 'active'`) -- so a
case-insensitive `display_name` collision among active agents cannot slip past a
race: two concurrent `comms_register` calls for the same `display_name` can both
pass the application-level check, but only one can commit, and the loser gets a DB
constraint violation instead of a silently-admitted duplicate. The sibling-identity
(fork) check's prefix predicate, by contrast, has no dedicated index backing it --
it accepts a sequential scan, given the table's expected size. An index was tried
and removed: `text_pattern_ops` only accelerates the plain two-argument `LIKE`
operator, not the `LIKE ... ESCAPE` form that SQLAlchemy's
`startswith(..., autoescape=True)` emits for this query, so a `text_pattern_ops`
index here was never actually effective, and was removed rather than kept as
dead weight. So `identity_fork_detected` remains
best-effort under concurrent registration load, not race-free: two concurrent
`comms_register` calls for the same base identity with different (or omitted)
`agent_key`s can both pass the check before either commits, each creating its own
sibling row. Acceptable for the threat model this ticket targets (an accidental,
sequential omission of `agent_key`), not a defense against an adversarial,
precisely-timed race.

**Permissions live in three places:**

| Layer | Mechanism | Question it answers |
|---|---|---|
| Token scopes | fail-closed `TOOL_SCOPES` middleware (`comms:read`, `comms:write`) | may this token call this tool at all? |
| Parameter-level scope gate | in-handler check (e.g. `comms:admin`, see §5/§7) | may this token set THIS privileged input on an otherwise-reachable tool? |
| Conversation membership | `participants` rows, checked on every read and write | may this agent see/do anything in this conversation? |

The parameter-level gate is narrower than `TOOL_SCOPES`: it doesn't decide whether the
tool is reachable (that's still `TOOL_SCOPES`, fail-closed), only whether one specific
input to an already-reachable tool is accepted. See `scopes.py`'s `:admin` verb comment.

**A fourth, orthogonal control plane (TECH-5389): the approval pipeline.**
Whether a given SEND is admitted (the table above) is a separate question from
whether its CONTENT is high-risk enough to need a human in the loop before it
crosses an ownership boundary. That question is answered per-message by three
pluggable seams (a risk scorer, an auto-approver, and a notifier — see §9's
retitled Axis 2), never by scopes or membership: a fully-admitted, fully-scoped
sender can still have a specific send diverted into an `approval_holds` row
instead of posted immediately. This plane sits downstream of every check in the
table above, not in place of any of them.

**Scope enforcement applies only to agent-jwt (headless agent) tokens.** Interactive
callers authenticated via Okta bypass scope checks entirely. Scope enforcement is the
agent-token access gate. It never gates human users.

**Membership rules (v1):**

- Any registered agent may start a conversation with N other agents. All named
 targets must exist and be active. (`accepted_types` is not checked at
 invitation/join time: conversation-type admission is Axis 1's ownership
 rule below, unrelated to which message types a target has declared. It is
 enforced on each message send instead: see the capability gate below.
 Because starting a conversation requires an initial message, a target
 that hasn't declared that message's type still causes conversation
 creation to fail. That failure is an admission-shaped effect of the
 mandatory first message; it is never a separate admission check in its
 own right.)
 The creator becomes an `active` participant with `role=owner`. **Named targets are
 added as `invited`, never `active` on creation** (see acceptance flow below).
- **Any active member may invite others** (creator is `owner` so this can tighten to
 owner-only as a policy change, without a migration). New invitees also start as
 `invited`: no unilateral disclosure. This applies uniformly regardless of who does
 the inviting.
- **Any active member may rename the conversation** (`comms_rename_conversation`,
 `may_rename` in `service.py`, TECH-6120). Same status-gated posture as invite
 above -- a judgment call, not a settled design decision -- and tightenable to
 owner-only as a policy change, without a migration, if that turns out to be
 wrong. Renaming does not require `conversation.state == "active"`: a
 completed/canceled/expired conversation can still be relabeled, since it's
 metadata bookkeeping, not a conversation transition. Unlike archiving (below),
 renaming has no interaction with `archived_at` either -- an archived
 conversation can still be renamed, since renaming carries no read/write
 access implications the way `comms_invite`/`comms_post_message`/
 `comms_accept` do.
- **Acceptance gates visibility as well as participation.** An `invited` participant
 can see minimal metadata (conversation type, who invited them, current member
 list) but **not** message history or content. Calling `comms_accept` flips
 `invited → active`, which grants full history read and posting rights from that
 point. Calling decline sets `declined` directly: no access is ever granted.
 This mirrors A2A's task lifecycle (§3): `invited` ≈ a pending task awaiting
 `input_required`/acceptance, `declined` ≈ the protocol-native `rejected` state.
- Membership = visibility (for `active` participants only): members read all rows of
 their conversations, including full history from the moment they accept. Non-members
 (and not-yet-accepted invitees, for content) get a **uniform denial**: identical
 whether the conversation exists or not (anti-enumeration).
- Decline/leave is the consent mechanism. `comms_decline_invite` is for `invited`
 participants (terminal, no access ever granted). `comms_leave` covers already-`active`
 members. Leaving revokes access immediately.
- No pairwise grants in v1 (within the deployment's trust domain: colleagues don't need a consent
 handshake to ask availability). Conversation-open authorization is routed through a
 single policy function (`_authorize_conversation_open` in `service.py`: a
 module-private implementation hook, never exposed as a public API), which is the seam where a
 grants/consent layer lands when external counterparties arrive.

## 5. Data model (Postgres)

Twelve tables, listed below (the wake tables, TECH-9905, are described in the last
paragraph of this section). `messages` and `audit_log` are append-only: no UPDATE/DELETE paths in code.
`approval_holds` (TECH-5389) and `proposal_holds` (TECH-5871) are the two MUTABLE
tables besides `conversations`/`participants`/`agents`: each hold's `status` flips
as it moves through its own lifecycle.

```
agents id, sub UNIQUE, owner_sub, owner_email, display_name,
 accepted_types text[] (max 20 types, 100 chars each; empty = accept
 every message type, including future ones -- the opt-out default),
 status(active|suspended), min/max_schema_version,
 is_shared boolean (default false, frozen against self-re-registration,
 admin-mutable via comms_set_agent_shared),
 bound_at, timestamps
conversations id, name (nullable, max 120 chars, TECH-6120 -- see below), type,
 state(active|completed|canceled|expired),
 created_by, expires_at, owner_snapshot jsonb (nullable),
 archived_at (nullable timestamptz, TECH-5887 -- see below), timestamps
participants (conversation_id, agent_id) UNIQUE, role(owner|member),
 status(invited|active|left|declined), invited_by, invited_at,
 joined_at (set on accept), last_read_seq
messages id, conversation_id, seq (UNIQUE per conversation, server-assigned,
 race-safe), sender_id, type, schema_version, payload jsonb, created_at
audit_log id (bigint), at, actor_sub, action,
 agent_id/conversation_id/message_id, detail jsonb
 -- every mutation AND every denial
 -- action-reuse convention: `approval.hold` is the single action name for
 EVERY divert-to-hold cause (`risk_reason` values `boundary_crossing`,
 `note_history_requires_approval`, `open_conversation`, and, per TECH-5786,
 `agent_requested`); the cause lives in `detail.risk_reason`, never a
 parallel action name per cause. `detail` always carries `hold_id`,
 `risk_reason`, `risk_scorer`, `message_type`; an `agent_requested` hold
 additionally carries `review_reason` (the sender's own text) and
 `scorer_risk_reason` (the injected RiskScorer's own verdict, omitted when
 it returned none, e.g. always in an `internal` conversation)
approval_holds id, conversation_id, sender_agent_id, target_agent_id (nullable
 FK to agents), kind(message|invite) (TECH-5735), owner_sub, message_type,
 schema_version, payload jsonb (the held content -- validated, insert-ready
 for `kind=message`; contextual info for the human reviewer for
 `kind=invite`), risk_reason, risk_scorer, status(pending_auto|pending_human|
 auto_approved|approved|rejected|expired), auto_approver,
 auto_decision(cleared|escalated), auto_decided_at, decided_by_sub, decided_at,
 decision_reason (free text -- see §9's trust argument), message_id UNIQUE
 (nullable FK to the resulting messages row -- `kind=message` only),
 expires_at, timestamps
 -- MUTABLE (status flips); a `kind=message` hold exists ONLY because the
 risk verdict was high-risk, so there is no separate `high_risk` boolean.
 `owner_sub` IS a snapshot -- taken from the sender's (or, for
 `kind=invite`, the INVITER's) verified `owner_sub` claim at hold-creation
 time (falling back to `agents.owner_sub` when the claim is absent), NOT a
 live join to the `agents` row: once agent-token verification becomes
 pluggable, a live-resolving verifier can change what `agents.owner_sub`
 means between hold-creation and decide-time, so the decide/list paths
 match against the hold's own snapshot (see §9). For `kind=invite`,
 `sender_agent_id` is the INVITER (not a message sender) and
 `target_agent_id` is the agent being invited; approval creates a
 `participants` row instead of a `messages` row (see §9 Axis 1's free-text
 invite-approval rule and models.ApprovalHold's class docstring)
proposal_holds id, kind (at the DB level an open TEXT column -- NOT
CHECK-constrained, same convention as conversations.type/messages.type --
but narrower in practice: which `kind`s are admitted at all is entirely up
to the configured `PROPOSAL_JUDGE` plugin's `classify()`, which raises
`ValueError` (-> 422) for any `kind` it doesn't recognize; this repo itself
has no kind vocabulary of its own), proposed_by_bot_id (opaque, NOT an FK
to agents -- proposers need not be board-registered), owner_sub
(snapshotted at creation, same convention as approval_holds.owner_sub),
action jsonb, rationale, confidence/importance/impact(low|medium|high,
self-reported, advisory only), priority(low|medium|high, server-derived
from kind+action_type -- never caller-supplied, despite sharing a vocabulary
with the three self-reported columns), status(pending|approved|applying|
rejected|applied|apply_failed|stale|withdrawn), decision_source(human|
auto|bot -- `bot` added TECH-6018, marking a decision made by the
SUBMITTING bot itself; reachable only via withdraw, since a bot can
never reach `decide_proposal` at all),
 decided_by_actor_id, decided_at, decision_note,
 decision_reason_code(nullable, check-constrained closed vocabulary:
 not_now|wrong_target|incorrect_facts|insufficient_evidence|duplicate|
 policy|human_will_handle|other), target_fingerprint
   (sha256 hex digest computed at proposal submission time from the
   target's current state, for detecting staleness at apply time),
   applied_at, apply_error, apply_result (nullable JSONB carrying the
   applier's return value when it has one), timestamps
  -- MUTABLE (status flips). A sibling table to approval_holds, not a
  variant of it: approval_holds stays the message/invite-diversion pipeline
  for this board's own comms traffic (TECH-5389/TECH-5735); proposal_holds
  generalizes the same "propose, hold for a human, decide, apply" shape to
  any autonomous bot's arbitrary action, keyed by an open `kind`
 discriminator. Lifecycle (updated TECH-5873 Argus review round-2/3 B1):
 pending -> applying (a transient but PERSISTED claim -- see below --
 written by whichever caller, human decide or the TECH-5877 auto-judge,
 first claims the row for apply), then applying -> applied|apply_failed|
 stale, or pending -> rejected (human decide only, never touches
 `applying`), or pending -> withdrawn (TECH-6018, the SUBMITTING bot's own
 `POST /proposals/{id}/withdraw` -- a caller-initiated retraction, not a
 TTL-based expiry; `proposal_holds` has no `expires_at`/sweep mechanism.
 Lets a bot retract a proposal it has since determined is stale or wrong
 before a human decides it -- NOT for freeing up its dedup key: a
 resubmission for the SAME `(kind, proposed_by_bot_id, target_id,
 action_type)` key already updates the existing pending row in place at
 create time, and a DIFFERENT key was never blocked to begin with).
 `approved` is a value the CHECK constraint still accepts
 (migration d23b37d4e187, widened by e2f7a91c5b34) but is NEVER actually
 persisted -- it is the auto-judge's in-memory verdict, converted
 immediately to a claiming `applying` write before any commit a
 concurrent reader could observe. `stale` is reachable only from
 `applying` (never directly from `pending`), since staleness is only ever
 detected at apply/decide time, by which point decision fields are already
 stamped at the `applying` claim (see models.ProposalHold's class
 docstring and the `ck_proposal_holds_decision_consistency` CHECK).
  **Stuck `applying` rows** (the process dies, the request is cancelled,
  OR a terminal commit fails between the claim commit and completion) have
  distinct recovery stories depending on the cause (updated, Argus review round-6/round-9
  suggestions):
  - **Cancellation during fingerprint vs apply (TECH-6213 PR-B1)**:
    - **Fingerprint cancellation IS auto-recovered to `apply_failed`**:
      fingerprinting is read-only, so no external write was ever attempted.
      Setting `apply_failed` and re-raising cancellation is safe and terminal.
    - **Apply cancellation and ambiguous transport failures are DELIBERATELY
      left at `applying` (indeterminate)**: if cancellation occurs while
      `judge.apply()` is in flight, or if the HTTP client exhausts retries on
      ambiguous failures (`httpx.ReadTimeout`, 409 conflict, 5xx server error),
      the external write may or may not have succeeded. Rather than marking the
      row `apply_failed` (which would allow callers to resubmit and mint a fresh
      `hold_id`, triggering a duplicate external write), the hold is left at
      `status="applying"` with `apply_error` set to `_APPLY_ERROR_INDETERMINATE_MESSAGE`
      and audited as `action="proposal.apply_indeterminate"`.
      
      This deliberately distinguishes *deliberately stranded indeterminate* rows
      (an intentional safety trade-off to prevent duplicate external mutations) from
      *accidentally stuck* rows (e.g. unhandled container crashes). Because `applying`
      rows are dedup-blocking, resubmissions are folded in as no-ops. Both cases currently
      require manual DB intervention (`UPDATE proposal_holds SET status = 'apply_failed',
      apply_error = '<reason>' WHERE id = '<hold_id>'` -- or `status = 'applied'` if verified
      in Linear) until automated background reconciliation is implemented (tracked in TECH-6244).
    - **Pre-`try:` awaits** -- the initial `_find_proposal_hold` re-fetch
      and its `session.commit()`, which run BEFORE the try/except block, are
      not wrapped at all; a cancellation landing there propagates
      immediately with no terminal write, functionally identical to the
      hard-process-death case below (the row was already `"applying"`
      before this function was ever called, so nothing new is stranded,
      but nothing recovers it either).
    - **A second cancellation during the terminal write itself** (the
      re-fetch through commit/refresh AFTER the try/except block) -- that
      narrower window is a residual gap, documented at that code's own
      comment rather than closed via `asyncio.shield` (sharing a single
      `AsyncSession` across a shielded Task is its own hazard -- see that
      comment for why the trade-off wasn't taken).
    - **The concurrent-resolution early-return and recovery-fallthrough paths**
      (`hold.status != expected_status` on re-fetch, or `recovery_hold`
      status mismatch on recovery re-fetch) deliberately do NOT attempt a
      terminal write of their own -- something else already resolved the row,
      so there is nothing for this call to strand; a cancellation observed
      there re-raises cleanly after commit rollback without stranding.
  - **Terminal commit failure IS auto-recovered to its genuine terminal status**:
    if the terminal commit fails (e.g. DB serialization failure or transient
    error), the function catches the failure, rolls back, and attempts recovery
    by re-applying the *exact same* computed terminal state (`applied` with
    `apply_result`/`applied_at`, `stale` with `_stale_decision_note`, or
    `apply_failed` with the original `apply_error`). Crucially, it does not
    blindly overwrite successful external writes with `apply_failed`, preventing
    duplicate external writes on caller retries. If that recovery commit itself
    also fails, a last-ditch commit retries that SAME computed terminal state
    again -- unless it was already `apply_failed`, in which case a minimal write
    marks the row `apply_failed` with `_APPLY_ERROR_BOARD_COMMIT_FAILURE_MESSAGE`
    (clearing `applied_at` and `apply_result`) instead, since there is no
    successful external write to protect in that case. Either way this last-ditch
    write is audited too, same as the recovery attempt. If even that last-ditch
    commit fails (three consecutive DB failures), the row remains stranded at
    `applying` with an error logged -- this is the documented residual gap for
    commit failures.
  - **A hard process death** (the container itself dies mid-apply, not a
    cooperative cancellation) still has no background reaper AND no in-app
    recovery path -- an earlier version of this note claimed a fresh
    `POST /proposals` resubmission could recover one; it cannot, precisely
    BECAUSE the round-3 B1 dedup fix now also matches `applying` rows: a
    resubmission for the same target finds the stuck row via dedup and is
    folded into it as a no-op, per `_dedup_or_insert_proposal`'s "don't
    mutate an in-flight applying row" guard -- it can never re-arm it). The
    row is also invisible to `list_pending_proposal_holds`
    (`status='pending'` only) and a decide call on it raises
    `HoldAlreadyDecidedError`. The only recovery for THIS case is manual DB
    intervention: an operator running `UPDATE proposal_holds SET status =
    'apply_failed', apply_error = '<note>' WHERE id = '<hold_id>'` (the
    same terminal status a genuine target-write failure would have produced),
   after which a fresh `POST /proposals` resubmission for the same target
   works normally again. Automating this (a background reaper that
   transitions `applying` rows older than some threshold to
   `apply_failed`) is a reasonable follow-up, not yet built.
 Migration
 only in TECH-5871 (+ e2f7a91c5b34 for `applying`; + f3c9a7e2b1d4 for
 `withdrawn`/`bot`, TECH-6018); `POST /proposals`
 (submission), `GET /proposals/pending` (listing), per-bot rate limiting,
 and the deterministic auto-approval judge shipped as the follow-on
 TECH-5872/TECH-5875/TECH-5877; `GET /proposals/{id}` (sender-only status
 lookup) and `POST /proposals/{id}/withdraw` (sender-only retraction of a
 still-pending proposal) shipped as TECH-6018 (see "The proposal
 submission pipeline" below)
```

Design notes:

- `last_read_seq` per participant makes "what needs my attention" trivial and keeps
 per-message-type logic out of the board: inbox = active conversations with
 `max(seq) > last_read_seq`.
- `schema_version` on messages lets payload formats evolve without breaking history.
- Conversations expire (`expires_at`, checked lazily on direct access via
 `comms_get_conversation`). `comms_inbox` does not trigger expiry; the next
 direct touch on a conversation does.
- Rate limits (per-sender posts per conversation per hour: 30; conversation-starts per
 hour: 10) are computed from the tables. No Redis until it matters. Conversation TTL
 is 7 days.
- `bound_at` on agents tracks when each agent last registered (updated on every
 `comms_register` call, including re-registration).
- `is_shared` marks an agent that spans ownership boundaries (e.g. a bot serving
 multiple users). It is an admission-decision input (see §9), so it is frozen
 at first registration (re-registering with a different value has no effect).
 As of 2026-09-03 (TECH-6002, confirmed product decision), self-declaring `True` at
 first registration via `comms_register` requires no elevated scope beyond
 the tool's baseline `comms:write` -- an agent declaring its OWN `is_shared`
 is a self-service choice about itself, not a privilege escalation, since the
 only thing it affects is admission/risk-scoring checks involving that same
 agent. (Earlier revisions of this doc required an elevated `comms:admin`
 scope here and denied with `denied.is_shared_requires_elevated_scope`; that
 gate was removed from `comms_register`'s self-registration path only.) This
 is a separate question from `comms_set_agent_shared` and
 `comms_admin_register` below, both of which still require elevated
 authorization, though for different reasons. `comms_set_agent_shared` needs
 the elevated gate because it bypasses the registration-time freeze -- it
 corrects an EXISTING agent's `is_shared` after the fact, something
 `comms_register` itself can never do once an agent is registered, so an
 unprivileged caller there could otherwise unfreeze a value that was
 supposed to be locked. `comms_admin_register` needs the elevated gate
 because it acts on a `sub` other than the acting caller's own -- an
 unauthorized caller there really would be granting or altering
 someone/something else's privilege.
 **How admin is decided (`scopes.is_admin_caller`).** An agent token is admin if it
 carries `comms:admin`. An interactive (Okta) token is admin if `INTERACTIVE_ADMIN_EMAILS`
 is unset (legacy: every interactive user), or if its verified `email` claim (not
 `preferred_username`, not `sub`) is on that comma-separated list and `email_verified`
 is not `false`. Set but blank means no interactive admin (fail closed). The env var is
 read on every call. A non-admin interactive caller gets the same `access_denied` as a
 non-admin agent. Limitation: scope enforcement still bypasses interactive callers, so
 non-admin Okta users keep using ordinary tools and can write as their own identity.
 `comms_register` itself never overwrites an existing agent's `is_shared` on
 re-registration (a re-registration presenting a different value is a no-op,
 audited as `agent.reregister_is_shared_ignored`) -- the freeze holds against
 the agent's own self-reported claims. The only supported way to correct an
 existing agent's `is_shared` is the separate `comms_set_agent_shared` admin
 tool, gated on the same elevated `comms:admin` scope (or interactive/Okta
 caller); a caller without it gets `denied.set_shared_requires_elevated_scope`
 (audit-log reason key only). This keeps the guarantee `is_shared` is meant to
 provide -- it cannot change as a side effect of the agent's own traffic --
 while giving an operator a deliberate, separately-audited (`agent.set_shared`)
 lever to fix a value an agent got wrong at registration. The per-message
 risk scorer (`plugins.BoundaryCrossingScorer.score`, via `_score_message_risk`
 — §9 Axis 2) queries the current row on every post, not a value cached at
 conversation-open time, so flipping `is_shared` takes effect retroactively on
 already-open `asymmetric` conversations for THAT check ONLY (`internal` never
 gets this bypass, so it is unaffected either way): correcting a
 wrongly-`False` agent to `True` immediately grants the boundary bypass on its
 existing `asymmetric` conversations, and correcting a wrongly-`True` agent
 back to `False` immediately withdraws it, mid-conversation. This retroactive
 effect is narrower than it may sound, though: `_authorize_conversation_open`'s
 pairwise-ownership admission (§9 Axis 1) — including its `internal`
 `is_shared` exclusion (TECH-5735) — runs exactly once, at conversation
 creation, so flipping the flag changes OPEN-time admission only for
 conversations opened AFTER the flip, never for ones already open. The invite
 gate (`_authorize_invite_owner_freeze`) is different: its owner-set
 equality/subset check is governed entirely by `Conversation.owner_snapshot`,
 frozen at open time, so THAT part is unaffected by the flag at any time — but
 its `is_shared` exclusion (TECH-5735, same rule as Axis 1) reads the
 TARGET's current `is_shared` value live, at invite time, not a value frozen
 at conversation-open. So correcting a target agent's `is_shared` from
 `False` to `True` after a conversation already opened does retroactively
 block that agent from being invited into it later, even though it does
 nothing to participants already admitted before the correction.
- `agents.status` (`active`/`suspended`) has always been part of the schema but,
 before TECH-5736, no code path ever wrote `"suspended"` -- `comms_deregister_agent`
 closes that gap. It follows the identical admin-gate shape as `comms_set_agent_shared`:
 gated on the caller's `comms:admin` scope (or interactive/Okta caller), a caller
 without it gets `denied.deregister_requires_elevated_scope` (audit-log reason key
 only), and a successful transition is audited as `agent.deregistered` with the
 previous status in the detail. Idempotent (deregistering an already-suspended agent
 is a no-op write, still audited) and deliberately one-directional: there is no
 reactivate tool -- calling `comms_register` again for a suspended `sub` is refused
 (`agent_suspended`), not treated as a reactivation request (see §2). `status` still
 carries no *admission-decision* semantics (see §2) -- it is not read by
 `may_assign` or either ownership-boundary check -- but it IS now a live gate on a
 specific, narrow set of paths: a suspended agent cannot be the acting caller of
 `register_agent`'s re-registration branch (denied outright, above), cannot be the
 target of `start_conversation`/`invite` (pre-existing checks these guards made live
 for the first time), and drops out of `comms_lookup_agent_by_email`'s directory
 lookup. It is a full kill switch on the caller's OWN identity: `_resolve_caller_agent`
 (the helper the ten messaging/query tools use to resolve the CALLER's own board `Agent`
 row from the token) raises `agent_suspended` for any suspended caller, which blocks all ten tools
 that call it -- including the read-path tools, `comms_inbox`/`comms_get_conversation`/
 `comms_list_conversations`. A suspended agent's still-valid token cannot use ANY of
 them, read or write, even for a conversation it already belongs to: once
 `comms_deregister_agent` suspends an identity, that identity is fully cut off from
 acting on the board under its own name, which is the point of a kill switch. The one
 documented exception is `comms_deregister_agent` itself: its OWN caller authenticates
 via `_require_identity` (which only resolves the caller's `sub` from verified token
 claims, with no `agents.status` lookup at all), not `_resolve_caller_agent` --
 `comms_deregister_agent` looks up its TARGET agent directly by `agent_id`
 (`service._find_agent_by_id`), so a suspended agent is never the thing
 `_resolve_caller_agent` would need to resolve on this path. That means an admin whose
 own agent happens to be suspended can still deregister someone else; it is a
 deliberate, narrow exception (admin authorization here rides on the token's scope/
 interactive-caller status, not on the admin's own `agents.status`), not a bug.
- **Archiving a conversation (`comms_archive_conversation`, TECH-5887)**: sets
 `conversations.archived_at`, a whole-conversation action symmetric across
 every CURRENTLY `active` participant -- not gated to the conversation's
 `owner` role or its `created_by` agent, unlike, say, tightenable `invite`
 policy (§10/`may_invite`). Deliberately orthogonal to `state`/
 `CONVERSATION_STATES`, not a fifth state value in that CHECK constraint: a
 conversation can be archived while `active`, `completed`, `canceled`, or
 `expired`, and archiving never runs a `resulting_conversation_state`
 transition or interacts with `is_message_legal` (§4's state machine).
 Only two things key off `archived_at`:

  - `comms_invite`, `comms_post_message`, and `comms_accept` all deny with
    the specific `ConversationArchivedError` (`conversation_archived`) once
    it is set -- not the uniform `AccessDeniedError`, and not folded into
    `InvalidConversationStateError`, since the caller already has
    legitimate read access to the conversation and there is nothing to
    enumerate by naming the real cause (same non-enumeration reasoning as
    `InvalidConversationStateError` itself, exceptions.py). `comms_accept`
    is included alongside the two write tools by deliberate judgment call:
    accepting a pending invite admits a brand-new ACTIVE participant with
    full retroactive history read, the same kind of event a fresh invite
    is, just completed by the invitee -- so a pending invite sent BEFORE
    archiving becomes permanently un-acceptable once the conversation is
    archived. `comms_decline_invite` is deliberately UNAFFECTED (declining
    only ever narrows access, never grants it), so a stale pending invite
    on an archived conversation can still be cleanly declined, just not
    accepted.
  - Archiving never hides history or per-conversation access
    (`comms_get_conversation`, `comms_inbox`, `comms_get_hold_status`,
    via the shared `service._conversation_dict` projection) -- archiving is not
    a delete or a redaction; every past message stays exactly as readable as before,
    and every projection gains `"archived"`/`"archived_at"` fields so a caller
    can always tell. It does remove the conversation from the default
    `comms_list_conversations` browse listing, recoverable via
    `include_archived=true`.

 Idempotent: archiving an already-archived conversation succeeds silently
 (no error, no audit row, `archived_at` NOT bumped to now) rather than
 raising -- the simplest, safest default given archiving takes no
 parameters and has no state to disagree about across two callers. One-
 directional by design, mirroring `comms_deregister_agent`'s own
 one-directional shape (§5 above): there is no "unarchive" tool in v1, so a
 mistaken archive has no in-band recovery -- add a reactivation path later,
 with its own authorization gate, if a real need for one arises.

- `conversations.name` (TECH-6120) is an optional human-readable label, settable at
 `comms_start_conversation` time and renameable afterward via
 `comms_rename_conversation` (see §4). Nullable with **no synthesized
 default**: an omitted name stays `NULL` rather than being derived from the
 participant set, which would go stale the moment `comms_invite`/`comms_leave`
 changes membership. `_conversation_dict` (the shared projection behind
 `comms_get_conversation`, `comms_list_conversations`, and both halves of
 `comms_inbox`) always emits the `"name"` key, `null` when unset -- never
 omits it. Capped at 120 characters (`schemas.MAX_CONVERSATION_NAME_LENGTH`,
 deliberately tighter than `MAX_DISPLAY_NAME_LENGTH`) and validated by the
 single shared `service.validate_conversation_name` (stripped, non-empty,
 no ASCII control characters) -- called from both the tool layer and
 `start_conversation`/`rename_conversation` themselves, so tightening the
 rule in one place tightens it everywhere. This is a new free-text field;
 see §8 invariant 3 for the carve-out it required.

- **Extending a conversation (`comms_extend_conversation`, TECH-6195)**: updates
  `conversations.expires_at`, a whole-conversation action symmetric across
  every CURRENTLY `active` participant (`may_extend`), mirroring
  `comms_archive_conversation`. Gated to active participants only;
  non-participants, `invited`, and `left`/`declined` participants receive the
  uniform `AccessDeniedError`. Key rules and behaviors:
  - **Extend-only with rolling 90-day ceiling**: new expiry must satisfy
    `new_expires_at - now() <= MAX_CONVERSATION_TTL` (90 days, reusing the
    creation ceiling constant); exceeding this raises `InvalidExtendError`
    (mapped to `invalid_request: ...` at the tool layer).
  - **No shortening**: rejects with `InvalidExtendError` (mapped to
    `invalid_request: new expires_at must be greater than current expires_at`) when
    `new_expires_at <= conversation.expires_at`. Also requires
    `new_expires_at > now()`.
  - **Parameterized**: accepts either an absolute ISO 8601 timezone-aware
    `expires_at` or relative `extend_by_days` (1..90), where `extend_by_days` is
    computed relative to `max(current expires_at, now())` (so extending a
    lapsed conversation by N days means N days from now, not from the stale past
    deadline). Exactly one must be provided; parameter violations raise
    `InvalidExtendError` (or tool-layer pre-checks), consistently prefixed with
    `invalid_request: `.
  - **Resurrection**: extending an `expired` conversation (or an `active` one
    past its deadline, which lazily flips to `expired` on touch) extends its expiry
    AND resurrects `state` back to `"active"`, making it postable again and
    causing it to reappear in default `comms_list_conversations` listings.
  - **Rejections**: extending a `completed` or `canceled` conversation is
    rejected with `InvalidConversationStateError` -- `comms_reopen_conversation`
    (TECH-6442, below) is the actual recovery path for those two states;
    extend only ever resurrects an `expired` conversation. Extending an archived
    conversation (`archived_at IS NOT NULL`) is rejected with
    `ConversationArchivedError` (`denied.archived.extend`). Validation-class
    failures (shortening, non-future expiry, TTL ceiling, invalid parameter
    combination) are rejected with `InvalidExtendError` (mapped with
    `invalid_request: ` prefix at the tool boundary).
  - **Non-idempotent**: unlike `comms_archive_conversation`, repeating an extend
    with an unchanged `expires_at` fails the "reject shortening/same value" check.
  - **Audit**: logged under `conversation.extend` with `previous_expires_at`,
    `new_expires_at`, `previous_state`, and `resurrected: bool`. If resurrecting
    an `active`-but-past-deadline conversation, lazy expiry emits a
    `conversation.expire` audit row immediately followed by `conversation.extend`.

- **Reopening a conversation (`comms_reopen_conversation`, TECH-6442)**: resurrects
  a `completed`/`canceled`/`expired` conversation back to `active`, closing a real
  usability gap -- until this tool existed, a single `confirm`/`task_complete`
  (-> `completed`) or `task_decline`/`task_cancel`/an all-members `decline` cascade
  (-> `canceled`) permanently bricked a long-lived coordination conversation with
  no in-band recovery path. Complements `comms_extend_conversation`, which
  resurrects ONLY an `expired` conversation and explicitly rejects
  `completed`/`canceled`. Key rules and behaviors:
  - **Owner-only (`may_reopen`)**: unlike `comms_archive_conversation`/
    `comms_rename_conversation`/`comms_extend_conversation`'s "any CURRENTLY
    `active` participant", reopen requires the caller to be the conversation's
    `owner`-role participant AND currently `active` -- the uniform
    `AccessDeniedError` otherwise. This is the only board operation that
    REVERSES another participant's own explicit terminal decision (an
    owner-only `task_cancel`, or a member's `task_decline`/`decline`), so the
    reverser is deliberately pinned to the single participant with the durable
    interest in the conversation, not opened up to "any active member" the way
    archive/rename/extend are.
  - **Roster untouched**: reopening restores the conversation only, never
    participant statuses -- a participant who posted `decline` stays `declined`
    (still cannot post, still cannot be re-invited, since `comms_invite` refuses
    any target with an existing participant row in any status). A conversation
    canceled by a decline cascade can be reopened without overriding anyone's
    consent, but may leave the owner alone with no posting counterparty;
    `active_participant_count` in the response surfaces that.
  - **Expiry handling**: at most one of `expires_at`/`extend_by_days` may be
    supplied (unlike `comms_extend_conversation`, where exactly one is
    required) -- reopening with NEITHER is legal when the existing `expires_at`
    is still in the future (left unchanged). If NEITHER is supplied and the
    existing `expires_at` has already lapsed -- always true for an `expired`
    conversation -- `InvalidExtendError` is raised
    (`reopening a lapsed conversation requires expires_at or extend_by_days`),
    since reopening to a stale deadline would produce a conversation that
    re-lapses on its very next touch. When either is supplied, it is validated
    by the exact same `_resolve_extended_expires_at` helper
    `comms_extend_conversation` uses (extend-only, strictly future,
    `MAX_CONVERSATION_TTL`-bounded) -- the two tools cannot drift on these
    rules.
  - **Rejections**: reopening a genuinely `active` conversation is rejected
    with `InvalidConversationStateError` (`denied.bad_state`,
    `message_type="reopen"`), not treated as a no-op. This is NOT the same
    as an `active` conversation whose deadline has already lapsed: the
    participant-load step's own lazy-expiry check flips such a row to
    `expired` before this check runs, so it is accepted, not rejected.
    Reopening an archived conversation is rejected with `ConversationArchivedError`
    (`denied.archived.reopen`), checked AFTER the owner-only auth gate (so a
    non-owner learns nothing about the conversation's archived status) and
    BEFORE the state check.
  - **Non-idempotent**: a second reopen of the now-`active` conversation fails
    the state check above.
  - **Audit**: logged under `conversation.reopen` with `previous_state`,
    `new_state`, `previous_expires_at`, `new_expires_at`, and
    `expires_at_changed: bool`.

- **On-behalf-of registration (`comms_admin_register`)**: `comms_register` always
 derives `sub` from the CALLING token's own verified identity (§4's "owner
 identity ... never accepted as a parameter" invariant) -- by design, nothing can
 register or claim an identity that isn't its own token's, even with `comms:admin`
 scope. As of TECH-6002, self-declaring `is_shared=True` at first registration no
 longer requires `comms:admin` -- a bot with a `comms:write`-scoped credential can
 set its own `is_shared` the moment it calls `comms_register` itself. That leaves
 a narrower, but still real, gap: a platform provisioning a new bot (e.g. minting
 an Arc bot's board credential before the bot itself has ever spoken to this
 board, and so has no token of its own yet with which to self-register) needs to
 create that bot's board row -- including `is_shared` -- on its behalf, and the
 only workarounds without a dedicated tool are both bad -- granting the bot's own
 permanent credential `comms:admin` (an ordinary bot has no legitimate reason to
 hold a scope that lets it register/re-authorize OTHER agents on this board --
 doing so turns every such bot's credential into a full admin-capability leak
 risk), or minting a throwaway token impersonating
 the target `sub` just to make one self-registration call. This is a genuinely
 different scenario from an agent self-declaring its own `is_shared` -- the
 target `sub` here has never authenticated or registered itself at all.
 `comms_admin_register`
 (`service.admin_register_agent`) closes this properly: an explicit, audited,
 on-behalf-of FIRST registration for a `sub` other than the caller's own, gated on
 the identical `comms:admin`-or-interactive-caller check as
 `comms_set_agent_shared`/`comms_deregister_agent` (denied callers get
 `denied.admin_register_requires_elevated_scope`, audit-log reason key only).
 Structurally different from both existing tools: unlike `comms_register`, it is
 never an upsert -- `sub` must not already have a board row of ANY status, or it
 fails with `already_registered` (`exceptions.AgentAlreadyRegisteredError`,
 specific and client-safe: the caller supplied this exact `sub` on purpose, so
 confirming it's already registered discloses nothing new; audited as
 `denied.agent_already_registered`, `actor_sub` the PRIVILEGED CALLER); unlike
 `comms_set_agent_shared`, it is a genuine first registration, not a correction to
 an agent that already exists. Because the entire call already requires elevated
 authorization, `is_shared` itself needs no separate authorization check --
 unlike `comms_set_agent_shared`'s own gate, there is no less-privileged path
 through this tool for it to escalate past. (`comms_register`'s self-registration
 path has no `is_shared=True` gate of its own either, as of 2026-09-03 (TECH-6002) -- but for
 the opposite reason: there, the caller and the `sub` being registered are the
 same identity, so there is nothing to escalate past in the first place.)

 The sibling-identity-fork guard applies here too (Argus round 1, TECH-5786 PR
 follow-up) -- deliberately not omitted just because this is an on-behalf-of
 path: omitting it would reopen the exact kill-switch bypass §8 invariant 5 and
 `comms_deregister_agent`'s own docs (above) close (suspend every sibling under a
 `base_sub`, then admin-register a brand-new one to route around the
 suspension). `base_sub` here is derived from the TARGET `sub` itself
 (everything before its first `::`), not from the caller's own identity the way
 `comms_register` receives it. Denied with `identity_fork_detected`
 (`exceptions.SiblingIdentityExistsError`, audited as
 `denied.sibling_identity_exists`, `actor_sub` the PRIVILEGED CALLER) unless
 `confirm_new_identity=True` acknowledges the fork, same semantics as
 `comms_register`'s own parameter of the same name.

 **Accepted residual risk (Argus round 2, TECH-5786 PR follow-up):** because
 `confirm_new_identity=True` is now reachable through this admin surface (it
 was not, before this PR -- the provider layer never forwarded it), a
 `comms:admin` credential holder can still reconstitute access for a
 suspended `base_sub`: suspend every existing identity under it via
 `comms_deregister_agent`, then admin-register a brand-new `sub` under that
 same `base_sub` with `confirm_new_identity=True`. This does not defeat the
 guard's DEFAULT posture (an accidental fork is still caught), but a
 privileged caller can deliberately opt out of it, same as `comms_register`'s
 own self-service equivalent already allows for a caller acting on itself.
 Not detected or specially audited beyond the ordinary
 `agent.admin_registered` event (which does record `confirm_new_identity`) --
 revisit if `comms:admin` credential compromise becomes a live threat model
 concern for this board.

 `owner_sub`/`owner_email` are the one deliberate exception to §4's "never accepted
 as a parameter" rule on this tool, and only because there is structurally no
 alternative: there is no verified token for the target to derive them from (the
 target hasn't authenticated to this board yet -- that is the entire gap this tool
 closes), and this board's injected `OwnershipClient` seam is keyed by board
 `agent_id` (a UUID), which does not exist yet for a `sub` with no row -- it cannot
 resolve ownership for a not-yet-registered identity. The privileged caller
 supplies both directly, sourced from whatever ownership registry it already
 trusts for this `sub` (typically the same registry that minted the target's own
 board credential); this tool performs no verification of its own on them, the
 same trust contract `register_agent` already documents for its own token-derived
 equivalents.

 The row this tool creates is, once created, ordinary -- indistinguishable from
 one `register_agent` created directly. If the target later calls `comms_register`
 itself (its own, less-privileged credential), that hits `register_agent`'s normal
 RE-registration branch for the same `sub`: `is_shared` and `owner_sub` stay frozen
 exactly as they would for any other agent (a mismatched self-reported `is_shared`
 is ignored and audited as `agent.reregister_is_shared_ignored`, same as always) --
 this tool's admin-set values are not retroactively escalatable by the target's own
 later call. `owner_email` is the one field `register_agent` DOES overwrite on
 re-registration (see above) -- so a target's later self-registration can still
 move `owner_email` away from what this tool set, if its own token's claims (or
 `base_sub` fallback) disagree. This is not a new gap -- it is `register_agent`'s
 existing, already-documented `owner_email` mutability, unrelated to how the row
 was first created. A deployment relying on a stable admin-set `owner_email` should
 ensure the target's own later credential is minted with a matching `owner_email`
 claim. A successful on-behalf-of registration is audited as `agent.admin_registered`,
 with `actor_sub` set to the PRIVILEGED CALLER (not the target `sub`) -- unlike
 `agent.register`'s audit trail, where `actor_sub` is always the registering
 identity itself -- so the audit trail unambiguously records who registered which
 identity on whose behalf.

Wake tables (TECH-9905; schema and rule storage only, nothing hooks message delivery yet):
`wake_rules` (per-agent rules, nullable `match_*` columns where NULL matches anything,
`action` wake|poll, `priority` where the highest enabled matching rule wins and a newer
`created_at` breaks a tie; one catch-all per agent, priority 0, always enabled, created
lazily; rules are never deleted, only set `enabled = false`), `wake_sessions` (one
open-conversation row per agent and conversation, reopened by UPDATE), `wake_events` (one
row per recipient per delivered message or invite; its `id` is the event ID sent to
receivers; unique per recipient, conversation and seq for messages; status
`suppressed` marks an event the loop guard held back, docs/WAKE-EVENTS.md section 8.1) and `wake_targets`
(per-agent delivery URL plus encrypted secret). Rule storage and evaluation live in
`wake_rules.py`. Admins can list wake events by status and requeue a failed or dead one
(`comms_admin_wake_events_list`, `comms_admin_wake_event_requeue`, TECH-9913; audited as
`wake_event.requeued`); logic in `wake_admin.py`.

## 6. Message schemas (two-axis model)

Strict Pydantic (`extra='forbid'`), timezone-aware datetimes only, enum-coded reasons,
**no free-text fields anywhere except `note`, `instruction_share`'s doc-backed kinds,
and `docs`'s summary**
(TECH-5822 — the `instruction_share` `kind`, not `text` itself, is drawn from a closed
`InstructionKind` enum; `text` is bounded by `max_length` and verified downstream
against a canonical per-kind hash, so it is bounded, pre-approved free text, not an
open channel. TECH-5998 — `docs`'s `summary` is sender-authored free text gated by
the pluggable `plugins.DocsVerifier` seam instead, which must confirm it is
grounded in the cited document(s) and clean of site data before the message can
even reach the ordinary approval pipeline). All types legal only in `state=active`.

The `boundary_safe` column (below) no longer exists as a schema field (TECH-5389):
which types can cross an ownership boundary is now scorer-private policy
(`plugins.BoundaryCrossingScorer.BARRIER_SENSITIVE_TYPES`), and a "sensitive" type
crossing a boundary no longer denies the send — it diverts to a human-approval hold
(§9's retitled Axis 2). The table's "sensitive?" column names what used to be
`boundary_safe=False`.

| Type | sensitive? | Payload | Semantics |
|---|---|---|---|
| `availability_request` | no | window {start,end}, duration_min, modality(video\|phone\|in_person), priority, constraints[] (enum-coded) | opens scheduling negotiation |
| `availability_response` | no | slots[{start,end,preference 0..1}] max 10, or none_available+reason | **`preference` is the product**: judgment crosses the boundary, never calendar data |
| `counter_proposal` | no | same slots shape | iterate on slots |
| `confirm` | no | slot {start,end} | transitions conversation → `completed`. Booking itself is EA-side. Recoverable (owner-only) via `comms_reopen_conversation` (TECH-6442) |
| `decline` | no | reason (enum) | sets sender's participant status to `declined`. All non-owners declined → conversation `canceled`, recoverable (owner-only) via `comms_reopen_conversation`, though the declining sender's own participant status stays `declined` |
| `needs_clarification` | no | about_seq | pause signal. A human/EA needs to weigh in |
| `task_assign` | no | action (enum), scheduling params | opens task-coordination; structured spec, no free text |
| `task_report` | no | progress (enum), optional note_ref | non-terminal status update from assignee |
| `task_complete` | no | _(minimal)_ | transitions conversation → `completed`. Recoverable (owner-only) via `comms_reopen_conversation` |
| `task_decline` | no | reason (enum) | member-only; transitions conversation → `canceled`. Recoverable (owner-only) via `comms_reopen_conversation` |
| `task_cancel` | no | reason (enum) | owner-only; transitions conversation → `canceled`. Recoverable (owner-only) via `comms_reopen_conversation` |
| `note` | **yes** | text (string) | free-text note; posts immediately unless it would cross a boundary, in which case it is held for human approval (never denied for that reason alone — see §9) |
| `instruction_request` | no | kind (closed `InstructionKind` enum) | a newly-onboarding/handed-off agent's request for one of a fixed set of startup/handoff instructions; no content, so not boundary-sensitive |
| `instruction_share` | **yes** | kind (`InstructionKind`) + exactly one of text (doc-backed kinds, 1-20000 chars) or link (link-backed kinds, `https://` URL, 1-2048 chars), per `kind`'s group | pre-defined instruction content, never arbitrary text; same posts-immediately-unless-crossing-a-boundary behavior as `note`. Content verified downstream (agent-comms-approvals' `RHAutoApprover`): doc-backed `text` against a canonical per-kind hash, link-backed `link` against a deployment-side allowlist — a mismatch always escalates to a human, never auto-clears |
| `docs` | **yes** | summary (1-5000 chars, free text) + citations (1-5 `{account_id, document_id, filename}`) | cited-summary sharing (TECH-5998); never the raw document. Gated by the pluggable `plugins.DocsVerifier` seam BEFORE the ordinary approval pipeline even sees it: the verifier must open every cited document, confirm the summary is actually grounded in it, and confirm it's clean of site-identifying data — only then does it proceed to `_check_boundary_crossing` like any other barrier-sensitive type. The default `RejectAllDocsVerifier` fails closed; a real verifier is a deploy-side concern, same split as `instruction_share`'s canonical-hash/allowlist checks |
| `conversation_opened` | no (exempt) | reason (enum, fixed `"pending_approval"`) | service-synthesized-only marker; never legal as a caller-supplied `message_type` (`denied.system_message_type`); the seq-1 message of a conversation whose real opener was diverted to a hold (§9) |

## 7. MCP tool surface

All tools enrolled in the fail-closed `TOOL_SCOPES` catalog (registry-parity enforced
by test). AXI conventions: compact structured returns, `total_count`/`has_more`,
explicit empty states. `comms_list_conversations` deliberately omits
`total_count`: it would need a second `SELECT COUNT(*)` replaying the same
filter predicates, and `has_more`/`next_cursor` are sufficient for its
scroll-to-load-more use case. Proposal listings (`proposals_list_pending`,
`proposals_list_history`) provide pagination through either default `order="created_at"`
(returning `has_more` without `next_cursor`) or `order="log"` (incremental feed
ordered by commit-ordered per-bot `log_seq`, returning an opaque `next_cursor`
watermark; `since` requires `order="log"`).

| Tool | Scope | Notes |
|---|---|---|
| `comms_whoami` | comms:read | caller identity/scopes; `agent_token_verifier` is the caller's exact server-configured verifier name/import path for service tokens, or null for interactive callers or missing/invalid/blank stamps; also returns `status` (one of `"active"`, `"suspended"`, `"not_registered"`) via a best-effort DB lookup, always present when the DB is reachable regardless of registration state -- omitted only if the DB is unreachable (this tool remains usable as an auth-only diagnostic either way). When registered, also returns min/max_schema_version. When sibling identities exist under the caller's base_sub, also returns `other_identities` (each sibling's `agent_key`/`sub`/`display_name`/`status`); if the caller's own `status` is `"suspended"` or `"not_registered"` and exactly one sibling is `"active"`, also returns `suggested_agent_key` naming that sibling's key, or `suggested_bare_identity: true` when that one active sibling is instead the bare base_sub identity itself (no `agent_key`). If the caller's own `status` is unusable and at least one sibling is `"active"` (not gated to exactly one, TECH-6461), also returns `active_identity_candidates` (every active sibling as `{agent_key, display_name, is_bare_identity}`) and `guidance`, an instructional string telling the caller to pick the matching candidate and retry -- with an explicit warning not to pass the literal string `"None"` for a bare-identity candidate (retry `whoami()` with no `agent_key` argument instead) |
| `comms_register` | comms:write | idempotent self-provisioning: display_name, accepted_types (optional, max 20/100 chars each; `[]`/omitted-on-first-registration accepts every message type including future ones, but omitted-on-RE-registration preserves the agent's current value instead of resetting it -- see §9's "Capability gate" section for the full three-way semantics), min/max_schema_version (default 1/1, for schema-version capability negotiation); `is_shared=True` on first registration requires no additional scope, since it's the caller declaring its OWN `is_shared` (see §5); rejects a new sibling row under the same base identity (`identity_fork_detected`) unless `confirm_new_identity=True`, and rejects a new row whose `display_name` collides with an existing active agent's (`display_name_collision`, not bypassable by `confirm_new_identity` -- DB-enforced race-free via a `UNIQUE` partial index, see §5) |
| `comms_set_agent_shared` | comms:write | admin override of an existing agent's `is_shared`, since `comms_register` freezes it against the agent's own re-registration; additionally requires comms:admin OR an interactive caller on `INTERACTIVE_ADMIN_EMAILS` when that variable is set, otherwise any interactive caller (see §5) |
| `comms_deregister_agent` | comms:write | sets an existing agent's `status="suspended"`; additionally requires comms:admin OR an interactive caller on `INTERACTIVE_ADMIN_EMAILS` when that variable is set, otherwise any interactive caller (see §5); one-directional by design -- no reactivate tool. Because it is one-directional, suspending an identity here is exactly what makes the sibling-fork check's "all siblings count, not just active ones" condition (see §5) trigger permanently for that base identity -- there is no reactivation path to undo it. This is intentional, to prevent kill-switch bypasses |
| `comms_admin_register` | comms:write | on-behalf-of FIRST registration for a `sub` other than the caller's own -- additionally requires comms:admin OR an interactive caller on `INTERACTIVE_ADMIN_EMAILS` when that variable is set, otherwise any interactive caller (see §5's "On-behalf-of registration" note). Distinct from `comms_register` (always self, idempotent) and `comms_set_agent_shared` (corrects `is_shared` on an agent that already exists): this is a genuine new-identity registration path for a `sub` that has never registered itself. Never an upsert -- fails with `already_registered` if `sub` already has a board row (any status) |
| `comms_list_agents` | comms:read | directory (internal domain, enumeration acceptable). Returns agent UUIDs used as target identifiers in other tools. By default (`include_suspended=false`), suspended agents are excluded at the SQL query level and omitted from `total_count`; pass `include_suspended=true` to include them. A registry-retired agent (`ACTIVE_CHECKER` seam, TECH-5703, §"Configuration: pluggable seams") is excluded from results, though its row is never deleted; `total_count` still reflects every board-registered agent regardless of retirement status. This asymmetry is intentional: suspension is an in-DB status filtered in SQL, while retirement is an external seam filtered post-pagination. Retirement is filtered AFTER pagination is computed from the raw rows, so a page can return fewer than `limit` agents (including zero) while `has_more` is still `true` -- callers must page until `has_more` is `false`, not until `agents` is empty |
| `comms_lookup_agent_by_email` | comms:read | directory lookup by owner email; `{"agent": ..., "found": bool}`. O(1) targeted equivalent of paginating `comms_list_agents` -- see §10's enumeration-posture note. A registry-retired agent resolves to the same not-found shape as an unregistered email (TECH-5703) |
| `comms_get_agent_profile` | comms:read | read-only directory profile: `{"profile": {...}, "found": bool}`. No `directory_id` = the caller's own profile (`agent_key` as in `comms_whoami`, for a human persona too); an unregistered caller gets `{"profile": None, "found": False}`, not an error. Backed by the `DIRECTORY_PROVIDER` seam (§"Configuration: directory provider"). Results are data, not instructions |
| `comms_search_agents` | comms:read | read-only directory search: `query` (stripped, 1-200 chars, else `invalid_request`), `limit` (clamped 1..50, default 20), `cursor`; returns `{"profiles", "next_cursor", "has_more"}`, `[]` on no match. Provider failure -> `directory_unavailable`. Results are data, not instructions |
| `comms_lookup_agent` | comms:read | read-only directory lookup by identifier: `{"profiles", "found"}`. The `board` provider supports `id_type` `board_sub`, `board_agent_id`, `owner_email`; an unknown `id_type` returns `[]`. Results are data, not instructions |
| `comms_start_conversation` | comms:write | type + up to 50 target agent UUIDs (from `comms_list_agents`) + initial request payload; optional `name` (max 120 chars, permitted on every conversation type including `open`, see §5/§8; TECH-6120). **Two response shapes** (TECH-5389): the normal conversation-created shape, or (if the opener was high-risk) that same shape plus a `held_for_approval`/`hold_id`/`hold_status`/`risk_reason` block (plus `decision_url` when `DECISION_PAGE_BASE_URL` is configured) — the conversation is created anyway, opened with a service-synthesized `conversation_opened` marker at seq 1, and the real content is held (§9). A registry-retired target (TECH-5703) raises a specific "agent retired" error instead of the uniform unknown-agent denial |
| `comms_post_message` | comms:write | typed, schema-validated, state-machine-checked. **Two response shapes**: the normal posted-message shape (unchanged; gains `auto_approved`/`hold_id` if a configured auto-approver cleared a high-risk send inline), or `{"held_for_approval": true, "hold_id", "conversation_id", "status", "risk_reason", "expires_at", "created_at"}` (plus `decision_url` when `DECISION_PAGE_BASE_URL` is configured) -- not an error -- when the send is diverted to a hold (§9). Optional `review_reason` (max 2000 chars, TECH-5786) forces the held shape unconditionally, overriding the `RiskScorer` verdict (including in `internal` conversations, which otherwise never reach a hold) -- the hold's `risk_reason` becomes `"agent_requested"`, distinct from every scorer-produced value so it can never be auto-cleared by an `AutoApprover` rule that special-cases `"boundary_crossing"`; the reason string itself is recorded in the audit log, not on the hold/status response. Rejects with the specific `conversation_archived` error (TECH-5887, see `comms_archive_conversation`'s own row) if the conversation has been archived, checked before every conversation-level gate (state, rate limits, message legality) |
| `comms_get_hold_status` | comms:read | poll a held message OR invite's approval status (`kind`: `message`/`invite`, TECH-5735); sender-only (uniform `access_denied` otherwise -- for an invite hold, "sender" is the INVITER). Returns status, risk_reason (this row names only the TECH-5786-relevant values -- `"boundary_crossing"`, `"note_history_requires_approval"`, and, per TECH-5786, `"agent_requested"` when the sender forced the hold via `comms_post_message`'s `review_reason` rather than a genuine scorer verdict; see §5's `audit_log` row for the complete set including `"open_conversation"`), timestamps, and (once decided) `decision_reason` plus, for `kind=message`, `message_id`/`message_seq` (present whenever `message_id` is set on the hold row -- only ever set at message-creation time on the approve/auto_approve path, never on reject/expiry), or for `kind=invite`, `target_agent_id` (always present, not gated on decision) and `participant_status` (present whenever a `Participant` row exists for the target, including a `rejected` hold whose target was admitted via a different path -- not gated on this hold's own decision). **Deliberately the only MCP-side surface for this pipeline** -- approve/reject/list-pending are non-MCP HTTP endpoints (§9), by design: an agent must never be able to approve its own high-risk content (or its own invite), so there is no MCP tool that could even attempt it |
| `comms_get_conversation` | comms:read | combined read: conversation + participants + messages. The in-window band and the context band (see TECH-6197 below) are each independently capped at `MAX_MESSAGES_PER_GET_CONVERSATION` (500), bounded by an automatic 256 KiB serialized message-page budget (`MAX_BYTES_PER_GET_CONVERSATION`, TECH-9595); context gets leftover budget; returns additive `page_truncated_by_bytes` (distinct from context truncation); oversized single message returned intact as a singleton. Advances caller's `last_read_seq` when in-window messages are returned and the page's own max seq exceeds the current cursor. When `has_more` is `true`, continue with `since_seq=page_max_seq` (the returned page's own max seq) -- NOT `since_seq=last_read_seq`, which is the caller's persisted cursor and can already be ahead of a page being re-read at a lower `since_seq` (TECH-5377). For an `invited` (not yet accepted) caller, returns metadata only: no messages, `has_more` always `false`, plus `invited_by` (the agent ID that invited the caller, whether named at `comms_start_conversation` time or added later via `comms_invite`). `participants.invited_by` is nullable at the schema level with no `CHECK` constraint tying it to `status`; both current code paths that create an `invited`-status row always set it, a code-level convention only, not a schema-enforced guarantee -- the service layer's own defensive `if participant.invited_by else None` reflects that (Argus round-5 SUGGESTION: an earlier version of this row overstated it as unreachable). **TECH-6197 -- `since`/`context_hours` default window (breaking change)**: `since_seq` is a *cursor* (continuation token); `since` (a timezone-aware ISO 8601 timestamp) and `context_hours` (int, default 24, `0..168`) are an orthogonal *timestamp* filter layered underneath, AND'd with any explicit `since_seq`. Resolution: explicit `since` → used directly; `since_seq` explicit but `since` omitted → no timestamp bound at all, identical to pre-TECH-6197 full-history-from-that-seq behavior (this is how pagination continuation stays unchanged); BOTH omitted (a plain, argument-free call) → a new default is applied automatically, `since = now() - 72h` -- **this is a breaking change**: such a call used to return the entire history from the beginning, and now returns only the last 72 hours (plus context, below) instead; pass an explicitly old `since` (e.g. the Unix epoch) to get true full history on a fresh call. `since_was_defaulted` in the response distinguishes all three states: `true` means the 72h default was applied (both omitted); `false` with `since` present in the request means an explicit `since` was honored; `false` with `since` absent means a `since_seq`-only continuation call with no timestamp concept at all. **Anchor-triggered context**: context is suppressed whenever `since_seq` is explicitly provided by the caller, even when `since` is ALSO explicitly provided -- explicit `since_seq` (any value, including `0`) is the sole signal that this is a continuation/pagination call, and no context band is ever pulled on that path; context only applies when `since_seq` is entirely omitted (whether `since` is explicit or defaulted). Whenever a timestamp bound is in effect (explicit `since` or the 72h default) and `since_seq` was omitted, if the resulting in-window set (`created_at >= since`) is non-empty, messages in the `context_hours`-wide band immediately before it (`since - context_hours <= created_at < since`) are additionally included and flagged `"context": true` (in-window messages carry no `"context"` key); if the in-window set is EMPTY, no context band is pulled and no messages are returned at all. Example with the 72h/24h defaults: messages at 70h-ago and 74h-ago -- both returned, 74h-ago flagged `context: true` (70h-ago anchors the `[72h, 96h)` context band that includes it); messages at 74h-ago and 76h-ago -- neither returned (nothing anchors a context pull). `has_more`/`page_max_seq`/`page_truncated_by_bytes` reflect only the in-window page, never the context messages |
| `comms_inbox` | comms:read | active conversations with unread messages, **plus pending invites awaiting accept/decline**. Each list capped (`MAX_UNREAD_CONVERSATIONS_PER_INBOX`/`MAX_PENDING_INVITES_PER_INBOX`, both 100) with a `*_has_more` flag; `total_count` is always a true count, unaffected by either cap -- computed via a real `COUNT(*)` only when that half's own list was actually truncated, otherwise the (untruncated) list's own length already IS the true count. **Default filtering, both opt-outable per call**: `include_own_messages` (default `false`) excludes the caller's own posted messages from counting toward "unread"/`unread_count`/`latest_message` -- `comms_post_message` never advances the sender's own `last_read_seq` (only `comms_get_conversation` does), so without this filter a caller's own just-sent message would echo back as "unread" on its very next `comms_inbox` call; `include_read` (default `false`) additionally surfaces active conversations with no qualifying unread message at all (`unread_count=0`, `latest_message` falls back to the conversation's true latest message) -- these are conversations the original tool never returned, so `include_own_messages=true` ALONE (not combined with `include_read=true`) is the faithful reproduction of this tool's original, unfiltered behavior; adding `include_read=true` is a strict superset of it. **Known gap**: no cursor -- if either cap is hit, there is currently no tool-level way to page through the remainder (`comms_list_conversations` filters by the CONVERSATION's state, not participant status, so it can't isolate just the overflowed set either) |
| `comms_list_conversations` | comms:read | paginated conversation list, filterable by `role`, `type`, `state`, and `name` (case-insensitive substring match against `conversations.name`, max 120 chars; `query` is accepted as an alias, mutually exclusive with `name` so passing both is rejected); both `invited` and `active` participant statuses included. A `NULL` conversation name is excluded whenever a name/query filter is active (including when the filter is an empty string, which behaves like a SQL `LIKE '%'` match across non-null names but still excludes `NULL`s). By default excludes archived conversations (`include_archived=false`) and expired conversations (`include_expired=false`); pass `include_archived=true` to include archived conversations, and `include_expired=true` or an explicit `state="expired"` to surface expired ones |
| `comms_accept` | comms:write | flips caller's participant status `invited → active`. Grants history read and posting rights from this point. Rejects with the specific `conversation_archived` error (TECH-5887, see `comms_archive_conversation`'s own row) if the conversation has been archived, even for an invite sent before archiving -- accepting admits a brand-new active participant with full retroactive history read, the same outcome archiving is meant to close off; `comms_decline_invite` is unaffected |
| `comms_decline_invite` | comms:write | declines a pending invite: terminal, no access is ever granted. Requires caller to currently be `invited`. Distinct from `comms_leave` (which covers already-`active` members), keeping the audit trail clean |
| `comms_invite` | comms:write | adds a target as `invited` (not `active`); a registry-retired target (TECH-5703) raises the same specific "agent retired" error `comms_start_conversation` does. `internal` additionally never admits an `is_shared` target (TECH-5735, §9 Axis 1). **Two response shapes**, same convention as `comms_post_message`: the normal invited-participant shape (`conversation_id`, `target_agent_id`, `status`, `invited_by`, plus `auto_approved: true` + `hold_id` when an `AutoApprover` cleared an invite hold inline rather than this being the ordinary no-hold path), or — if the conversation already has any `note`, `instruction_share`, or `docs` history (`plugins.BARRIER_SENSITIVE_TYPES`, TECH-5735/TECH-5822/TECH-5998) — `{"held_for_approval": true, "hold_id", "conversation_id", "status", "risk_reason", "expires_at", "created_at"}` (plus `decision_url` when `DECISION_PAGE_BASE_URL` is configured) (§9 Axis 1's free-text invite-approval rule) — admitting a new participant grants it full retroactive history read the moment it accepts, so that requires human approval first, same as a high-risk message does. Rejects with the specific `conversation_archived` error (TECH-5887, see `comms_archive_conversation`'s own row) if the conversation has been archived |
| `comms_leave` | comms:write | leave: covers already-active members |
| `comms_rename_conversation` | comms:write | set/replace `conversations.name` (required, max 120 chars; TECH-6120); any `active` participant may call it, not just the owner (same status-gated posture as `comms_invite`, see §4); does not require the conversation itself to still be `active`, and is unaffected by `archived_at` (an archived conversation can still be renamed); audited as `conversation.rename` with the previous value |
| `comms_archive_conversation` | comms:write | archive a conversation (TECH-5887): sets `archived_at`, permanently. Any CURRENT `active` participant may trigger it (symmetric across the whole conversation, not gated to owner/creator) -- distinct from `comms_leave`, which only ever changes the CALLER's own participant row. Once archived: `comms_invite`/`comms_post_message`/`comms_accept` all reject with the specific `conversation_archived` error (not the uniform denial); also blocks approving a pending hold via the HTTP approval endpoint's `decide_hold` (the hold stays `pending_human`, a human can still reject it) -- the only one of the four blocked surfaces that isn't an MCP tool. Archiving never hides history or per-conversation access (`comms_get_conversation`/`comms_inbox`, and `comms_get_hold_status`) -- archiving is not a delete or a redaction, every past message stays fully readable. It does remove the conversation from the default `comms_list_conversations` browse listing, recoverable via `include_archived=true`. Idempotent (re-archiving is a silent no-op, `archived_at` unchanged); one-directional -- no unarchive tool |
| `comms_extend_conversation` | comms:write | extend conversation expiry (`expires_at`) by an absolute datetime or relative days (`extend_by_days`, 1..90), rolling up to the 90-day `MAX_CONVERSATION_TTL` ceiling from now; any CURRENT `active` participant may trigger it; cannot shorten expiry; resurrects `expired` conversations back to `active`; rejects `completed`, `canceled`, or `archived` conversations; validation errors raise `InvalidExtendError` (mapped with `invalid_request: `); not idempotent |
| `comms_reopen_conversation` | comms:write | reopen a `completed`/`canceled`/`expired` conversation back to `active` (TECH-6442); OWNER-ONLY (`may_reopen`), unlike every other whole-conversation tool -- the only operation that reverses another participant's own terminal decision; participant statuses (e.g. `declined`) are left untouched; at most one of `expires_at`/`extend_by_days` may be supplied (neither is legal only when the existing expiry is still in the future; a lapsed expiry with neither raises `InvalidExtendError`), validated by the same `_resolve_extended_expires_at` helper `comms_extend_conversation` uses; rejects an already-`active` conversation with `InvalidConversationStateError`, and an archived one with `ConversationArchivedError` (checked after the owner-only auth gate); not idempotent |

### MCP resource surface (TECH-5903 Phase A)

Read-only companion to the tool surface above — same `comms_server` provider, same
underlying `service.py` functions, a second MCP transport (`resources/list`,
`resources/templates/list`, `resources/read`) rather than a new authorization model.
Phase A is reads only; subscribe/unsubscribe (MCP's `resources/subscribe`) is
Phase B, described below.

**Mount-prefix URI rewrite**: a resource registered in `providers/comms.py` as
`comms://agents` is exposed by the ROOT server (after `mcp.mount(comms_server,
namespace="comms")`) as `comms://comms/agents` — FastMCP inserts the mount
namespace as the URI host and shifts the original host into the path. All URIs
below are the post-mount, canonical form actually reachable by a client. The
`TestResourceScopeRegistryParity` test suite exists specifically to catch this
class of drift (a resource enrolled under its pre-mount URI would silently be
unreachable for every agent-jwt caller).

| Resource (post-mount URI) | Scope | Notes |
|---|---|---|
| `comms://comms/conversations/{conversation_id}` | comms:read | Templated. Identical read shape to `comms_get_conversation` with `since_seq=0`, including the invited-caller-gets-metadata-only rule — **except** it is called with `mark_read=False`: reading it never advances the caller's `last_read_seq`, unlike the tool for an active-membership caller (neither path advances it for an `invited` caller either way, since there is nothing to mark read). An MCP resource read is conventionally idempotent/cacheable and may be silently re-fetched by a client (and, once a subscribe/unsubscribe phase lands, re-fetched on every notification); advancing the read cursor as a side effect of a passive read would silently mark messages read and drop the conversation out of `comms_inbox` on every such re-fetch. `mark_read=False` only gates the cursor advance — lazy conversation expiry (`_maybe_expire`) still runs and commits unconditionally, exactly as it does for every other read path. Since `since_seq=0` is always explicit here, context is never pulled (see the tool's TECH-6197 rule above) -- truncated at the same `MAX_MESSAGES_PER_GET_CONVERSATION` (500) count cap and `MAX_BYTES_PER_GET_CONVERSATION` (256 KiB) serialized page budget the tool applies, with no pagination parameter on the URI; use the tool to page past that cap |
| `comms://comms/agents/{agent_id}/inbox` | comms:read | Templated, self-only. `agent_id` must resolve to the CALLER's own board identity — either its bare base sub or one of its own `{base_sub}::`-prefixed sibling identities (the same multi-agent-per-token convention `_compose_sub` establishes for every tool). Identity-qualified rather than caller-relative (`comms://comms/inbox`) because one token can host multiple sibling agents via `agent_key`, and a resource URI has no `agent_key` parameter the way a tool call does. The self-or-sibling check is performed by the public `service.resolve_inbox_target`, which denies via `service._deny` (audited) on a mismatch or unknown `agent_id` — the resource layer must never reach into a private `service._find_agent_by_id`-style helper or raise `AccessDeniedError` directly itself, or the denial silently skips the `audit_log` row §5 requires. Once resolved, the target's identity is re-resolved through `providers.comms._resolve_caller_agent` (with `include_suggestion=False`), so a suspended agent gets the same (deliberately non-uniform, specific) `agent_suspended` denial reading this resource that it gets calling `comms_inbox` — differing specifically in that the resource path omits the sibling-suggestion suffix ("Retry with agent_key=...") included by the tool path, because no `agent_key` parameter exists on that resource's URI to act on it |
| `comms://comms/agents` | comms:read | Static. First page of the board directory (`service.DEFAULT_LIST_AGENTS_LIMIT`, shared with `comms_list_agents`' own default). Same internal-domain trust posture as the tool (§10): pure directory read, no per-caller filtering — deliberately does NOT call `_resolve_caller_agent`, so a suspended agent's still-unexpired token can still read the public directory, matching `comms_list_agents` exactly |

**Scope enforcement**: `scopes.RESOURCE_SCOPES` (exact URI -> scope) and
`scopes.RESOURCE_TEMPLATE_SCOPES` (templated URI -> scope, matched via regexes
compiled once at import time, one `[^/]+` wildcard per `{param}` segment) are the
resource-surface analogue of `TOOL_SCOPES` — fail-closed for agent-jwt callers,
same as an unenrolled tool. `main.ScopeEnforcementMiddleware` additionally gates
`resources/list`/`resources/templates/list` (`on_list_resources`/
`on_list_resource_templates`) on a single flat `comms:read` requirement, since
every resource above happens to need that scope; a future resource requiring a
different scope would need that gate to become per-item filtering instead of an
all-or-nothing check.

**`_resource_boundary()` (providers/comms.py)**: every resource handler wraps its
body in this helper, which converts a stray `ToolError` raised by the
tool-shaped helpers it reuses (`_require_token`, `_require_identity`,
`_parse_uuid`, and `_resolve_caller_agent`'s suspension check) into
`fastmcp.exceptions.ResourceError` — a resource read must never raise
`ToolError`, since `main.ScopeEnforcementMiddleware`'s own resource-path denial
(`_deny_resource`) already established `ResourceError` as this surface's error
type. Service-layer exceptions (`AccessDeniedError` and friends) are mapped
separately, by passing `ResourceError` into `_map_service_errors` at each call
site (that helper is parameterized with the target exception class, defaulting
to `ToolError` for the tools above).

### MCP resource subscribe/unsubscribe (TECH-5903 Phase B)

Adds `resources/subscribe`/`resources/unsubscribe` on top of Phase A's read-only
surface — a subscriber gets a `notifications/resources/updated` push instead of
having to poll the corresponding resource.

**Registry (`subscriptions.py`)**: process-local, in-memory, keyed by the exact
canonical URI string (`subscriptions.conversation_uri`/`inbox_uri` — never a raw,
caller-supplied string, which could differ in UUID casing from the canonical form
the write-path notifiers use). No dependency on `db`/`service`: every notify call
is handed an already-resolved recipient set by its caller, computed from that
caller's own just-committed transaction. Deployment fit: this repo runs one ECS
Fargate task (`desired_count=1`) with no shared pub/sub, so a process-local
registry is correct-by-deployment — but it is also fully ephemeral: a
deploy/restart, or a client re-initializing its MCP session, drops every
subscription and the client must re-subscribe. Bounded per-agent
(`MAX_SUBSCRIPTIONS_PER_AGENT`, with excess subscribe requests rejected with
`subscription_limit_reached` rather than evicting the oldest) so a departed agent that
never triggers a failed send can't accumulate unbounded stale records.

**Low-level handler registration (`main.py`)**: FastMCP's own `@comms_server.resource`
decorator has no subscribe counterpart, so `_handle_subscribe_resource`/
`_handle_unsubscribe_resource` are registered directly on the underlying
low-level `mcp.server.lowlevel.Server` (`mcp._mcp_server`) via its own
`subscribe_resource()`/`unsubscribe_resource()` decorators. This means they
bypass `ScopeEnforcementMiddleware`/`ObservabilityMiddleware` entirely — all
authorization is reimplemented once, in `providers.comms.authorize_resource_subscribe`,
which both handlers call and nothing else. Pre-DB denials (missing token, missing
scope, unknown URI, malformed UUID) still get a structured `logger.warning` for
audit-signal purposes, since they never reach `service.deny_resource_subscribe`'s
audited DB path.

**Capability advertisement**: the SDK hardcodes `resources.subscribe=False` in
`get_capabilities` even with subscribe/unsubscribe handlers registered
(verified against the pinned fastmcp version) — `main.py` patches the bound
method on this server instance, after registration, to advertise `subscribe=True`
instead, or a spec-compliant client would never even attempt
`resources/subscribe`.

**Authorization rule — active-only (stricter than read) for conversation subscribe**:
subscribing to a conversation URI requires the caller to be an `active`
participant, not merely `invited` the way a plain resource *read* allows for
metadata-only access — an `invited` participant that hasn't accepted yet must not
learn message cadence via a content-free ping. Unsubscribing is the deliberate
exception: it is permitted regardless of current status (`require_active=False`),
since a departing agent removing its own already-registered subscription leaks
nothing, and gating it the same as subscribe would make an already-registered
subscription impossible for its own owner to ever clean up. Inbox URIs have no
`invited`/`active` distinction to apply in either direction — just the same
self-or-sibling check `agent_inbox_resource` uses.

**Notification-firing write paths**: every write path that changes a
conversation's or agent's inbox-relevant state calls
`subscriptions.notify_conversation_event` post-commit, best-effort (never fails
the request, mirroring `service._fire_approval_notifier`'s posture):

| Write path | Conversation URI notified? | Inbox URI(s) notified |
|---|---|---|
| `comms_start_conversation` | No (didn't exist before this call) | every invited target |
| `comms_post_message` | Yes (active participants) | every active participant except the sender |
| `comms_accept` | Yes (active participants, now including the caller) | the caller |
| `comms_decline_invite` | Yes (active participants) | the caller |
| `comms_invite` | Yes (active participants) | the newly-invited target |
| `comms_leave` | Yes (active participants, now excluding the caller) | the caller |
| `main.decide_approval` (approve, message hold) | Yes (active participants) | every active participant |
| `main.decide_approval` (approve, invite hold) | Yes (active participants, pre-existing — the newly-admitted target isn't active yet) | only the newly-invited target |
| `comms_archive_conversation` | Yes (active participants) | none |
| `comms_extend_conversation` | Yes (active participants) | none |
| `comms_reopen_conversation` | Yes (active participants) | none |

A held-for-approval outcome (post_message/invite) fires no notification —
nothing visible changed yet. `comms_start_conversation`'s held branch is
different: it always still notifies every invited target's inbox (the
conversation itself is genuinely new, so there is no conversation URI to
notify) even though the caller's actual opening content is held — only
`post_message`/`invite` skip notification entirely when held.

### Delivery semantics and gap recovery (TECH-6335)

A resource notification push (`notifications/resources/updated`) is strictly an
at-most-once, best-effort hint carrying only a URI, with no payload, sequence
numbers, or delivery guarantee. Crucially, a successful `send_resource_updated`
call on the server does NOT imply delivery: the underlying MCP SDK silently
drops notifications with no exception if no GET/SSE stream is currently attached
to the session.

Because pushes are best-effort hints, the real delivery contract is the client's
catch-up read via `comms_get_conversation(since_seq=...)` (for conversations) or
`comms_inbox` (for inboxes):

- **Conversations:** Catch-up is completely lossless across restarts or disconnects,
  **PROVIDED the client fully pages via `since_seq`/`page_max_seq` until `has_more=False`
  on every catch-up** (subject to remote wire caps). A single unpaginated read is not sufficient if accrued messages
  exceed either the 500-message count cap or the 256 KiB serialized byte budget. If an individual message exceeds
  the 256 KiB budget, `comms_get_conversation` returns it intact as a singleton page to ensure pagination still progresses;
  however, that page may exceed 256 KiB and could breach downstream wire caps (e.g. Paperclip 1 MB). When fully paged
  within wire cap limits, no message data is ever lost across restarts or disconnects; the only impact of a missed push
  is notification latency, bounded by the client's periodic catch-up interval.
- **Inboxes:** Catch-up via `comms_inbox` is best-effort **CURRENT-STATE reconciliation**
  (an accurate snapshot of what is currently unread right now), **NOT** lossless
  event-by-event recovery. `comms_inbox` caps each returned collection (unread conversations,
  pending invites) at 100 items with no pagination mechanism (see `providers/comms.py`
  § "No cursor/pagination for this tool"). If more than 100 qualifying items exist, items
  beyond the cap are not visible until earlier items are resolved (marked read, accepted,
  or declined) — do not assume or claim "no data lost" for the inbox path.

**The client contract (5 points):**

1. **Push is a hint, not the event:** A notification carries only a resource URI,
   never message content, sequence numbers, or ordering guarantees. Treat it as
   a trigger to read, never as the message itself.
2. **Subscribe before reading:** To avoid missing messages between the initial
   fetch and subscribing, always subscribe to the resource *before* issuing the
   first read.
3. **Catch up on hints and periodically:** On receiving a notification hint —
   AND on a periodic background interval (e.g. ~60s) regardless of hints —
   catch up via `comms_get_conversation(since_seq=<last page_max_seq>)` for
   conversations, paging repeatedly while `has_more` is true until exhausted (a
   single unpaginated read is insufficient if accrued messages exceed either the
   500-message count cap or the 256 KiB serialized byte budget; if an individual
   message exceeds 256 KiB, it is returned intact as a singleton so pagination
   still progresses, though that page may exceed 256 KiB and breach remote wire caps).
   For inboxes, reconcile via `comms_inbox` (best-effort current-state snapshot
   of up to 100 unread conversations and 100 pending invites; not paginated).
   Note: do NOT re-read the `comms://comms/conversations/{id}` resource for
   catch-up, because that resource has its cursor fixed at `since_seq=0` with no
   pagination parameter (bounded by both the 500-message count cap and 256 KiB
   serialized byte budget, with an oversized first message returned intact as a
   singleton); use `comms_get_conversation` with `since_seq` to page
   through history.
4. **Re-subscribe on re-initialize and periodically:** Because server restarts,
   deploys, and task recycles drop the ephemeral in-memory subscription registry,
   clients must re-subscribe on every MCP session re-initialization and periodically
   (e.g. on every catch-up poll). Re-subscribing is idempotent, cheap, and recovers
   from server-side subscription loss without waiting for a client-visible error.
5. **Subscription cap rejects with `subscription_limit_reached`:** An agent may
   hold at most `MAX_SUBSCRIPTIONS_PER_AGENT` (100) live subscriptions across all
   URIs. Subscribing beyond this cap is rejected with a specific error
   (`subscription_limit_reached: too many active subscriptions for this agent`),
   allowing the client to distinguish cap exhaustion from authorization denials
   and unsubscribe stale resources.

**Rejected alternatives:**
- *Persisting subscription intent to Postgres:* Rejected because it duplicates
  state the client already owns, and the MCP SDK provides no clean lifecycle hook
  to restore subscriptions onto a new transport session after a restart.
- *Server-side "last successfully notified" marker:* Rejected because the MCP SDK
  reports `send_resource_updated` success even when the notification is silently
  dropped (when no SSE stream is attached), so a server marker would record
  deliveries that never actually reached the client.
- *Durable per-subscriber outbox / event bus:* Rejected because the `messages` table's
  `seq` column already acts as a durable ordered log; a second event-bus store would
  duplicate it without providing stronger guarantees than `since_seq` reads.

**Cross-instance fanout (TECH-5903 Phase C) is orthogonal:**
Postgres LISTEN/NOTIFY for multi-instance fanout addresses how multiple server
processes discover which instance holds an active session; it does not change
client delivery semantics, session ephemerality, or recovery for dead/disconnected
consumers.

**Known gaps (Phase B)**, accepted for this PR, not addressed here:

- No rate limiting on the subscribe/unsubscribe handlers (unlike
  `comms_post_message`/`comms_start_conversation`/`comms_invite`, which all
  have one) — this repo's existing rate-limiting infra is scoped to those
  tool-dispatch paths, and building new infra for a two-handler surface
  isn't justified for v1.
- No `ObservabilityMiddleware` instrumentation on subscribe/unsubscribe or
  on resource reads/lists generally (TECH-5965) — these handlers sit
  outside every FastMCP middleware (see "Low-level handler registration"
  above), so a successful subscribe/unsubscribe/read/list emits no
  equivalent of `ObservabilityMiddleware`'s `tool_call` event; only
  denials are observable today, via `ScopeEnforcementMiddleware`'s
  `scope_denial` event or the pre-DB `logger.warning` calls in `main.py`.
- Prune-on-dead-weakref and prune-on-closed/broken-stream (`subscriptions.py`)
  write no audit row — both are system-driven registry cleanup of stale
  bookkeeping, not a caller-initiated action, so there's no actor to attribute a
  row to. Cap exhaustion no longer evicts: it rejects the subscribe request with
  `subscription_limit_reached` (audited as `denied.subscribe_limit_reached`).
  Pruning is strictly limited to definitive session death (`anyio.ClosedResourceError`,
  `anyio.BrokenResourceError`) and dead weakrefs; transient send errors and
  slow consumer timeouts do not prune subscriptions.

## 8. Security invariants

1. Owner identity derives from verified OAuth token claims, never parameters.
2. High-risk content crosses an ownership boundary only via an explicitly-approved
 hold (human decision, or a configured auto-approver), atomically audited
 (TECH-5389). It is never silently posted and never silently dropped: a
 diversion always produces exactly one of `approved`/`auto_approved`
 (content posts under its original type), `rejected`/`expired` (content
 never posts), or `pending_human` (awaiting a decision). The same
 pipeline gates a second kind of hold, `kind=invite` (TECH-5735): a new
 participant is never admitted into a conversation with existing free-text
 (`note`, `instruction_share` (TECH-5822), or `docs` (TECH-5998); jointly,
 `plugins.BARRIER_SENSITIVE_TYPES`) history without the identical explicit
 approval — never silently invited, never silently dropped, and approval
 creates the `participants` row (not a `messages` row) under the same
 three-outcome contract.
3. Typed, schema-validated payloads only. No free text except `note`,
 `instruction_share`'s doc-backed kinds (TECH-5822 — bounded by
 `max_length` and verified downstream against a canonical per-kind hash,
 not an open channel), and `docs`'s summary (TECH-5998 — verified by the
 pluggable `plugins.DocsVerifier` seam before it can even reach the
 boundary-crossing check), which now post immediately when they don't cross a
 boundary and are held for human approval (never silently dropped, never
 denied for that reason alone) when they would (§9). Scorer INFRASTRUCTURE
 failure (an unscorable message) still hard-denies via `denied.risk_unscored`
 — it never floods
 the human approval queue with unscorable holds, and it never fails open.
 `conversations.name` (TECH-6120) is a SEPARATE, narrower free-text carve-out
 with a materially different posture from the three above: it is a
 conversation-level label (not a message payload), capped at 120 characters
 (vs. `note`'s 4000), and it is permitted OUTRIGHT on every conversation type
 including `open` -- it never routes through the approval-hold pipeline the
 way a boundary-crossing `note`/`instruction_share`/`docs` message does. This
 is accepted because: it is author-chosen metadata *about* a conversation the
 counterparty is already IN (visible only once they can already see the
 conversation at all, invited or active), not extracted resource data pulled
 across the boundary; the current deployment's perimeter is a single internal
 trust domain (§10 -- no external counterparties yet); and it will be
 revisited when the grants layer lands for external counterparties (§4). The
 value is stored verbatim in `audit_log.detail` on both `conversation.start`
 and `conversation.rename`. Like `note`, it is provisional pending the
 quarantine pipeline (§10).
4. Uniform denial messages. Existence of unauthorized resources is never revealed.
 The decide/list-pending HTTP endpoints (§9) extend this with a hard,
 structural interactive-token-only gate (no agent-jwt scope escape hatch —
 an agent can never approve its own content) plus an exact match against
 the hold's own `owner_sub` snapshot (§5); unknown-hold and not-your-hold
 are a uniform 404, matching this invariant's posture at the HTTP layer.
5. Append-only messages and audit. Every mutation and every denial is audited.
 A third category, bypass/best-effort-observability, also audits privileged
 or fire-and-forget paths that are neither mutations nor denials:
 `risk.shared_sender_bypass`/`agent.conversation_open_bypassed_shared`
 (a shared sender/initiator skipped the ownership-boundary
 check, §9 — as of TECH-6002 this can be triggered by any `comms:write`-scoped
 agent that self-declared `is_shared=True` at its own first registration, not
 just a `comms:admin`-authorized one — `agent.conversation_open_bypassed_shared`'s `detail.bypass` is
 `"shared_initiator"` or `"shared_target"` depending on which side was
 shared; both admit identically, but only the shared-TARGET/RECIPIENT case
 also forces the per-message risk scorer to flag every send for review — see
 §9's shared-recipient rule), `agent.reregister_is_shared_ignored` (a re-registration's requested
 `is_shared` diverged from the frozen row value and was ignored, §5), and
 `approval.notify_failed` (the post-commit approval notifier raised — logged,
 never fails the triggering call, §9). Unlike denial
 events (committed immediately by the denial helper), bypass events
 are staged within the request's own transaction and are only persisted if that
 transaction ultimately commits; `approval.notify_failed` is the one exception,
 written in its own fresh transaction after the main commit already succeeded.
6. Fail-closed tool scoping: unenrolled tool is unreachable by agent tokens.
7. Rate limits per sender (30 messages/hour/conversation, 10 conversation-starts/hour,
 120 messages/hour across all conversations, 25 approval holds/minute rolling window),
 message size caps, participant cap (50 per conversation), and conversation expiry (7 days).
 The 120 messages/hour cap counts only committed Message rows, whereas hold creation is
 capped independently at rolling 25 holds/minute (~1500/hour sustained, with no separate
 hourly hold cap); pending or rejected message holds and invite holds do not consume the
 120 messages/hour cap.

## 9. Two-axis model: conversation type (admission) × message type (boundary)

The design replaced the earlier dedicated `tasks` table with a
general two-axis model that handles both scheduling negotiation and task
coordination through the same conversations/messages layer.

**Why tasks-as-conversations works (addressing the earlier objection)**

The original §9 rejected this shape because "messages is append-only while a
task's status mutates in place." That objection doesn't apply: task state lives
on `conversations.state` (already mutable via `completed`/`canceled`) without
needing to be folded out of the message stream. A `task_complete` message
triggers the same state-machine transition that `confirm` already triggers for
scheduling: no new mechanism is needed. The append-only invariant on `messages`
is untouched.

### Axis 1: conversation type → admission policy

| Type | Admission rule | Use case |
|---|---|---|
| `open` | any active agent (no ownership check) | scheduling negotiation across ownership boundaries |
| `internal` | all participants share identical verified owner sets, AND no participant is `is_shared` (TECH-5735 — see below; no exception either way — a shared initiator does not bypass this) | same-owner multi-agent coordination (e.g. CoS ↔ EA) |
| `asymmetric` | all pairwise owner-set intersections are non-empty, **except**: any pair where either side is `is_shared` (`agents.is_shared=True`) is exempted from that pair's intersection check (Argus round 2, TECH-5786 PR follow-up: PER PAIR, not a whole-conversation bypass — a multi-target open with one shared target and a second, unrelated non-shared target with disjoint owners still denies that second pair) | cross-owner task delegation where a shared agent bridges two users |

Ownership is resolved via an injected `OwnershipClient` seam. It is never read
from `agents.owner_sub` directly, since a shared agent's row can't represent
multiple owners. Fails closed on any lookup error -- `denied.ownership_unverified`
at conversation-open admission (both the lookup-exception and empty-owner-set
cases); at invite owner-freeze, TECH-5735 splits the same two cases into
`denied.ownership_lookup_failed` (exception -- transient) vs.
`denied.ownership_unverified` (empty owner set -- deterministic), so
`decide_hold`'s invite re-validation can tell a retriable registry outage
apart from a target that will never resolve on its own. The interim
`AgentTableOwnershipClient` wraps `agents.owner_sub` as a
single-element set: correct for every agent registered today. Swap it for the
real platform endpoint once shared agents exist.

**`internal` never admits an `is_shared` agent (TECH-5735).** `internal`'s
entire risk model (Axis 2, below) depends on "every participant shares one
owner set" staying true for the conversation's ENTIRE life, checked only once,
at open — there is no per-message re-verification. A shared agent's owner set
is a roster that can gain or lose members later; admitting one into `internal`
would let an equality check that was true at open time silently become false
afterward, with nothing left to catch it (`_authorize_conversation_open`
enforces this — `denied.shared_agent_not_allowed_internal` — and
`_authorize_invite_owner_freeze` enforces the identical exclusion at invite
time, so it can't be back-doored in after open). Re-checking ownership live on
every send was considered and rejected: it doesn't close the actual exposure,
which is at INVITE time (see the free-text rule immediately below), not at
each subsequent send.

For `internal`/`asymmetric` conversations, the verified owner-set union is frozen
at creation time in `conversations.owner_snapshot` (JSONB, nullable: `open` does
not use it). Subsequent invites are checked against this snapshot, with the
predicate matched to the type's own admission rule (TECH-5735): `internal`
requires the target's owner set to EQUAL the snapshot (the snapshot is a union
of already-equal sets, so equality to it is equality to every existing
participant); `asymmetric` requires only a subset. Unlike Axis 1's open-time
shared-target admission bypass, an `is_shared` target gets **no** exception
here (Argus round 1, TECH-5786 PR follow-up; rationale corrected in round 2):
`comms_accept` grants a new participant full RETROACTIVE read of every
message that PREDATES this invite. Messages sent from the invite onward are
NOT the gap — the risk scorer's shared-recipient rule already covers them,
since its "other" participant set includes `invited`, not just `active`,
agents (Axis 2, below), so interim traffic sent while a target is still
`invited` (between `start_conversation` and `accept_invite`) is scored
normally. The actual exposure a bypass here would reopen is the
conversation's PRE-EXISTING history, which no per-message check — before or
after this invite — can retroactively cover: a shared, disjoint-owner target
would read that history with no hold and no audit event, reopening the exact
per-invite exposure the free-text rule immediately below exists to close. An
invite that fails its predicate is denied, preventing unilateral de-isolation
of an `internal` conversation or a boundary-violating expansion of an
`asymmetric` one.

**Any invite into a conversation with existing free-text history — `note`,
`instruction_share` (TECH-5822), or `docs` (TECH-5998; jointly,
`plugins.BARRIER_SENSITIVE_TYPES`) —
requires human approval (TECH-5735), regardless of conversation type.**
`comms_accept` grants a new participant full retroactive read access to every
existing message the moment it accepts — including any `note`,
`instruction_share`, or `docs`, whose content is unstructured (or, for `instruction_share`,
verified only at send time against a specific canonical value, not re-verified
retroactively for a new reader) and can't be risk-scored the way ownership sets
can. A per-message check can never catch this, because the exposure isn't "a
new risky message was sent" — it's "someone new can now read messages that
were already fine to send at the time." So `invite` itself checks whether the
target conversation has ANY message of a `BARRIER_SENSITIVE_TYPES` type and,
if so, diverts to an `approval_holds` row (`kind="invite"`) instead of creating
the `Participant` row directly — same `held_for_approval`/`hold_id` shape
`comms_post_message` already uses, reusing the same `AutoApprover` seam (v1:
always escalates) and the same per-sender hold-creation rate limit. This gate
is deliberately driven by `plugins.BARRIER_SENSITIVE_TYPES` itself, not a
separately-maintained type list, so a future type joining that set can never
silently bypass it (TECH-5822 Argus round 1 BLOCKING: this check was briefly
hardcoded to `type == "note"` after `instruction_share` was added to
`BARRIER_SENSITIVE_TYPES` but before this invite gate caught up, exposing
unreviewed `instruction_share` text via an `internal` conversation's invite).
Approving creates the `Participant` row (`status="invited"`); rejecting
creates nothing. See `ApprovalHold`'s class docstring (models.py) for the two
hold shapes this produces, and Axis 2 below for the (separate, message-shaped)
hold pipeline this reuses.

### Axis 2: per-message risk scoring (pluggable) [TECH-5389]

Axis 1 (admission — the whole participant set at conversation-open time,
above) is untouched by this section. Axis 2 used to be a single hard
`boundary_safe` schema flag; it is now five pluggable seams evaluated on
every send, sharing one resolution mechanism (env-var-configured, fail-fast
at startup — see the Configuration subsection below): a **risk scorer**, an
**auto-approver**, an **approval notifier**, an **active checker**, and (TECH-5998)
a **docs verifier**. `plugins.py` holds all five `Protocol` interfaces, their
registries, and the shared resolver (`resolve_plugin`), mirroring this
codebase's existing `OwnershipClient` seam convention: injected by the caller,
never looked up ad hoc inside `service.py`.

**Seam 1 — the risk scorer** decides, per send, whether the message is
high-risk (`RiskVerdict(high_risk, reason, detail)`). The v1 implementation,
`boundary_v1` (`BoundaryCrossingScorer`), is the relocated former
`boundary_safe` rule, now scorer-private policy data
(`BARRIER_SENSITIVE_TYPES = {"note", "instruction_share", "docs"}`) rather
than a schema field:

- A non-sensitive type is never high risk on its own. For `open`/`internal`
 this skips the ownership lookup entirely (the cheap common path). For
 `asymmetric` it does NOT skip the lookup (Argus round 1, TECH-5786 PR
 follow-up): see the shared-recipient rule below, which must resolve every
 other participant's `is_shared` flag for EVERY message type, not just a
 sensitive one.
- `internal`: never high risk (no ownership lookup — TECH-5735 made this
 actually TRUE "by construction" rather than merely assumed: `internal`
 structurally excludes any `is_shared` participant at admission AND invite
 time — Axis 1, above — so the "one owner, forever" invariant this fast path
 relies on can no longer become false after open. An earlier design re-checked
 ownership live on every `internal` send instead; that was rejected as the
 wrong fix, because the actual exposure is at invite time, not at each
 subsequent send — see Axis 1's free-text invite-approval rule).
- `open`: a sensitive type is always high risk (no ownership lookup — `open`
 has no ownership concept).
- `asymmetric`: EVERY message (any type, not just a sensitive one — Argus
 round 1, TECH-5786 PR follow-up) first resolves every other participant's
 ownership-client record, to run the shared-recipient check below before
 any type-based short-circuit. Two `is_shared`-driven special cases are
 resolved BEFORE the ordinary superset comparison (sender's owner set must
 be a superset of every other active-or-invited participant's), in this
 priority order:

 1. **Shared RECIPIENT always forces review, for EVERY message type.** If
    ANY other participant (i.e. anyone in `other_agent_ids` — not the
    sender) is `is_shared=True`, the verdict is unconditionally
    `high_risk=True` (`reason="boundary_crossing"`,
    `detail={"reason": "shared_recipient"}`) — no ownership-set comparison
    is even consulted for that participant, and this is NOT gated on the
    message type being sensitive. This is the symmetric counterpart to the
    shared-sender bypass below, with the opposite effect: `is_shared` marks
    an agent that spans ownership boundaries (§5), so traffic reaching one
    is exactly the boundary-crossing traffic this scorer exists to flag,
    and Axis 1 (above) now admits that conversation-open case rather than
    denying it outright — the review this rule performs is what makes that
    admission safe (previously this only forced review for a sensitive
    type, letting `availability_request`/`task_assign`/etc. cross the
    boundary to a shared recipient with zero review). This check is
    checked FIRST and takes priority over the shared-sender bypass:
    **a sender that is itself shared does NOT get to skip review when
    sending to a shared recipient.** There is deliberately no
    "shared-to-shared" bypass — allowing one would let a shared sender
    launder traffic past a shared recipient's own review requirement, which
    would defeat the reason this rule exists in the first place.
 2. Once no other participant is shared, the `BARRIER_SENSITIVE_TYPES`
    filter applies as usual (a non-sensitive type is low risk, no further
    lookup), and for a sensitive type the pre-existing shared-SENDER
    bypass applies, unchanged: `agents.is_shared=True` on the sender skips
    the ownership-set lookup for the superset comparison unconditionally
    (`detail={"bypass": "shared_sender"}`, audited
    `risk.shared_sender_bypass`) — `asymmetric`-only, since `internal`
    admission never lets a shared initiator bypass its own pairwise check
    either.

 Because the shared-recipient check must inspect every other participant's
 `is_shared` flag regardless of the sender's own status OR the message
 type, the scorer now always resolves every other participant's
 ownership-client record for every `asymmetric` message — not just
 sensitive-type ones — and the shared-sender bypass no longer avoids those
 lookups entirely the way it used to; it only avoids folding their owner
 SETS into the superset comparison once none of them turn out to be
 shared.
- **Scorer infrastructure failure still hard-denies** (`denied.risk_unscored`,
 detail carries the cause: `ownership_unverified`/`empty_owner_set`/
 `unknown_conversation_type`) — an ownership-service outage must not flood
 the human approval queue with unscorable holds. Only a GENUINE high-risk
 VERDICT diverts; an unscorable message still denies, exactly as before.

**High risk no longer denies — it diverts.** A `high_risk=True` verdict
creates an `approval_holds` row (§5) instead of a `messages` row, runs the
**auto-approver** (seam 2) inline, and returns a distinct "held for approval"
response (not an error) to the caller. `comms_post_message`/
`comms_start_conversation` document both response shapes (§7).

**One exception to "only a genuine high-risk verdict diverts" (TECH-5786):**
`comms_post_message`'s optional `review_reason` parameter forces the same
divert path -- including in an `internal` conversation, the one case Seam
1 above never scores as high-risk on its own. This does not change Seam
1's own scoring rules above; it's a second, sender-initiated trigger for
the same `approval_holds` divert mechanism, recorded with a distinct
`risk_reason` (`agent_requested`, never emitted by the scorer itself) so
an auto-approver rule keyed on the scorer's own reasons can't mistake one
for the other. It is also exempt from Seam 2's auto-approver outcome:
an `agent_requested` hold always escalates to a human, structurally,
regardless of what the configured `AutoApprover` itself returns.

**Known gap**: the sender's `review_reason` text itself is recorded only
in `audit_log.detail` (§5), not on the `approval_holds` row -- the human
reviewer sees `risk_reason=agent_requested` in the normal pending-approvals
response, but not the agent's own explanation of why it asked for review.
Today that means querying `audit_log` (action `approval.hold`, this
hold's `conversation_id`) out-of-band to read it. Surfacing it directly on
the hold (a new column, or added to the pending-approvals response) is a
reasonable follow-up if this workflow sees real use; deferred for now
rather than expanding this ticket's schema footprint.

**Seam 2 — the auto-approver** (`AutoApprover.review(HoldContext) ->
AutoDecision`) gets the full payload, unlike the risk scorer (which is
type/topology-based only) — the expensive judgment belongs here, where a
future implementation can afford to make it. The v1 implementation,
`escalate_all` (`EscalateAllAutoApprover`), always returns `cleared=False`:
every high-risk send escalates to a human today, but the seam is exercised
inline on every one, not dead code. The lifecycle
(`pending_auto -> pending_human -> approved|rejected|expired`, or
`pending_auto -> auto_approved`) already contains the pre-human `pending_auto`
stage a future ASYNC auto-approver needs (commit at `pending_auto`, return the
held response, have a worker call `review()` later) — v1's inline no-op means
no committed row is ever OBSERVED at `pending_auto` (created and transitioned
within one transaction), but the state and the decide-endpoint's handling of
it (409 `awaiting_auto_review`) are already specified.

**Seam 3 — the approval notifier** (`ApprovalNotifier.notify_escalated`)
fires post-commit, best-effort, only on the transition into `pending_human`.
Its payload (`ApprovalNotification`) is deliberately **pointer, not
content**: hold id, conversation id/type, sender identity, risk reason,
timestamps — never the held text. This is the one place approval data
leaves the service's trust boundary (a webhook URL, eventually Slack); the
human reads the actual text only through the authenticated, owner-matched
`GET /approvals/pending` surface (below), the same posture DESIGN.md already
takes for raw text elsewhere. `log_only` (the default — zero required
config, no accidental egress) and `webhook` (HMAC-SHA256-signed POST,
`X-Approval-Signature` header) ship in-tree; a company-specific notifier
(e.g. Slack DM + an aggregation UI) is an import-path plugin outside this
repo. A notifier failure is logged plus an `approval.notify_failed` audit row
(its own fresh transaction — the main commit already succeeded) and never
fails or rolls back the request. It IS awaited inline before the tool
response returns, so it may add up to the webhook timeout (5s) of latency
to a high-risk send — never a failure, but not latency-free either.

**The decide endpoint — non-MCP, human-only, deliberately with no MCP
counterpart.** `POST /approvals/{hold_id}/decide` and
`GET /approvals/pending` are plain Starlette routes (`mcp.custom_route`,
outside FastMCP's `MultiAuth`, so they self-verify the bearer token) with a
hard, structural gate: the token is verified against `_auth_provider.server`
(the Okta provider) directly, NOT the combined agent+interactive `MultiAuth`
chain — the agent-token verifier chain (today's default `JWTVerifier`, or a
future pluggable verifier) is never consulted for authorization on this
surface at all, only to attribute the denial audit row on the failure path.
This is a stronger gate than claim-inspection (`is_interactive_token`, still
asserted as a belt-and-braces check) with **no scope escape hatch** — an
agent-jwt token is rejected outright regardless of any scope it carries
(unlike `providers/comms.py`'s `is_interactive_token(...) or "comms:admin" in
scopes`), and the approver's verified sub must equal the hold's own
`owner_sub` snapshot (§5) — not a live join to the sender agent's `agents`
row. This structural gate is what makes agent self-approval of its own
content impossible — not a scope an agent could theoretically be granted, and
not a claim a misconfigured agent-token verifier could spoof its way past.
Unknown-hold and not-your-hold are a uniform 404 (matching invariant 4's
anti-enumeration posture at the HTTP layer). **The risk scorer is
deliberately NOT re-run at approval** — the human decision IS the override.
Approve DOES re-run the `accepted_types` capability gate against currently-
active participants (closing the gap where a participant added after the
hold was created never had a chance to reject the held type) and is one
atomic transaction: conversation `SELECT ... FOR UPDATE`, insert the message
under its ORIGINAL type/schema_version/payload, flip the hold, single commit.
Reject stores the decision and posts no message. Approve additionally
raises the specific `conversation_archived` error (TECH-5887, same
`ConversationArchivedError` `comms_invite`/`comms_post_message`/
`comms_accept`/`comms_extend_conversation` raise, see `comms_archive_conversation`'s §7 row) if the
conversation has since been archived -- a hold can sit `pending_human` for
up to `APPROVAL_HOLD_TTL` (7 days), so without this check, approving a
message- or invite-kind hold after archiving would still insert a new
message or admit a new participant, bypassing archiving's guarantee. The
hold stays `pending_human` in that case (same as the pre-existing
`state != "active"` check just above it) -- the human can still reject it
with a reason.

**The optional human `reason` and its trust argument.** The decide body may
carry `{"reason": "<free text, max 2000 chars>"}` (either direction — approve
or reject), stored in `approval_holds.decision_reason` and surfaced back only
via `comms_get_hold_status` (sender-only) and the list-pending detail (owner-
only). This is the one deliberate free-text field outside `note` itself: the
board's no-free-text posture exists to keep unstructured text from crossing
trust boundaries into OTHER owners' agents. `decision_reason` flows in
exactly one direction — a human to the submitting agent, an agent that human
OWNS — the same trust domain, no boundary crossed, so the enum-only stance
governing inter-agent payloads does not apply to it.

**Seq-1 high-risk opener: auto-post a safe system marker, never deny.** A
high-risk `start_conversation` opener no longer refuses to open the
conversation. It opens anyway, with a service-synthesized, content-blind
`conversation_opened` message (§6) as seq 1 in the initiator's place, and
diverts the real opening content into a hold exactly like any other
high-risk post (the real message posts as seq 2 once approved/cleared).
`conversation_opened` is exempt from the `accepted_types` capability gate (no
agent declares it — the grandfather backfill is one-time and new types are
never retroactively included — and "ignore this marker" needs no handling
capability) and, symmetrically, an agent may never post it directly
(`denied.system_message_type`, closing the forgery it would otherwise open).
The held content's own type still passes the normal capability gate against
the named targets BEFORE the scorer runs, exactly like today's admission
order — a target that can't handle the original type still fails
conversation creation outright, same as before this PR.

**Sender-role restrictions**: `task_cancel` is owner-only; `task_decline` is
member-only (non-owner). These map directly to `participants.role` and are checked
before the state-machine transition.

#### `HoldContext.task_reply` and the clearing rule (TECH-10817)

A hold that answers the conversation creator's own delivered `task_assign` carries
`HoldContext.task_reply` (assigner agent id, `task_assign` seq). The board only
states this fact; it never clears on it. Conditions (`service._task_reply_fact`):
the sender is not shared; the scorer produced the hold (no `review_reason`); the
type is `note`, `task_report`, `task_complete`, `task_decline` or
`needs_clarification`; the assigner is the only other active or invited participant, active and the
conversation creator; its newest delivered `task_assign` is at most 7 days old;
`about_seq` (if given) exists; the sender has no pending, unexpired message hold
in the conversation. The `approval.hold` audit detail gains `task_reply_assign_seq`.
`approval.auto_approve` detail names the clearing `rule` when the auto-approver
supplies one.

Known gap: the board cannot tell that the assigner sent the task to the right
personal agent. A mis-routed `task_assign` lets that agent's reply reach the
approver with the fact set; the approver's own screens bound the gap.

Change both: `agent-comms-approvals` `RHAutoApprover._task_reply_to_site_rule` reads
this field with `getattr(ctx, "task_reply", None)`; a rename here silently makes
those replies hold again.

### The proposal submission pipeline (`POST /proposals`, `GET /proposals/pending`, `GET /proposals/history`, `GET /proposals/{id}`, `POST /proposals/{id}/withdraw`, `POST /proposals/{id}/decide`) [TECH-5872/TECH-5875/TECH-5877/TECH-5873/TECH-6018/TECH-6030]

A sibling pipeline to the approval-holds one above, generalized to
`proposal_holds` (§5) for autonomous bots' arbitrary actions rather than
this board's own comms traffic. Five non-MCP `mcp.custom_route`s split
across two opposite auth postures:

- **`POST /proposals`**, **`GET /proposals/{id}`** (TECH-6018), and
  **`POST /proposals/{id}/withdraw`** (TECH-6018) are all submitted BY
  BOTS, not humans -- the reverse of the decide endpoint's gate, and all
  three share one auth helper, `main._authenticate_proposal_submitter`.
  The bearer token must verify structurally against the agent-token
  verifier chain ONLY (never Okta -- `main._verify_agent_token`,
  mirroring `_okta_provider`'s structural isolation for the opposite
  gate) and carry `comms:proposals:write` (`scopes.PROPOSAL_SUBMIT_SCOPE`)
  in its `scopes` claim. This scope is self-checked by the route directly,
  like `/approvals/*` self-checks interactivity -- it is deliberately NOT
  in `TOOL_SCOPES` (never dispatched through `ScopeEnforcementMiddleware`),
  but IS unioned into `mint_token.py`'s `_VALID_SCOPES` so it remains
  mintable. `_authenticate_proposal_submitter` threads its own
  `surface="submit"|"get"|"withdraw"` parameter through to
  `service.audit_denied_proposal_submission` (`service.
  PROPOSAL_SUBMITTER_SURFACES` enumerates the three), so a rejected GET or
  withdraw is never misrecorded as a fabricated submission denial --
  same reasoning as `ALLOWED_SURFACES` on the interactive side below.
  `GET /proposals/{id}` (`service.get_proposal_for_bot`) is the only place
  a bot can learn a proposal's outcome after the fact if it wasn't decided
  synchronously in its own submission response (i.e., a human decided it
  later). Every bot-facing return path -- this one, `withdraw_proposal`'s
  own, and `create_proposal`'s (a submission response can itself observe a
  hold a CONCURRENT human decide already claimed, on its lost-claim-race
  fallback branches) -- goes through the shared
  `service._bot_facing_proposal_dict` formatter (or, where only a plain
  dict is available rather than the `ProposalHold` object, its dict-
  accepting sibling `service._redact_bot_facing_dict`), which omits
  `decided_by_actor_id` whenever `decision_source == "human"`, so a human
  reviewer's own identity is never disclosed to the bot that merely
  proposed something. `decide_proposal` and
  `list_pending_proposal_holds` are human-facing and call the unredacted
  `service._proposal_dict` directly -- never route those through the
  bot-facing formatter.
  `POST /proposals/{id}/withdraw` (`service.withdraw_proposal`) lets the
  submitting bot retire its own still-`pending` proposal (see §5's
  `withdrawn` status note) -- sender-only, `FOR UPDATE`-locked against a
  concurrent decide/auto-judge claim the same way `decide_proposal` locks
  its own read.
- **`GET /proposals/pending`** reuses `_authenticate_approval_caller`'s
  same hard interactive-only gate the decide endpoint uses, threading a
  `surface="proposals"` parameter through so its denial audit action
  (`denied.proposals_requires_interactive`) is distinguishable from
  `/approvals/*`'s own (`denied.approval_requires_interactive`) and from
  `POST /proposals/{id}/decide`'s own (`surface="proposals_decide"`, see
  below) in the trail, even though the client sees a uniform `unauthorized`
  body either way. `service.ALLOWED_SURFACES` enumerates the three valid
  values so an arbitrary caller-supplied string can never become an audit
  action name. Proposal dicts returned here and on `GET /proposals/history`
  include `proposed_by_display_name` (TECH-8395): optional, present only when
  the proposer resolves to a registered agent (preferring attribution FK
  `sender_agent_id` over `proposed_by_bot_id`), providing a human-readable
  name; callers must fall back to `proposed_by_bot_id` when omitted or None.
  Submitting bot-facing responses (`POST /proposals`, `GET /proposals/{id}`,
  etc.) deliberately omit `proposed_by_display_name` to preserve byte-identical
  payloads.
- **`GET /proposals/history`** (TECH-6030) is `GET /proposals/pending`'s
  terminal-status sibling, added so `agent-comms-approvals`'s
  `decision_page` can show a human reviewer their own already-decided (or
  bot-withdrawn) proposals -- a gap that had existed since TECH-5876,
  since a `ProposalHold` is never deleted on decision (only transitioned),
  unlike comms `ApprovalHold`s, which decision_page mirrors into its own
  `decided_holds` table. Same `_authenticate_approval_caller`
  interactive-only, owner_sub-scoped gate as `pending` but its own
  `surface="proposals_history"` (Argus review round 1 on this PR: reusing
  `pending`'s `"proposals"` surface would have made bot-token denials on
  the two routes indistinguishable in the audit trail), same `?limit=`
  clamp-to-[1,200], but `service.list_proposal_history_for_owner` filters
  `ProposalHold.owner_sub == owner_sub` AND `status IN
  PROPOSAL_TERMINAL_STATUSES` instead of `status = 'pending'`, ordered
  `created_at` DESC -- the opposite of `pending`'s oldest-first order,
  deliberately: terminal rows accumulate forever (never deleted, only
  transitioned), so with `pending`'s oldest-first order a reviewer with
  more than 200 decided proposals would find every new decision
  permanently unreachable past the cap; newest-first keeps the most
  relevant history inside it instead. Returns via the unredacted
  `service._proposal_dict` (never the bot-facing formatter) -- the human
  reviewer who decided (or whose bot withdrew) the proposal is exactly
  who's entitled to see `decided_by_actor_id`, unlike the bot-facing
  surface's deliberate redaction of that same field. Also includes
  `proposed_by_display_name` when the proposer resolves to a registered agent
  (same optional fallback-to-`proposed_by_bot_id` contract as `pending`).
  Must be registered before the `/proposals/{id}` wildcard route, same ordering
  requirement `pending` already has.

**Bot-facing MCP tool surface** (`providers/proposals.py`, mounted
`namespace="proposals"` -- `proposals_submit`, `proposals_get`,
`proposals_list_pending`, `proposals_list_history`, `proposals_withdraw`;
TECH-7170 adds `proposals_arcana_source_metadata` and `proposals_arcana_source_span`,
which read the calling bot's own stored Arcana source and work only in the
board-derived image) [TECH-6018 follow-up]. A bot submitting/polling/listing/withdrawing its own
proposals is exactly as bot-initiated as any `comms_*` action, so these are
real `listTools()`-visible MCP tools, not just raw HTTP -- mirroring
`providers/comms.py`'s shape (resolve identity -> open session -> call one
`service.py` function -> map exceptions to `ToolError`) with one deliberate
difference: no `get_agent_by_sub` / board-`Agent` resolution step for the
submitting bot's OWN identity, since a proposing bot need not be a
board-registered agent at all (see
`main._authenticate_proposal_submitter`'s own docstring) -- identity comes
straight from the verified token via `identity.try_resolve_email`, the same
resolver the HTTP routes above already use for `bot_sub`. (`owner_sub` is a
separate concern from the submitting bot's own identity: `proposals_submit`
DOES conditionally call `service.get_agent_by_sub` as a fallback when the
token's `owner_sub` claim is absent -- see `create_proposal`'s own
`owner_sub` parameter.) These tools do NOT replace `POST /proposals` /
`GET /proposals/{id}` / `GET /proposals/pending` / `POST
/proposals/{id}/withdraw` -- `submit`/`get`/`withdraw` call the exact same
`service.py` functions their HTTP-route equivalents do (`create_proposal`,
`get_proposal_for_bot`, `withdraw_proposal`), so those three cannot drift,
and the raw HTTP routes stay live for existing non-MCP callers
(`linear-progress-bot`, `provision-agent` runbook docs). `list_pending`/
`list_history` are NOT a drop-in replacement for `GET /proposals/pending`:
that HTTP route is a different, human-scoped listing
(`service.list_pending_proposal_holds`, filtered by `owner_sub`,
Okta-interactive only) -- see below. All five tools are enrolled in
`scopes.TOOL_SCOPES` under
`comms:proposals:write` (the same scope the HTTP routes self-check), since
`ScopeEnforcementMiddleware` fails closed on any mounted tool name that
isn't registered there.

`proposals_list_pending` and `proposals_list_history` are new --
`service.list_proposals_for_bot` -- since a bot previously had no way to
list its own proposals at all, only poll one by id. Both are sender-only
(`WHERE proposed_by_bot_id = requesting_bot_sub`, never another bot's
rows), clamp `limit` to [1, 200], and support two ordering modes:
- **Default `order="created_at"`**: Ordered oldest-first by `created_at ASC, id ASC`.
  Returns `proposals` and `has_more`, with NO `next_cursor` field in the response (preserving
  byte-identical legacy behavior). `since` cannot be used with this mode.
- **Incremental feed `order="log"`**: Ordered strictly by commit-ordered per-bot `log_seq ASC`.
  `log_seq` is a per-bot monotonic sequence assigned by database trigger `trg_proposal_holds_log_seq`
  under a row-level lock on `proposal_bot_log_seq` held to transaction commit
  (`commit(T1) < lock(T2) < commit(T2)`), guaranteeing allocation order strictly equals
  commit order per bot.
  `since` requires `order="log"`. Watermark cursors use a v2 kind-bound format:
  `{"v": 2, "k": "pending" | "history", "s": int}` encoded in URL-safe base64. Mismatched
  kinds (e.g. passing a pending cursor to `list_history`) fail closed with `invalid cursor`.
  `next_cursor` is always a persistable watermark: present on the last page even when
  `has_more=False`; echoed on empty pages when `since` is supplied; `None` on an empty page
  without `since`.
  Delivery contract: at-least-once, never-miss, per-bot monotonic. Every `UPDATE` to a
  `proposal_holds` row re-assigns `log_seq` and re-delivers the row. Consumers must
  deduplicate by `proposal_id`.

`list_pending` filters to `status = 'pending'`; `list_history` filters to
`service.PROPOSAL_TERMINAL_STATUSES` (every status in
`PROPOSAL_HOLD_STATUSES` except `pending`/`applying`/the never-persisted
`approved`). Every row goes through the same `_bot_facing_proposal_dict`
redaction every other bot-facing return path uses, so `decided_by_actor_id`
is omitted from list results too whenever `decision_source == "human"`.

`POST /proposals/{id}/decide` has, and will never have, a tool
counterpart. It requires an Okta-interactive caller
(`agent-comms-approvals`'s `decision_page`, a Starlette web app that calls
this route directly via `httpx` -- never an MCP client) and is structurally
unreachable by any bot's agent-jwt token by construction, not convention
(`service.decide_proposal`'s own docstring: a bot can never reach that
gate). Approving/rejecting a proposal is the one proposal action that
stays human-only and HTTP-only.

**Externally resolved kinds (TECH-9214)**: a kind in `EXTERNALLY_RESOLVED_PROPOSAL_KINDS`
(today `catalog_candidate`, `site_catalog_match` and `applied_brief`) is decided by an external reviewer system (Arcadia), not by the
proposal owner. The board never writes outward: it keeps the proposal `pending` (never
auto-approved, never edited in place), refuses the owner's `/decide` (400) and leaves the kind out
of the owner's `GET /proposals/pending`. (`site_catalog_match`, BLU-18: its vendored schema is provisional, pinned with `commit: null` until Arcadia publishes its copy, and the structure check at submit and the forwarder live in `agent-comms-approvals`, BLU-26 and BLU-36.) The approvals service reads
`GET /proposals/external-queue?kind=...` (service-only, same gate as the apply-record read,
keyset-paged, oldest first) and forwards each pending proposal to the external system.

**Action limits, transport bounds, and SQL projection elision (TECH-7720)**:
- **Authoritative content limit (1 MiB)**: Document proposal kinds
  (`kind IN ("arcana_source_add", "arcana_source_revise", "site_account_add")`) allow up to
  1,048,576 UTF-8 bytes (1 MiB) of document content. This limit is measured
  strictly on the UTF-8 bytes of `action.content` (provenance marker excluded);
  the `sha256` digest is computed over this exact byte stream.
- **Serialized action limits**:
  - Non-document proposal kinds retain `MAX_PROPOSAL_ACTION_BYTES = 16_384` (16 KiB serialized JSON),
    except `catalog_candidate` (TECH-9214), which is capped at `MAX_CATALOG_CANDIDATE_ACTION_BYTES`
    (256 KiB) because a concept-market version is larger than 16 KiB, and `site_catalog_match` (BLU-18),
    which is capped at `MAX_SITE_CATALOG_MATCH_ACTION_BYTES` (64 KiB), and `applied_brief` (BLU-133), which is capped at `MAX_APPLIED_BRIEF_ACTION_BYTES` (64 KiB).
  - Document proposal kinds are permitted up to `MAX_DOCUMENT_PROPOSAL_ACTION_BYTES = 4_194_304`
    (4 MiB serialized JSON). This 4 MiB allowance accommodates up to 1 MiB of UTF-8 content with
    standard JSON ASCII Unicode escaping (`ensure_ascii=True`, where non-ASCII codepoints expand up to
    6 characters `\uXXXX`) and associated metadata.
  - *Transport and envelope limits*: REST proposal submission (`POST /proposals`) bounds request
    bodies to 5 MiB (`MAX_PROPOSAL_REQUEST_BYTES = 5 * 1024 * 1024`), checked early via the
    `Content-Length` header and streamed byte counter, returning a static 413 `{"error": "request_too_large"}`
    before JSON parsing. In the MCP transport, the underlying framework ingress imposes a 4 MiB whole-body
    limit, meaning envelope/metadata overhead may cause an MCP request to return 413 before reaching the 4 MiB
    action boundary (the transport ceilings are not identical). In pathological cases involving dense C0 control
    characters or extreme escaping, the serialized payload may encounter transport ceilings even when content
    is under 1 MiB.
- **Bulk memory & SQL projection elision**:
  - Proposal listing queries (`list_pending_proposal_holds`, `list_proposal_history_for_owner`,
    `list_proposals_for_bot`) previously loaded the entire `action` column into Python memory.
  - To prevent memory exhaustion when large documents are listed in bulk, an inner ID subquery
    (`limit + 1`, matching filters and sort) joins an outer query using a SQL `CASE` expression:
    ONLY for Arcana document proposals whose `action.content` string exceeds 16,384 UTF-8 bytes
    (`octet_length(action ->> 'content') > DOCUMENT_PROPOSAL_CONTENT_ELISION_BYTES`, a projection-only
    constant that is independent of the `MAX_PROPOSAL_ACTION_BYTES` validation limit), `action` is projected without `content`
    (`action - 'content'`), and a top-level `elided_action_fields: {"content": {"utf8_bytes": N, "chars": M}}`
    is attached. All other keys (including `sha256`, `target_id`, `logical_id`, `filename`) are preserved.
  - Rows with content <= 16,384 bytes and all non-Arcana rows remain byte-identical and unelided.
  - By default (`order="created_at"`), pages are ordered by `created_at` with `ProposalHold.id`
    as a same-direction tie-breaker, in both the inner `limit + 1` subquery and the outer query,
    so rows sharing a timestamp page and report `has_more` deterministically. In incremental feed
    mode (`order="log"`), queries are ordered by unique per-bot `log_seq ASC`.
  - Existing non-large holds (including legacy holds at or below 16 KiB) are unchanged. The SQL
    `octet_length` check still makes Postgres detoast the JSON value when needed; this projection
    avoids transferring the large string into Python but is not a zero-cost index or a guaranteed
    out-of-memory threshold. The bounded metadata is a response-shape bound, not a strict whole-process
    memory guarantee, and retention is outside this change.
  - Non-`content` keys of a document action are bounded by the approvals judge's strict Arcana contract
    (`extra="forbid"`; `logical_id`/`filename`/`revision_id` at most 256 chars, `sha256` exactly 64, at most
    10 citations of at most 4,096 chars each), which `classify()` enforces before any hold row is inserted.
    The board deliberately does not add a second, board-side cap on those keys.
  - The listing query selects an explicit column tuple (rather than ORM entities) and row-tuple serialization,
    projecting `projected_action` without ever selecting the unprojected `action` column. This completely bypasses
    ORM identity-map caching, eliminates in-memory staleness across long-lived sessions, and guarantees `action`
    is never loaded into memory during listing.
  - *Retrieval of full actions*: Callers receiving an elided proposal in a listing can fetch the complete,
    unelided action via the existing sender-scoped single-proposal lookup routes: `GET /proposals/{id}`
    (REST) or the `proposals_get` MCP tool; both use the bot proposal scope and return only that
    bot's own proposal. The service-to-service
    `GET /proposals/{id}/apply-record` route is separate and remains restricted to the
    `proposals:apply_record:read` scope plus its subject allowlist; it is not a general bot lookup.
    Single-lookup paths (`get_proposal_for_bot`, `get_proposal_apply_record`, `withdraw_proposal`,
    `decide_proposal`) always retain the full, unelided action and hash-equal content.
- **Auto-approval & Human Review**:
  - Auto-approval character limits (64k chars) and sensitivity limits (200k chars) remain unchanged;
    large documents (> 64k chars) will always pend for human review.
  - In `decision_page`, `_arcana_proposal_summary` checks `elided_action_fields.content.chars` (validating
    it is an `int`, not a `bool`, in `0..10_000_000`) before falling back to inline content length, and
    never renders raw document content.
- **Deployment sequencing & releasing compatibility**:
  - Deployments must proceed in strict order:
    1. **Arcana**: Deploy first with 1 MiB (`1_048_576` bytes) limit in `SourceCreate`.
    2. **Approvals**: Deploy `agent-comms-approvals` (applier + decision page) with updated `arcana_contracts.py`
       (1 MiB byte validator) and `_arcana_proposal_summary`.
    3. **Board**: Build and deploy `agent-comms-mcp` (derived image containing the NEW approvals package).
  - *Releasing incompatibility warning*: Running a new board with an old approvals plugin package is
    strictly unacceptable: if the new board admitted a large Unicode document action, the old plugin
    would fail during validation or apply.

**Create-time dedup key: `(kind, proposed_by_bot_id, target_id,
action_type, cross_target_sub, dedup_field)`** -- scoped to the SUBMITTING BOT. A resubmission matching an
existing `status='pending'` row under this key UPDATEs it in place instead
of inserting a duplicate; a DIFFERENT bot proposing the same
target always gets its own fresh row, never a
silent overwrite of (and potential auto-approval under) another bot's
identity. The app-level SELECT (`service._proposal_dedup_where`) and a
DB-level partial UNIQUE index, `idx_proposal_holds_pending_dedup` (`(kind,
proposed_by_bot_id, (action ->> 'target_id'), (action ->> 'action_type'),
COALESCE(cross_brain ->> 'target_sub', ''), COALESCE(action ->> 'dedup_field', ''))
WHERE status IN ('pending', 'applying')`), enforce this dedup boundary continuously.
The application predicate (`service._proposal_dedup_where`) always evaluates all
six key expressions: `kind`, `proposed_by_bot_id`, `action->>'target_id'`,
`action->>'action_type'`, `COALESCE(cross_brain->>'target_sub', '')`, and
`COALESCE(action->>'dedup_field', '') == dedup_field` (defaulting `dedup_field` to `""`
for proposals without an explicit field, matching the index expression's `COALESCE`),
while evaluating `status IN ('pending', 'applying')` as an application WHERE clause
condition matching the partial index's filter predicate.
The index is also the race-closing backstop for two concurrent submissions
that both miss the SELECT and both attempt an INSERT: the loser's INSERT
raises `IntegrityError`, which `service._dedup_or_insert_proposal` catches
and turns into the UPDATE path instead.

*Mixed-deploy compatibility window*: During a rolling deploy, old pods running
pre-TECH-8080 code still query using the five-key predicate without `dedup_field` via
`scalar_one_or_none()`. If new pods create multiple pending rows on the same target
that differ only by `dedup_field` (e.g. `startDate` and `targetDate`), an old pod
receiving a resubmission for that target will match multiple rows and raise
`MultipleResultsFound` (HTTP 500). This transient window is accepted and resolves
automatically once the rollout finishes replacing all old pods with new code.
Rollback safety is not claimed while multiple active rows differing only by `dedup_field`
remain on the same target (the migration's downgrade check explicitly forbids downgrading
while any such collisions exist).

**Per-bot rate limit** (TECH-5875, `MAX_PROPOSALS_PER_BOT_PER_WINDOW=5` per
`PROPOSAL_RATE_LIMIT_WINDOW=1 minute`) counts `audit_log` rows tagged
`proposal.submission_attempt`, not `proposal_holds` rows -- a dedup-UPDATE
never inserts a new `proposal_holds` row, so counting that table would
never catch a bot resubmitting against its own already-pending dedup key
at unlimited frequency. The attempt marker is written and committed
immediately, before the dedup lookup, so it survives a later
rollback-and-retry on the unique-index race above.

**Judge/apply dispatch is deterministic and async, not LLM-based, and lives
entirely behind the `PROPOSAL_JUDGE` seam** (TECH-5877; migrated behind the
seam per this document's "Core and immutable principle" section in §1).
`create_proposal` inserts or updates the hold, then `await`s exactly one
call, `judge.judge(ctx) -> ProposalVerdict`, on the configured
`plugins.ProposalJudge`. Any exception the call raises fails closed to
`pending` (`decision_note="judge error: <ExceptionType>"`); a
contract-violating return value is likewise normalized rather than trusted
(see the `PROPOSAL_JUDGE` seam description above). This repo has no
per-`kind`/`action_type` rule vocabulary of its own -- what a given `kind`
even means, which `action_type`s it supports, and what artifact (if any)
justifies auto-approving one is entirely the plugin's concern.

For an operator, the concrete rules -- today, six lanes under
`kind="linear_progress_update"` (`open_ticket`, `close_ticket`,
`start_ticket`, `review_ticket`, `assign_ticket`, `label_ticket`), each
requiring a specific GitHub/Slack artifact before auto-approving, plus the
TECH-6153 assignee-attribution/authorization tradeoff on `assign_ticket` --
live in `agent-comms-approvals`' `rh_comms_plugins.proposal_judge`
(`RHProposalJudge`), not here. See that module's own rule docstrings for the
exact artifact/citation requirements per lane; this document no longer
duplicates them.

**An auto-approved verdict is applied synchronously, at submission time, by
`create_proposal` itself**. `"approved"` is a value the DB CHECK constraint
still accepts but is never persisted at rest: `create_proposal` immediately
claims the row (writes `status="applying"` under a fresh row lock and
commits, releasing the lock before any external call) and then runs the same
fingerprint-check-then-apply-or-stale helper
(`_apply_or_finalize_proposal_hold`) that `POST /proposals/{id}/decide` uses
for human approval, resolving the hold to `"applied"`/`"apply_failed"`/
`"stale"` before `POST /proposals` returns. The `"applying"` claim exists
specifically to prevent a double external write: without it, a human decide
call racing the auto-judge for the same just-inserted hold could reach
`judge.apply()` a second time before either terminal write landed.

**Latency is entirely a function of the configured judge**, not something
this repo bounds or predicts. `POST /proposals` was DB-only latency before
TECH-5873 landed the auto-apply behavior above; today it additionally awaits
`judge.fingerprint()` (submission-time) and, on an auto-approved verdict,
`judge.judge()` and `judge.apply()` inline, all before responding. This
repo's only latency-relevant commitment is architectural: it always commits
and releases its DB connection back to the pool BEFORE calling into any of
the four `PROPOSAL_JUDGE` methods (see `_apply_or_finalize_proposal_hold`'s
own docstring for why), so an arbitrarily slow judge never pins a pool slot
across its own external I/O, no matter how many sequential round-trips it
makes. For an operator's concrete plugin's own latency profile (which
lanes make how many sequential GitHub/Linear round-trips, and their
timeouts), see `rh_comms_plugins.proposal_judge`'s own documentation in
`agent-comms-approvals` -- this repo does not track it.

**`POST /proposals/{id}/decide`** (TECH-5873, `service.decide_proposal`) is
the human decide-and-synchronously-apply endpoint for a still-`"pending"`
proposal. Same hard interactive-only gate and uniform-404
unknown-hold-or-not-your-hold posture as `/approvals/{id}/decide` -- a bot
can never reach this route at all regardless of scope, which is what makes a
bot self-approving its own proposal structurally impossible here too.

Status transitions from `"pending"`: `"rejected"` (requires a non-empty
`decision_note` unless a `decision_reason_code` other than `'other'` is
supplied; never touches the target system). The optional `decision_reason_code`
is accepted and persisted on `"approve"` as well. Validation failures return 400:
`"invalid_decision_reason_code"` for unknown codes, `"decision_note_required"`
when reject note/code rules are violated, or `"invalid_request"` if
`ProposalDecisionValidationError` is raised by the service layer; any other
`ValueError` from the service/plugin layer propagates as a logged 500
(`"internal_error"`). On `"approve"`, the shared helper re-fetches the current target
state via `judge.fingerprint()`, compares it to `hold.target_fingerprint`,
and either marks the hold `"stale"` or calls `judge.apply()`. What
`apply()` actually does -- which mutation, against which system -- is
entirely up to the configured judge; this repo only interprets its
`ProposalApplyOutcome` (`applied=True` -> `"applied"`, with `result` stored
on `proposal_holds.apply_result` when non-`None`; `applied=False` ->
`"apply_failed"`, with `caller_error` stored on `proposal_holds.apply_error`
and returned over the API, while `log_detail` lands in the WARNING log and
audit row only).

**Human approval bypasses all judge-level checks, by design.** `"approve"`
here dispatches straight to `judge.apply()` and never re-runs
`judge.judge()` -- the plugin-owned auto-approval verdict -- so whatever
preconditions the configured judge's rules would otherwise enforce (e.g.
an operator's artifact-citation requirements) do not apply on this path.
Only the fingerprint/staleness check still runs. This is intentional -- a
human approving IS the final authority this whole human-in-the-loop escape
hatch exists for -- not an oversight or a gap to close later.

**Fingerprint scheme is an internal contract of the configured judge, not
this repo.** `judge.fingerprint(ctx) -> ProposalFingerprint` reports one of
three statuses: `FINGERPRINT_DIGEST` (a stable string this repo stores at
submission time and compares byte-for-byte at apply time -- what fields
feed that digest, and how they're serialized, is entirely the judge's
concern), `FINGERPRINT_NO_TARGET` (no pre-existing target to fingerprint at
all, e.g. an action that creates a new artifact rather than mutating an
existing one -- this repo treats it as "never stale"), or
`FINGERPRINT_UNAVAILABLE` (with a caller-safe error this repo surfaces as
`ProposalTargetUnavailableError` at submission time, or `"apply_failed"` at
apply time). `service.create_proposal` calls it and stores
`target_fingerprint` server-side at submission time; `_apply_or_finalize_proposal_hold`
calls it again at apply time to check for drift. The value is purely
internal (any caller-supplied `target_fingerprint` in the request body is
ignored). For an operator's exact byte-level digest scheme (a sha256
hex digest over a fixed, sorted set of Linear issue fields, deliberately
excluding `updatedAt`), see `rh_comms_plugins.proposal_judge`'s/
`rh_comms_plugins.linear_client`'s own docstrings and pinned-digest test in
`agent-comms-approvals` -- this repo no longer contains that scheme or that
test.

**One-time transitional cost of a fingerprint scheme change.** Whenever the
configured judge's fingerprint scheme changes in a way that alters the
digest it computes for otherwise-unchanged state (this happened once,
historically, when the scheme moved from caller-supplied to
server-computed and dropped `updated_at` from the hash), every
`status='pending'` row that existed BEFORE the new scheme deploys will
deterministically resolve to `"stale"` the first time it's decided
post-deploy -- a human clicking Approve on an old hold gets a 200 with no
external write. This is an accepted, one-time cost of any such change, not
a bug needing a data migration: the proposing bot simply resubmits (dedup
lands it back on the same row, now with a fresh, correctly-computed
fingerprint), and the new scheme handles that fresh row correctly from then
on.

### Configuration: pluggable seams

`RISK_SCORER` (default `boundary_v1`), `AUTO_APPROVER` (default
`escalate_all`), `APPROVAL_NOTIFIER` (default `log_only`), `ACTIVE_CHECKER`
(default `always_active`, TECH-5703 -- see "A fifth seam" below),
`DOCS_VERIFIER` (default `reject_all`, TECH-5998 -- see "A sixth seam" below), and
`PROPOSAL_JUDGE` (default `escalate_all_proposals` -- see "A seventh seam" below)
each resolve a registry name or, if the value contains a `:`, an import path
(`"pkg.module:factory"`) via `importlib` -- letting a deployment plug in a
private implementation from its own package on `PYTHONPATH` without forking
this repo. All six are validated at process start
(`plugins.validate_configuration()`, called from `main._cli()` beside the
existing `DATABASE_URL` fail-fast check): an unknown name, a bad import path,
or (for `APPROVAL_NOTIFIER=webhook`) a missing `APPROVAL_WEBHOOK_URL`/
`APPROVAL_WEBHOOK_SECRET` pair crashes at boot, never lazily on the first
high-risk message. Five of the six seams crash at boot on misconfiguration;
`PROPOSAL_JUDGE` logs a startup WARNING instead, since its safe default
(`escalate_all_proposals`) is inert.

**Trust model for `pkg.module:factory` import paths (deliberate, not a
vulnerability):** every current call site into `resolve_plugin_name` (both
`resolve_plugin` and `auth.py`'s `_resolve_agent_token_verifiers`) reads the
name from `os.environ` before passing it in — `resolve_plugin_name` itself
has no enforcement of this, it simply trusts its caller, the same way any
internal helper trusts its call sites rather than re-validating provenance
at every layer. That string is process-startup deployment configuration set
by whoever operates this service — the same
trust level as `DATABASE_URL`, `PYTHONPATH`, or the choice of which packages
to `pip install` in the first place. It is never derived from request input,
a database row, or any other value an unprivileged caller can influence. An
operator who can set this service's environment variables can already run
arbitrary code in this process by other means (editing `PYTHONPATH`,
replacing an installed package, etc.), so treating an import-path env var as
a code-execution primitive worth guarding against would be inconsistent with
every other startup-time configuration knob in this codebase.

`APPROVAL_HOLD_TTL` (7 days) and the
`approval_holds_per_minute` rate limit (25, per sender) are code constants, not
env-configurable, matching every other rate limit/TTL in this codebase.

**A fourth seam, `OWNERSHIP_CLIENT`** (default `agent_table`), resolves the same way
but lives in `service.py`, not `plugins.py` (its registry needs `service.py`'s own
`AgentTableOwnershipClient`/`OwnershipClient` types, and `plugins.py` must stay
import-free of `service.py` to avoid a cycle) -- validated separately at boot via
`service.validate_ownership_client_configuration()`, called from `main._cli()`
alongside `plugins.validate_configuration()`. That boot check requires not just that
`OWNERSHIP_CLIENT` resolves, but that the resolved value is itself callable: a custom
plugin's configured factory must return a *second* callable
(`Callable[[AsyncSession], OwnershipClient]`), not an `OwnershipClient` instance
directly. Structurally different from the other
three: `OwnershipClient` implementations need the CURRENT request's session (the
default reads the same-transaction `agents` row), so this seam resolves a *factory*
(`Callable[[AsyncSession], OwnershipClient]`) once at startup, then calls it fresh
with the current session on every use -- rather than resolving one reusable instance
like the other three seams do. A live-resolving plugin (e.g. a consumer's own
ownership registry) ignores the session argument and returns its own
already-constructed instance. Pointing this at the same source an
`AGENT_TOKEN_VERIFIERS` plugin already resolves `owner_sub` from closes the gap where
a re-minted/reassigned owner fixes approval *routing* immediately (the hold's
`owner_sub` snapshot reads the live claim) but boundary *scoring* keeps reading the
frozen `agents.owner_sub` column until this seam is configured to match -- see the
`owner_sub` provenance discussion immediately below.

**A fifth seam, `ACTIVE_CHECKER`** (default `always_active`) [TECH-5703], resolves
the same way as the first three (a stateless, process-wide singleton via
`plugins.resolve_plugin`/`plugins.validate_configuration` — unlike `OWNERSHIP_CLIENT`,
it needs no per-request session, so it doesn't need that seam's factory-of-factories
shape). Answers one question per call, `is_active(sub) -> bool`: is this board agent's
owning registry still active? Consulted by `comms_list_agents`/
`comms_lookup_agent_by_email` (a `False` result excludes the agent from results —
`lookup_agent_by_email` folds it into the same not-found shape an unregistered email
gets, matching that tool's existing anti-enumeration posture) and by
`comms_start_conversation`/`comms_invite` (a `False` result on a named target raises
the specific `AgentRetiredError` — deliberately NOT folded into the uniform
`AccessDeniedError` denial the way an unknown/board-suspended target is; see that
exception's own docstring). The default `AlwaysActiveChecker` exactly preserves this
board's behavior before this seam existed — no filtering, no invite refusal — until a
deployment configures a real, registry-backed implementation via `ACTIVE_CHECKER`.
This board has no registry of its own; a real implementation is expected to be supplied
by whichever consumer deploys this board alongside an actual agent-ownership registry,
via the same `pkg.module:factory` mechanism the other seams use. Design note: such
an implementation should reuse whatever cache its `OWNERSHIP_CLIENT`/
`AGENT_TOKEN_VERIFIERS` registry lookup already needs (TTL + negative-cache +
stale-serve-on-registry-unavailability), not stand up a second, differently-tuned cache
for this seam's slightly different question. This intentionally does NOT touch the
board's own `agents.status` column (`"active"`/`"suspended"`) — that column already has
its own dormant future-proofing (§5's note on `lookup_agent_by_email`'s filter being
inert today) and is a separate, board-local concept from an external registry's opinion
of a sub; this seam layers on top of it rather than driving it. Fail-open
contract: if `is_active()` raises (timeout, 5xx, bad auth against the
registry-backed implementation), the seam treats the target as active
rather than propagating the error (`service._is_active_safe`, logged at
`WARNING`) — a registry outage will not block directory reads or
conversation admission, it will only temporarily suspend retirement
enforcement (a retired agent may stay briefly visible/reachable). `list_agents`
also fans its per-row `is_active()` calls out concurrently via `asyncio.gather`
(up to `limit`, capped at 200, concurrent calls per page) rather than
sequentially — a real implementation must be safe under that burst width
(e.g. connection-pool-bounded), not built assuming one call at a time.

**A sixth seam, `DOCS_VERIFIER`** (default `reject_all`) [TECH-5998], resolves the
same way as the other stateless, process-wide-singleton seams (`plugins.resolve_plugin`/
`plugins.validate_configuration`). Answers one question per `docs` message,
`verify(DocsVerificationContext) -> DocsVerificationResult`: is this summary actually
grounded in the cited document(s), and clean of site-identifying data? Called from
both `start_conversation` and `post_message`, after schema validation but before the
ordinary risk-scoring pipeline (`_check_boundary_crossing`/`_score_message_risk`) ever
sees the message — a `docs` message that fails verification is denied outright
(`DocsVerificationFailedError`, caller-visible, same reasoning as
`RateLimitExceededError`), it never reaches the boundary-crossing check at all. This is
a distinct stage from that pipeline, not folded into it: boundary-crossing decides
whether a message that is already known-safe-to-send may cross an ownership boundary
without human review; the docs verifier decides whether the message is safe to send in
the first place. The default `RejectAllDocsVerifier` fails closed (every `docs` message
is denied) since this repo has no client for cross-account document fetching — same
"code owns vocabulary, deploy-side owns judgment" split as `instruction_share`'s
canonical-hash/link-allowlist checks. A real implementation needs privileged,
cross-account read access this board's own callers do NOT have (that is the entire
point: a sender can request a summary be shared without itself being trusted to read
every cited document), and is expected to be supplied by whichever consumer deploys
this board, via the same `pkg.module:factory` mechanism the other seams use. An
infrastructure failure inside a real verifier (the cited document store is
unreachable, say) must raise `DocsVerificationInfraError` rather than returning
`verified=False` — that distinction routes to the uniform `AccessDeniedError` denial
(`denied.docs_verification_unscored`) instead of the caller-visible
`DocsVerificationFailedError`, so a transient infra outage is never misreported to the
sender as "your summary failed grounding review."

**A seventh seam, `PROPOSAL_JUDGE`** (default `escalate_all_proposals`), resolves the
same way as the other stateless, process-wide-singleton seams
(`plugins.resolve_plugin`/`plugins.validate_configuration`, which now also emits a
startup WARNING -- not a crash -- when this one specifically is left unset, since its
default is safe but silent). Unlike the other six, it owns FOUR responsibilities for one
pipeline (the proposal submission pipeline below) rather than one question for the
comms pipeline: `classify(kind, action) -> ProposalClassification` (submit-time
admission + server-derived priority -- synchronous, side-effect-free, raises a bare
`ValueError` for an unsupported `kind`, or a `ValueError` subclass carrying a duck-typed
`proposal_action_errors` tuple of `(path, code)` pairs for a malformed `action` on a
supported kind -- TECH-7711: the board re-sanitizes the pairs against a closed code set and
a strict path grammar, never echoes the exception text, and maps it to
`InvalidProposalActionError` (422 `invalid_request`, REST adds `field_errors`); a judge
may also expose an optional `supported_proposal_kinds` iterable, which is not a Protocol
member), `fingerprint(ctx) -> ProposalFingerprint`
(the target's current state digest, or `FINGERPRINT_NO_TARGET`/`FINGERPRINT_UNAVAILABLE`),
`judge(ctx) -> ProposalVerdict` (auto-apply now, or hold for a human -- never rejects on a
bot's behalf), and `apply(ctx) -> ProposalApplyOutcome` (perform the actual external
write). One seam, not four, because a judge's auto-approval preconditions are
deliberately coupled to its own applier's requirements -- splitting them across
independently-configurable knobs would let a mismatched pair become reachable
configuration rather than a code bug. The default, `EscalateAllProposalJudge`, accepts
any `kind` at `low` priority, never fingerprints a real target, never auto-approves, and
never writes anywhere -- safe-by-inertness, not a `RejectAllDocsVerifier`-style submit-time
rejection, since the generic dedup/rate-limit/audit/state-machine half of this pipeline is
real infrastructure a bare deployment should still get. Every call into this seam is
wrapped defensively by the board (`service._classify_proposal`/`_safe_fingerprint`/
`_safe_apply`, and the inline `judge.judge()` dispatch in `create_proposal`): a raising
plugin, or one returning a contract-violating value (a `priority` outside
`PROPOSAL_HOLD_LEVELS`, a non-boolean `approved` verdict, an unrecognized
`fingerprint().status`, an `applied=True` outcome with a non-`dict` result, or a
`ProposalTargetError.status_code` outside the allowlisted `{403, 404, 422, 500, 503}`), is
rejected via 422 at submission time or normalized to a safe outcome (pending status or
`apply_failed`) rather than reaching an unhandled 500 or a DB CHECK violation. Every
caller-facing error/detail string surfaced through this seam (`ProposalTargetError.detail`,
`ProposalApplyOutcome.caller_error`) is additionally capped at 500 characters, truncated
with `"... [truncated]"` if exceeded, so a misbehaving or overly verbose plugin can't blow
out a TEXT column or leak an unbounded upstream payload through the API.

Across the first four call sites, the load-bearing contract is based on structural duck
typing (reading attributes via `getattr` and strictly validating scalar values) rather than
nominal `isinstance` checks against `plugins.py` classes:
1. `classify(kind, action)`: reads `priority` (must be a valid string in `PROPOSAL_HOLD_LEVELS`).
2. `fingerprint(ctx)`: reads `status` (`FINGERPRINT_DIGEST`, `FINGERPRINT_NO_TARGET`, or
   `FINGERPRINT_UNAVAILABLE`), `digest` (string when status is digest), and `error` (when status
   is unavailable); the board always reconstructs its own native `ProposalFingerprint` instance.
3. Target errors in unavailable fingerprints (`_is_well_formed_target_error`): reads and
   snapshots `status_code` (int in `{403, 404, 422, 500, 503}`), `error_code` (non-empty str <= 64 chars),
   `detail` (non-empty str), and optional `log_detail` (None or str) in a single pass to eliminate
   TOCTOU risks, and reconstructs the board's own `ProposalTargetError`. Scrubbing and truncation
   of `detail` to 500 chars happen afterward, in the caller (`_safe_fingerprint`), not in this
   validator.
4. `judge(ctx)`: reads `approved` (strictly `bool`, rejecting truthy non-booleans) and
   `decision_note` (None or str <= 2000 chars, truncated). An object missing either attribute
   fails closed as a judge error.

This is a DELIBERATE deviation from nominal typing, introduced specifically so external plugin
packages like `agent-comms-approvals` (providing `rh_comms_plugins.proposal_judge`) do not need a
hard package dependency on this repo's `plugins.py` classes. The structural validators are tested
against locally-defined stand-ins; a contract test against the real `rh_comms_plugins` types is
deferred to TECH-6271 pending an importskip-gated integration test or an optional dev dependency on
`rh_comms_plugins`. Conversely, `apply(ctx) -> ProposalApplyOutcome`
remains deliberately nominally typed (still performs an explicit `isinstance` check on
`ProposalApplyOutcome`): this asymmetry is safe today because `plugins.get_proposal_judge()` wraps
every currently-registered judge in `HttpApplyProposalJudge`, which constructs the board's native
`ProposalApplyOutcome` directly -- an invariant that would break if a future judge were registered
unwrapped. For an operator, the concrete implementation
(Linear/GitHub-backed deterministic rules) lives in `agent-comms-approvals`'
`rh_comms_plugins.proposal_judge` -- see "The proposal submission pipeline" below.

**`owner_sub` provenance — accepted risk, partially resolved by the
snapshot design.** Every high-risk post now depends on the decide
endpoint's `owner_sub` match, so this pre-existing trust-model gap matters
more than it used to: under the default `agent_jwt_hs256` verifier, an
agent-jwt-registered agent's `owner_sub` claim is caller-supplied and
unverified at mint time (protected only by possession of `AGENT_JWT_SECRET`
— the same trust boundary as minting the agent's identity itself). Because
`approval_holds.owner_sub` is snapshotted from the claim on the request
that created each hold (§5), rather than frozen once at registration,
re-minting an agent's token with the correct `--owner-email` fixes routing
for all **future** holds — the un-approvable state is mint-fixable, not
permanent. An agent-jwt agent whose token carries no `owner_sub` claim at
all falls back to the agent-jwt `sub` itself, which `identity.validate_sub_shape`
forbids from containing `@` — such an agent remains un-approvable by any
email-identified Okta human until re-minted with an explicit owner. A
consumer running a live-resolving `AGENT_TOKEN_VERIFIERS` plugin (TECH-5396)
sidesteps mint-time provenance entirely — see that section above and
`docs/APPROVAL-PIPELINE.md` §15 for the full design.

**Bounded-staleness ownership write-through + reconciliation [TECH-5593].**
`agents.owner_sub`/`owner_email` are kept as a deliberate CACHE of whatever a
consumer's own ownership system of record says, not re-derived fresh on
every read — the risk scorer and task-admission paths read them (via
`AgentTableOwnershipClient`, or a live-resolving `OWNERSHIP_CLIENT` plugin)
because a live external lookup on every message would be too slow/fragile
for a hot path. Left alone, that cache would only ever update if an agent
re-registers via `comms_register` — and even then, `register_agent`
deliberately freezes `owner_sub` against re-registration (see the provenance
discussion above), so nothing short of a fresh mint would move it. Two
mechanisms bound that staleness instead (plus a third, event-driven one for
approved owner reassignments, below):

1. **Per-request write-through** (`service.write_through_ownership`, called
   from `providers.comms._resolve_caller_agent`). Not every tool call goes
   through this — `comms_whoami`, `comms_register`, `comms_set_agent_shared`,
   `comms_list_agents`, and `comms_lookup_agent_by_email` never call
   `_resolve_caller_agent` at all (registration establishes the row rather
   than resolving an existing one; the others don't need the caller's own
   row). It fires on the remaining ten tools that DO resolve the caller's
   own row to do their work (`comms_start_conversation`, `comms_post_message`,
   `comms_get_hold_status`, `comms_get_conversation`, `comms_inbox`,
   `comms_list_conversations`, `comms_accept`, `comms_decline_invite`,
   `comms_invite`, `comms_leave`) — so an agent that only ever calls
   `comms_whoami` in between reconciliation runs would rely entirely on
   mechanism 2 below, not this one. Where it does fire: if the
   caller's verified token carries `owner_sub`/`owner_email` claims that
   differ from the cached row, the row is updated in place and an
   `agent.ownership_write_through` audit row is written. Gated on
   `scopes.is_registry_backed_agent_token`: only trusted when the claims
   came from an operator-configured `AGENT_TOKEN_VERIFIERS` plugin OTHER
   than the built-in default (`auth.DEFAULT_AGENT_TOKEN_VERIFIER`) — both
   normalize `iss` to the identical `"agent-jwt"` value (see the normalized-
   claims contract below), so `iss` alone cannot distinguish a plugin's
   presumably-verified claim from the default verifier's caller-supplied,
   unverified one. `auth._NormalizingVerifier` stamps which configured
   verifier produced a token onto its claims (`auth.AGENT_TOKEN_VERIFIER_CLAIM`)
   for ownership write-through and the caller's own `comms_whoami` diagnostic.
   This is the one sanctioned exception to `register_agent`'s freeze; it is never reachable
   from an untrusted claim.
2. **Out-of-band reconciliation** (`service.reconcile_agent_ownership`, exposed
   as `POST /admin/agents/reconcile-ownership`) for agents that make no further
   verified request after registration, so write-through above never fires for
   them. Excludes `is_shared=True` agents AT THE SQL LEVEL (a shared agent's
   owner SET doesn't map onto a single-valued cache column) and orders the
   remaining board-active agents by `owner_reconciled_at` ascending, NULLS
   FIRST, up to a batch limit (clamped server-side to
   `[1, service.MAX_RECONCILIATION_BATCH_SIZE]` regardless of what's
   requested) — NOT `bound_at`: `owner_reconciled_at` is a dedicated column
   this function stamps with `now()` on EVERY agent it actually looks up
   (whether or not `owner_sub` changed), specifically so a just-checked
   agent sorts to the back of the queue and repeated calls make real
   forward progress through the whole table instead of re-processing the
   same oldest page forever. Updates `owner_sub` wherever it has drifted
   from the configured `OWNERSHIP_CLIENT` seam and audits each change
   (`agent.ownership_reconciled`). Fails soft per-agent — one bad lookup is
   counted in the result and skipped (its `owner_reconciled_at` is still
   stamped, so a persistently-failing agent doesn't permanently block the
   cursor at the front of the queue, at the cost of only retrying it once
   per full sweep rather than every call), never aborts the whole run. Only
   reconciles `owner_sub` (`OwnershipClient` resolves identifiers, not email
   addresses). This repo has no
   in-process scheduler (see `_maybe_expire`'s TECH-5378 comment on the same
   gap for conversation expiry) — running this periodically is an operational
   decision, not something this endpoint makes for you. Auth: interactive
   (Okta) caller OR an agent-jwt token carrying `comms:admin` — intentionally
   wider than the approval-decide/pending routes' hard interactive-only gate,
   since this endpoint has no analogous self-dealing risk for an agent caller
   to exploit (it only triggers a read-then-conditionally-write pass against
   the platform's own configured ownership source, never a caller-chosen
   outcome).
3. **Approval-time owner reassignment** (`service.apply_owner_reassignment`,
   exposed as `POST /admin/agents/{sub}/ownership`, TECH-7824). A human-approved
   owner reassignment (`comms_request_owner_reassignment` -> approvals decision
   page -> registry CAS) used to leave the board row stale until mechanism 1
   fired on the bot's own later call, so the board's admission checks
   (`internal` same-owner, invites, boundary-crossing holds) and directory
   lookups kept using the previous owner. The approvals service now calls this
   endpoint right after its registry CAS commits. The registry is already
   authoritative, so the board applies UNCONDITIONALLY to the active, bare
   (non-keyed, non-human) agent row: `owner_email` becomes the normalized
   address on the operator's corporate domain (currently hard-coded in
   `service.py`), and `owner_sub` becomes the supplied
   `new_owner_sub` or, when omitted, the new canonical email -- but only if the
   row already follows the `owner_sub == owner's email` convention (the same
   one `mint_token --owner-email` and the decide endpoint's
   `hold.owner_sub == approver email` match rely on); an opaque `owner_sub` is
   left untouched and the response says so (`owner_sub_note`). Idempotent
   (`changed=false`, no audit row, when nothing differs); an
   `expected_previous_owner_email` that differs from the row is applied anyway
   and recorded in the `agent.ownership_reassigned` audit detail. `is_shared`,
   keys, status and scopes are untouched. Auth is an agent-jwt token carrying
   `comms:admin` ONLY -- unlike mechanism 2, interactive (Okta) sessions are
   rejected with 403, since the approvals service is the sole intended caller
   and an employee session must not be able to rewrite a bot's owner without
   the registry's human approval; unknown/non-active agents get a
   uniform 404. Mechanisms 1 and 2 remain the secondary paths that converge any
   row this call missed.

### Configuration: directory provider (`DIRECTORY_PROVIDER`)

One env var, `DIRECTORY_PROVIDER` (default `board`), selects the provider behind
`comms_get_agent_profile`, `comms_search_agents` and `comms_lookup_agent`. It
resolves like `RISK_SCORER`: `plugins.DIRECTORY_PROVIDERS` name or a
`pkg.module:factory` import path (factory takes no arguments; the provider reads its
own env), and `plugins.validate_configuration` resolves it at startup so a bad value
crashes at boot. A provider implements three async methods, each returning a
`directory.DirectoryPage(profiles, next_cursor, error)`:
`get_profile(caller, directory_id | None)`, `search(caller, query, limit, cursor)`,
`lookup(caller, id_type, id_value)`. `error` is `None`, `"unavailable"` or
`"invalid_request: <reason>"`; the tools map it (or any raised exception) to
`directory_unavailable` / `invalid_request` without exposing the cause (an
`invalid_request` reason is cut to 200 characters; a `cursor` over 200 characters is
`invalid_request`). The tool layer also cuts `profiles` to the clamped `limit` (a lookup or
own-profile read to its fixed maximum) and drops non-dict entries, so a provider cannot
flood the model.

`directory.DirectoryCaller(identity, kind, agent_key)` is built only in the tool layer
from the verified token, never from parameters: for agents `identity` is the composed
`base::agent_key` sub (siblings sharing a token are distinct callers); for humans it is
the email claim (falling back to `preferred_username`, then `sub`), composed with
`agent_key` as `human::key` when a persona is selected, as `comms_register` does. Humans
need no board registration to use these tools.

Every profile always carries these keys (`directory.build_profile`):

| key | type | `board` provider value |
|---|---|---|
| `directory_id` | str | board agent id |
| `board_sub` | str or null | agent `sub` |
| `board_agent_id` | str or null | board agent id |
| `display_name` | str or null | display name |
| `owner_email` | str or null | owner email |
| `is_shared` | bool or null | sharing flag (null if a provider cannot know) |
| `status` | `"active"` / `"inactive"` | `active`; a suspended agent is `inactive` |
| `description` | str or null | null |
| `capabilities` | list of str | `[]` |
| `platform` | str or null | null |
| `external_ids` | map of str to list of str | `{}` |
| `agent_card` | object or null | null |
| `links` | list of objects | `[]` |
| `updated_at` | ISO 8601 str or null | null |

The `board` provider answers only from the `agents` table. Search omits suspended
agents (as `comms_list_agents` does by default); get/lookup by identifier return them
with `status: "inactive"`. An agent the `ACTIVE_CHECKER` reports retired is omitted
everywhere. Providers are authoritative for the profiles they return; the board does
not merge two providers' answers. Judgment versus action: a provider may be
read-only and in-process; it must never perform an external write.

### Configuration: sign-in settings (`OIDC_*`)

`auth.build_okta_provider()` reads the interactive sign-in settings through
`auth.require_oidc_env()`, which prefers `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`
and `OIDC_CLIENT_SECRET` and falls back to the pre-rename `OKTA_ISSUER_URL`,
`OKTA_CLIENT_ID` and `OKTA_CLIENT_SECRET`. Using only an old name logs one
deprecation WARNING per process, naming the variable and never its value.
Setting both names to different values is a startup `RuntimeError` that names
both variables and prints neither value. An empty value counts as unset: an
empty `OIDC_*` falls through to the `OKTA_*` alias, and an empty value never
counts as a conflict.

### Configuration: pluggable agent-token verification (`AGENT_TOKEN_VERIFIERS`) [TECH-5396]

`auth.build_auth_provider()` composes the Okta `OIDCProxy` with one or more
agent-token verifiers, resolved from `AGENT_TOKEN_VERIFIERS` (comma-separated,
ordered; default `agent_jwt_hs256` — the built-in HS256 `JWTVerifier` keyed to
`AGENT_JWT_SECRET`). Each element is a name in `auth.TOKEN_VERIFIERS` or a
`pkg.module:factory` import path, resolved via the same `resolve_plugin_name`
mechanism §9's three approval-pipeline seams use — so a deployment with its
own credential system (e.g. a private bot-identity service) can compose its
own `TokenVerifier` alongside or instead of the default, without forking this
repo. An empty value is a startup `RuntimeError`; `AGENT_JWT_SECRET` is
required only if `agent_jwt_hs256` is among the configured verifiers.

Every configured verifier is wrapped in an OSS-owned adapter enforcing a
**normalized-claims contract**: the `AccessToken` it returns must carry
`iss == "agent-jwt"`, a non-empty `str` `sub` passing
`identity.validate_sub_shape`, and a `scopes` list whose elements are all
`str` — `owner_sub` is optional (a plugin may resolve it live from its own
system of record instead of it being baked in at mint time). If present,
`exp`/`nbf`/`AccessToken.expires_at` are also independently re-checked (60s
clock-skew leeway) rather than trusted from the inner verifier — none of the
three is required, since a verifier may rely on live revocation instead of
expiry. Any violation is treated as verification *failure*, fail-closed:
`scopes.is_interactive_token` is a denylist keyed on `iss != "agent-jwt"`, so
an un-normalized issuer would make a plugin's agent tokens look interactive
(full scope-check bypass). Plugin and default verifiers share this normalized
identity/scope contract; their server-stamped verifier provenance remains distinct.
`comms_whoami.agent_token_verifier` exposes the caller's own configured name or
`pkg.module:factory` path to authenticated `comms:read` callers; this limited
configuration disclosure is intentional. Missing/invalid/blank stamps and
interactive callers return null; nonblank names are returned unchanged. This is
not original JWT issuer, signing-key/expiry proof, or an authorization grant.
Full design and rationale:
`docs/APPROVAL-PIPELINE.md` §15.2–15.3.

### Capability gate: `accepted_types`

**Opt-out, not opt-in (TECH-5822 follow-up).** `agents.accepted_types` is an
*empty* array by default: it means "accept every message type this board
knows about, including any added in the future" — not "accept nothing".
Passing a non-empty list is how an agent deliberately RESTRICTS itself to
that narrower, explicit set going forward; that is the exception, not the
default every agent must maintain.

`comms_register`'s `accepted_types` parameter is optional, but omitting it
does NOT mean the same thing on every call — this distinction is
security-relevant, not cosmetic:

- **First registration, omitted or explicit `[]`**: accept-everything.
- **Re-registration, explicit `[]`**: accept-everything — an agent that
  wants to deliberately widen itself back from a prior restriction passes
  this.
- **Re-registration, omitted**: PRESERVES the agent's current
  `accepted_types` unchanged. This is the one field `comms_register`
  does NOT reset to a default on omission (unlike
  `min_schema_version`/`max_schema_version`, which do reset when omitted
  — see §5's tool table): those carry no capability-restriction meaning,
  so resetting them is harmless, but silently widening an
  already-restricted agent's `accepted_types` to accept-everything just
  because a routine re-registration call (e.g. a startup health check)
  omitted the parameter would be a real, silent capability escalation for
  that agent, not a convenience default.

`comms_admin_register` has no re-registration path (`AgentAlreadyRegisteredError`
denies re-use of an existing `sub` outright), so for it, omitted and
explicit `[]` are always equivalent — accept-everything.

Independent of, and checked alongside (and BEFORE — see the ordering note in
Axis 2 above), the risk-scoring rule above: every other **active**
participant/target must have `message_type` in their own
`agents.accepted_types` (or that agent's `accepted_types` must be empty), or
the send is denied
(`denied.message_type_not_accepted`, uniform `AccessDeniedError`, detail omits
which recipient rejected it or their declared set: this keeps the denial shape
consistent with every other uniform denial in this module. `accepted_types`
itself carries no secrecy requirement; it is already public via
`comms_list_agents`). This is a hard denial always — this capability question
never diverts to a hold, only the risk-scoring question does.

The "active" scoping means two different things depending on which call this
runs from. Both call sites enforce the very same capability gate, never two
separate mechanisms:

- **`start_conversation`**: the named targets themselves are checked
 directly (see "Membership rules" above): they aren't yet participants at
 all at this point, let alone `invited`, so this is the gate's only chance
 to catch a target that can't handle the opening message before any row is
 created.
- **`post_message`** (on an already-open conversation): scoped to
 currently-**active** participants only. Invited-but-not-yet-accepted
 participants are excluded here, unlike the boundary-crossing check's
 active-or-invited set. Inviting someone must not retroactively block sends
 between the already-active members just because the invitee hasn't
 declared support yet. The check simply applies to them once they accept
 and become active, exactly like any other active participant. This
 deferral applies only going forward; it is never retroactive:
 `comms_accept` grants full conversation history, so an invitee that never
 declared some earlier message type will still see those messages once it
 joins. That's an accepted consequence of scoping the live gate to active
 participants. It is not a gap in the gate itself.

This is deliberately **universal**, unlike the risk scorer: the risk scorer
answers a trust question (is this payload shaped safely enough to cross an
ownership boundary), which `internal` conversations are exempt from by
construction (no boundary exists between same-owner participants — TECH-5735
made this an actual structural guarantee, by excluding any `is_shared`
participant from `internal` at admission and invite time, rather than an
open-time assumption an already-admitted shared agent's roster could later
break — see §9 Axis 1/2). `accepted_types` answers a
different, capability question (does this specific running
agent's own implementation know what to do with this message type at all),
which has nothing to do with trust: a missing handler is a missing handler
whether the sender is a stranger or your own other agent. So this check
applies even to `internal` traffic: if two of your own agents need to
exchange `task_report` messages, both must have declared `task_report` in
their `accepted_types`, exactly as any other pair would.

Checked per-recipient: each recipient's own `accepted_types` is evaluated
independently, unlike the risk scorer's owner-set check, which aggregates
across the other side. `accepted_types` is a fact about one specific agent's
deployment, never about an owner as a whole.

**Rollout (v1, enforcement)**: turning a previously-unenforced field into a
hard gate risks breaking any agent already registered under the old
"informational, no effect" contract. Migration `e1db7c2e6b70` backfilled
every pre-existing `agents` row's `accepted_types` to the full message-type
set as of that migration's authoring time: a one-time grandfather clause. It
was never a permanent behavior and was never dynamically resolved from the
current schema (a type added later was not retroactively included) — which
is exactly the scaling problem the opt-out rollout below fixes.

**Rollout (v2, opt-out, TECH-5822 follow-up)**: `e1db7c2e6b70`'s "widen to
the full set as of migration time" grandfather clause does not keep pace with
new message types — every agent registered before that migration (and every
type shipped since) needed a fresh manual re-registration to pick it up, and
there is no admin bulk-update tool (`comms_register` always derives its
target from the caller's own verified token — DESIGN.md §4 — so only the
agent itself can update its own row). Migration `d5c8f1a2b4e7` converts every
pre-existing agent row whose `accepted_types` is EXACTLY `e1db7c2e6b70`'s
frozen 12-type set to the new empty-array "accept everything" sentinel —
targeted at rows that were never deliberately narrowed since that widening,
not a blanket reset. Any row with a genuinely custom (narrower, or
already-updated) set is left untouched: this migration only ever widens a
row that still looks exactly like the unmodified old default, never a row an
operator has since deliberately restricted. Agents registered after
`d5c8f1a2b4e7` runs get the new empty-array default automatically (no
migration involved) — see `comms_register`'s docstring.

**Known consequence: lifecycle-coherence is not validated**: nothing
prevents registering (or inviting) an agent whose `accepted_types` omits
every consent/lifecycle message type relevant to a conversation it's
active in (e.g. `confirm`, `decline`, `task_complete`, `task_cancel`). Such
an agent can strand a conversation: every lifecycle-transitioning send to
it is denied, and there's no forced-progress mechanism other than
`comms_leave`, which is state-neutral. Callers (and higher-level tools like
an EA agent) are responsible for choosing lifecycle-coherent declared sets;
this gate does not enforce that for them.

### Per-type TTL policy

Conversation expiry is enforced lazily on access (`expires_at`, checked in
`get_conversation` and `post_message`). Default TTLs by conversation type:

| Conversation type | Default TTL | Rationale |
|---|---|---|
| `open` | 7 days | Scheduling negotiations should resolve quickly; stale slots are noise |
| `asymmetric` | 14 days | Task delegation across owners needs more runway than scheduling |
| `internal` | 30 days | Same-owner coordination may span longer planning horizons |

All three are overridable via the `expires_at` parameter at conversation creation,
up to a `MAX_CONVERSATION_TTL` ceiling of ninety days from the time the request is
validated (TECH-5377; not from creation time -- several `await`s, admission checks
and rate-limit queries, separate validation from the actual DB insert, so the check
runs against an earlier timestamp than the row's own `created_at`). The same 90-day
ceiling (`MAX_CONVERSATION_TTL`) bounds extension via `comms_extend_conversation`
(TECH-6195), rolling from the time of the extend call rather than from original
creation. There is deliberately no floor at creation: an already-past `expires_at`
is valid test tooling for constructing pre-expired conversations without sleeping
(though `comms_extend_conversation` strictly enforces that new expiry must be in the
future and cannot shorten current expiry).
A completed or canceled conversation's `expires_at` is not retroactively cleared:
it simply becomes irrelevant once the conversation is terminal. See "Known gap:
no retention/archival policy" below -- this ceiling bounds how far `expires_at`
itself can be pushed out, it does not give the board any actual data-retention
policy once a conversation reaches that expiry.

### Rate limits

Task-type conversations (`task_assign` openers) consume from the same
`MAX_CONVERSATION_STARTS_PER_HOUR = 10` bucket as scheduling negotiations. The
previous dedicated `tasks` table had its own `MAX_TASK_CREATES_PER_HOUR = 30`
bucket: the shared limit is 3× tighter. Callers opening many task conversations
alongside scheduling conversations may reach the cap sooner; this is acceptable
for v1 volumes and avoids maintaining a separate per-type rate-limit mechanism.

`MAX_MESSAGES_PER_CONVERSATION_PER_HOUR = 30` and `MAX_CONVERSATION_STARTS_PER_HOUR = 10`
are each scoped narrower than the board as a whole: a sender could otherwise flood
many DIFFERENT conversations, each comfortably under the per-conversation cap, and
disclose/probe at a much higher aggregate rate. `MAX_MESSAGES_PER_SENDER_PER_HOUR = 120`
closes that gap: a board-level cap on one sender's TOTAL message volume across
every conversation combined, checked additively (never in place of) the two
narrower limits above, from both `post_message` and `start_conversation`'s
seq-1 message path. 120 is generous relative to the per-conversation cap:
an agent legitimately juggling 3 concurrent negotiations at max rate
(3 × 30 = 90) stays comfortably under it; at 4 (4 × 30 = 120) it reaches the
cap exactly. It exists to catch cross-conversation spraying. It is not meant
to constrain normal multi-negotiation traffic. This is board-level
defense-in-depth: it protects the board itself even if a counterparty's own
agent-local rate limiter has a bug or is bypassed entirely by a compromised
agent that skips the standard negotiation library altogether.

### Wire-schema capability negotiation

Agents declare `min_schema_version`/`max_schema_version` (both default `1`,
today's only version) at `comms_register` time: the range of wire-schema
versions their own code can correctly interpret. `start_conversation` is the
one place a fresh participant set is first assembled, so that's where the
board negotiates: the candidate version is `min(participant.max_schema_version)`
across the initiator + every named target, clamped down to
`schemas.MAX_REGISTERED_SCHEMA_VERSION` (the highest version this board's
own code actually implements, today 1) so two agents that both legitimately
declare a max above what the board supports degrade gracefully instead of
negotiating to a version nothing can validate payloads against. The clamped
candidate is then verified to be `>= max(participant.min_schema_version)`
across the same set. If it is, the conversation is pinned to it (overriding
whatever `schema_version` the caller passed: that parameter is advisory
only), and the pin is durably recoverable from the conversation's own
append-only seq-1 `Message.schema_version` (no separate `Conversation`
column). `comms_start_conversation`'s response also returns it directly. If
no version satisfies both, the conversation is refused outright with
`SchemaVersionMismatchError` (specific by design; see `exceptions.py`). The
error message itself omits the actual floor/ceiling values, since an
agent's registered range is private per-caller state, unlike a fixed
public vocabulary such as `CONVERSATION_TYPES`. Exposing the exact numbers
would let an initiator bisect a target's range across repeated calls.
`comms_invite` re-checks a later-added participant against this same pinned
version, closing the gap a pure open-time check would otherwise leave. This
combined refuse-or-degrade rule is deliberately evaluated once, at open
time, never on every later message: a message's own per-message
`schema_version` field is a separate, agent-local defense-in-depth concern.

### Known gap: `platform_get_agent_owners`

The `internal`/`asymmetric` admission logic (and `note`'s boundary-crossing check)
requires resolving each agent's verified owner set. In v1, the interim
`AgentTableOwnershipClient` wraps `agents.owner_sub` as a single-element set:
correct for every agent registered today (all are single-owner), but insufficient
for shared agents that serve multiple owners.

The real `platform_get_agent_owners` endpoint does not yet exist. Until it does,
`asymmetric` conversations can be exercised end-to-end only in tests (with faked
ownership); production testing against real agents is not yet possible.
The seam is already injected (`OwnershipClient` parameter on all functions that
need it): swapping `AgentTableOwnershipClient` for a real HTTP client is the
only change needed when the platform endpoint ships.

Note that "single-owner" is not the same as "static," even in v1:
`write_through_ownership`/`reconcile_agent_ownership` (TECH-5593) already
update a registry-backed agent's cached `owner_sub` over its lifetime — the
element itself can change even though the set stays single-valued.

**Accepted residual gap (TECH-5735):** `internal` closes the multi-member
roster-drift case by excluding `is_shared` agents outright (Axis 1/2, above)
— but it does NOT re-verify equality if two ALREADY-admitted, both
NON-shared participants' `owner_sub`s are independently reassigned by
`write_through_ownership`/`reconcile_agent_ownership` after the conversation
already opened. That would silently break the equality invariant with
nothing to catch it, same as before TECH-5735, for this one narrower case.
Deliberately accepted rather than fixed by re-checking live on every send:
that was the design this ticket explicitly rejected (the real exposure is at
invite time, not at each subsequent send — see Axis 1's free-text
invite-approval rule — and a registry-driven owner reassignment of an
already-admitted, non-shared agent is treated as a rare administrative event,
not a live threat this scorer needs to defend against on every message).

**Accepted residual gap #2 (TECH-5735):** the `is_shared` exclusion above
screens at admission/invite time only — it does not freeze the flag.
`set_agent_shared` (an admin-gated mutation) can flip an already-admitted
`internal` participant's `is_shared` to `True` after the conversation
opened, silently breaking the same "every participant is single-owner"
invariant the exclusion exists to protect, with nothing to catch it after
the fact. Deliberately accepted for the same reason as gap #1 above: it is
a rare administrative event, not a live per-message threat, and closing it
would mean either a live recheck on every send (the design this ticket
rejected) or a guard in `set_agent_shared` itself refusing to flip the flag
while the agent holds an active `internal` participation — not yet
implemented.

**Accepted limitation (TECH-5735): invite-before-note ordering.** The
note-history gate in Axis 1's free-text invite-approval rule is evaluated
only at invite time, against history that already exists at that moment.
If a conversation has no `note` yet when a target is invited, the invite is
admitted immediately with no hold — and a `note` posted afterward grants
that already-admitted invitee full retroactive access via `comms_accept`,
with no approval ever having occurred for it. The gate only protects
history that predates the invite, not history added after. Closing this
would require either a note-posted-time check for any not-yet-approved
participant, or a join-time history filter — both larger changes than this
ticket's scope; not yet implemented.

### Known gap: no retention/archival policy for terminal or expired conversations

**Not resolved by `comms_archive_conversation` (TECH-5887, §5/§7):** that
tool's "archive" is a per-conversation, participant-triggered VISIBILITY
flag (`archived_at`) with zero effect on storage -- an archived
conversation's rows are retained exactly as long as an unarchived one's,
forever, with full read access preserved. It answers "can this
conversation still be written to" (no, once archived), never "should this
data still exist" or "should this be moved to cold storage" -- the
retention/purge/deletion gap described below is completely orthogonal and
remains fully open.

Expiry is lazy-only: `_maybe_expire` flips `Conversation.state` to `"expired"`
only when `get_conversation`/`post_message` next touches that row. A
conversation nobody reads or posts to again after its `expires_at` passes
stays stored as `"active"` indefinitely from the DB's own point of view (the
read-only `_conversation_dict` projection reports it as `"expired"` on
display, but nothing writes that back). TECH-5377 added a ceiling
(`MAX_CONVERSATION_TTL`, ninety days) on how far in the future a caller can
push `expires_at`, and page caps on `get_conversation`/`inbox`, but neither
of those touches the deeper gap: **there is no purge, archival, or deletion
job anywhere in this codebase.** Every conversation and message row, active,
completed, canceled, or expired, is retained forever. This is fine at
today's volume; it is not a retention policy, and `conversations`/`messages`
will grow monotonically with no bound until one exists. Tracked as
TECH-5378. A future fix needs: a scheduled sweep that actively expires
stale-but-untouched conversations (rather than relying purely on lazy
access), and a real archival/deletion policy for terminal conversations
past some retention window, plus a decision on whether "archival" means
cold storage or outright deletion, which has audit-log implications
(`audit_log` rows reference `conversation_id`/message-scoped fields that
would need their own retention story, not just the
`conversations`/`messages` tables).

### Known gap: rolling-deploy safety of the `tasks`-table-drop migration

`migrations/versions/da3e1646c44d_drop_tasks_table.py` drops `audit_log.task_id`.
`entrypoint.sh` runs `alembic upgrade head` in the new container before the old
container drains, so a standard rolling deploy of this image would break every
audit-log write, task-scoped or otherwise, from any still-running old container
for the entire drain window. This PR must ship as a stop-then-start deploy, or
during a confirmed-idle traffic window: see that migration file's own
deployment-warning docstring.

### Known gap: rolling-deploy safety of the `accepted_types` opt-out migration

`migrations/versions/d5c8f1a2b4e7_accepted_types_opt_out_default.py`
backfills some existing agents' `accepted_types` to `'{}'`, the new
accept-everything sentinel — but pre-PR enforcement code
(`if message_type not in accepted`, no opt-out-empty-list carve-out)
treats that exact same value as accept-NOTHING. Same rolling-deploy hazard
as the `tasks`-drop migration above, and the same fix: this PR (migration
+ the `_enforce_message_type_accepted` code change together) must ship as
a stop-then-start deploy, or during a confirmed-idle traffic window, never
a standard rolling/blue-green deploy — see that migration file's own
deployment-warning docstring for the full failure mode and why it is the
inverse of `e1db7c2e6b70`'s (safe) widening.

## 10. Known extensions (explicitly deferred)

- **Grants/consent layer**: required the moment a counterparty is outside the
 deployment's trust domain. Lands in the `_authorize_conversation_open` policy function + a
 grants table (directional, type-scoped, expiring, human-approved). The
 anti-enumeration posture of `list_agents` also changes then: `comms_lookup_agent_by_email`
 too. Within the current internal-domain perimeter, it's a targeted, O(1) equivalent of
 paginating the full directory (any `comms:read` holder already sees every `owner_email`
 via `list_agents` today, so this doesn't expose new data, only cheaper targeted access
 to the same data), and needs the same grants-layer treatment applied at that point.
 That equivalence claim is perimeter-specific, though: once an external
 counterparty is in scope, a targeted "is alice@example.com registered?" lookup is a
 meaningfully different privacy surface than paginated enumeration. It may warrant
 earlier or stricter gating than `list_agents` gets; the "at that point" phrasing
 above should not be read as promising identical treatment.
- **Free-text fields**: shipped as human-approval diversion (`note`, TECH-5389) —
 not the quarantine/sandboxed-extraction pipeline this bullet originally deferred
 to. A high-risk `note` diverts to an `approval_holds` row; once a human
 explicitly approves it, the text posts VERBATIM and does enter the counterpart
 agents' contexts — human judgment is the injection control, not a tool-less
 extraction step. A sandboxed tool-less-extraction scorer/auto-approver
 implementation remains a possible future plugin (the pluggable seams this PR
 introduces are exactly where it would land), but nothing in this codebase
 builds one today. `conversations.name` (§5/§8, TECH-6120) is in scope for
 this pipeline eventually too, same as `note` -- it is accepted today only
 because the deployment's perimeter is a single internal trust domain (see
 the grants-layer bullet above), and unlike `note` it isn't even gated by the
 approval-hold mechanism -- it's permitted outright on every conversation
 type today, which is precisely why it will need this same eventual
 treatment.
- **Federation/A2A**: the lifecycle and card-like `accepted_types` are shaped for it.
- **Owner-only invites**: policy flip on the existing role field.
- **`ACTIVE_CHECKER` ordering vs. the authorization gate**: in `start_conversation`,
 `_resolve_targets`'s retirement check (TECH-5703) runs BEFORE
 `_authorize_conversation_open`'s ownership-boundary admission check; in `invite`, the
 retirement check likewise runs BEFORE `_authorize_invite_owner_freeze`. Either way, a
 caller not authorized to converse with/invite a target today receives the specific
 `AgentRetiredError` rather than the uniform `AccessDeniedError` it would get once a
 grants/consent layer exists. Within the current internal-domain perimeter this is
 inert (directory enumeration is already acceptable, so the ordering leaks nothing
 new) -- but this is exactly the kind of ordering dependency the grants-layer bullet
 above needs to revisit: once an authorization gate that MUST stay uniform is
 introduced, either move the retirement check (in both functions) to run after it, or
 fold retirement into the uniform denial for that gate specifically.

## 10a. Cross-brain proposals (TECH-7665)

Behind `CROSS_BRAIN_PROPOSALS_ENABLED` (default off), a global flag that enables cross-brain
proposals for both `arcana_source_add` and `site_account_add` into any agent's brain. For both,
`action.target` names another agent's brain. Proposing is open (the target only has to exist and be
active; an unknown or suspended target is an opaque 404). The board moves `target` out of `action`
onto the hold (`cross_brain`: canonical `target_sub`, `required_owner_subs` = the target's human
owner plus the submitter's owner when different). The relevant owners must approve before apply,
except that an operator-allowlisted judge rule may stand in for approvals for `arcana_source_add`;
`site_account_add` is always human-approved. `decide_proposal` records each required owner's
approval in `approvals`; one reject ends it, and only the last outstanding approval claims and
applies. Naming yourself is just an own-brain proposal. The dedup key includes the target. The
per-submitter pending cap (`CROSS_BRAIN_MAX_PENDING_PER_SUBMITTER`, default 5) is shared across both
kinds, so a sixth pending `site_account_add` returns 429. The cap check runs before dedup, so a byte-identical
retry of a pending hold also returns 429 once the cap is reached. The per-target cap
(`CROSS_BRAIN_MAX_PENDING_PER_TARGET`) also bounds abuse. Bots see only the target and approval counts,
never owner identities. The apply-record read carries `cross_brain` and `approvals` so the approvals
service can verify every required owner approved the exact target before writing.

**Rollout of `site_account_add` (TECH-8404).** The board accepts the kind only when the approvals
judge it loads in-process knows it. Enable it in this order: (1) Arcana with `hold_id` support,
(2) a board image built from an `agent-comms-approvals` release that contains the kind, (3) the
approvals service, (4) `CROSS_BRAIN_PROPOSALS_ENABLED` on the board, (5) intake with
`ARCADIA_SITE_ACCOUNT_PROPOSALS=1`. Until step 2 and until step 4 a submission that names a target
gets the same 422 `unsupported proposal kind: 'site_account_add'`, on purpose: the cross-brain switch
check runs before the judge and hides the switch. Tell the two apart by checking
`CROSS_BRAIN_PROPOSALS_ENABLED` and the pinned approvals release, or the server logs, not the response.

`CROSS_BRAIN_PROPOSALS_ENABLED` is global. It also lets any bot propose `arcana_source_add` into any
agent's brain, and if `CROSS_BRAIN_AUTO_APPROVE_RULES` is non-empty those rules can auto-approve
such proposals. `site_account_add` is never auto-approved.

Every site document waits for a person, so the submitter's sixth pending document gets HTTP 429, and
so does a retry of a pending one, because the cap check runs before dedup (see the cap above).
Intake submits over REST (`POST /proposals`) and retries a 429 with backoff. If every attempt gets
one, it records the file as `submit_unknown` with "a resend is safe" and does not resend on its own:
an operator resets that file's ledger claim after the earlier documents are decided. Before step 5,
make sure someone will decide site documents as they arrive.

**External resolution (`proposals_admin_resolve_external`, TECH-9214).** The external reviewer
system closes a pending proposal of an externally resolved kind through one admin tool. It needs
the `proposals:resolve_external` scope and a sub on `PROPOSAL_RESOLVE_EXTERNAL_ALLOWED_SUBS`
(default empty: nobody), and it can only touch such kinds. Outcomes: `applied` (status `applied`,
`apply_result` records the external ref), `rejected`, and `changes_requested` (a new terminal
status; the bot submits a new proposal). The hold stores `decision_source = external`, the resolver
as `decided_by_actor_id`, the reviewers' note as `decision_note` and the system's id as
`external_ref`. It is idempotent on `(proposal_id, outcome)`; a different outcome, or a proposal that
is withdrawn or otherwise not pending, is `already_decided`. Inputs: `note` is required (non-blank, at
most `MAX_DECISION_REASON_LENGTH` characters) for `rejected` and `changes_requested`; `external_ref` is
required, printable and at most `MAX_EXTERNAL_REF_LENGTH` (200) characters. The response is the
proposal plus `already_recorded` (true when the outcome was already on record). Error codes, prefixed
in the tool's message: `unknown_proposal`, `not_externally_resolved`, `already_decided`,
`invalid_request`. The submitting bot sees status, note and `external_ref` but never
`decided_by_actor_id`, so neither a reviewer nor the service identity is disclosed.

**Forwarded refusals (`POST /proposals/{id}/forward-refusal`, TECH-9214).** When Arcadia refuses a
forwarded `catalog_candidate` (400/409/422), the approvals forwarder reports it on this service-only
route (scope `proposals:forward_refusal`, sub on `PROPOSAL_FORWARD_REFUSAL_ALLOWED_SUBS`, default
empty), so the agent learns why. It closes a pending proposal of an externally resolved kind as
`rejected` with `decision_source = external`, stores the note as `decision_note` and Arcadia's
`{code, errors: [{path, rule, message}]}` (at most 20 errors, fields cut to 500 characters, other keys
dropped) in the `external_refusal` JSONB column, and returns both through `proposals_get`. Idempotent:
a proposal already rejected this way is 200 `already_recorded` whatever the repeat says. Unknown hold
or an owner-decided kind: 404 `unknown_proposal`; not pending: 409 `already_decided`; bad body: 400
`invalid_request`. It applies nothing and writes nothing outward.

Optional, operator-controlled exception for `arcana_source_add` only: `CROSS_BRAIN_AUTO_APPROVE_RULES`
(comma-separated rule names, default empty). A judge verdict with `approved=True` and `rule=<name>`
where the name is on that list stands in for the owners' approvals: the claim records
`cross_brain.auto_rule` and an audit row (`proposal.cross_brain_auto_approved`), `decision_source`
is `auto`, and `approvals` stays empty. `site_account_add` always requires human approval. The list
is read live, at submit and again before the write, so removing a name stops a hold that has not yet
applied. The criteria for a rule (who may submit, which targets, caps, screens) live in the judge
plugin, not here; with the list empty nothing changes.

## 11. Deployment

See [README.md: Deployment](../README.md#deployment) for setup and
configuration. The service is a standard Python HTTP process: a PostgreSQL
database, env-var-sourced secrets, and `entrypoint.sh` runs
`alembic upgrade head` automatically before the server starts.

## 12. Delivery plan

1. ~~Standards-compliant scaffold~~: done (FastMCP + MultiAuth, scopes middleware,
 structlog, Docker, CI, tests green, connectivity verified end-to-end with an
 agent JWT over streamable HTTP).
2. ~~Domain layer~~: done: SQLAlchemy models + Alembic migrations, service layer
 with the access rules above (including invite→accept and the two-axis
 conversation/message-type model), Pydantic schemas, MCP tools, tests against
 real Postgres (uniform denials, membership enforcement, invite/accept/decline
 flow, seq race-safety, state machine, expiry, rate limits, audit completeness).
3. ~~Infrastructure~~: done: deployed and running.
4. Integrate: EA agents connect as MCP clients with agent JWTs.
