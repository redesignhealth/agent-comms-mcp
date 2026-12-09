"""What an agent must follow to submit a proposal of a given kind (TECH-9214).

``proposals_schema(kind)`` returns this. Three kinds have a schema, each with a short guide:

* ``catalog_candidate``: the vendored copy of Arcadia's payload JSON Schema (version 7). The
  file is byte-identical to the copy the approvals service validates against and forwards with;
  ``catalog_candidate_payload.schema.pin.json`` beside it records Arcadia's commit and the
  file's sha256, and the tests pin both, so the two repos can only drift on purpose (the
  approvals service also refuses to forward while its sha256 differs from Arcadia's).
* ``site_catalog_match`` (BLU-18, version 1): a provisional local copy authored from the spec.
  Its pin has ``commit: null`` and the tests pin the file to its own sha256 only, until
  Arcadia publishes its file. The structure check at submit lives in the approvals plugin.
* ``applied_brief`` (BLU-133, version 1): the vendored copy of Arcadia's payload schema, pinned
  the same way as the site match (``applied_brief_payload.schema.pin.json``).
"""

from __future__ import annotations

import copy
import hashlib
import json
from importlib import resources
from typing import Any

SCHEMA_RESOURCE = "catalog_candidate_payload.schema.json"
PIN_RESOURCE = "catalog_candidate_payload.schema.pin.json"
SITE_MATCH_SCHEMA_RESOURCE = "site_catalog_match_payload.schema.json"
SITE_MATCH_PIN_RESOURCE = "site_catalog_match_payload.schema.pin.json"
APPLIED_BRIEF_SCHEMA_RESOURCE = "applied_brief_payload.schema.json"
APPLIED_BRIEF_PIN_RESOURCE = "applied_brief_payload.schema.pin.json"

_FACT_CHECK = [{"round": 1, "agreement_score": 85, "issues_low": 2}]

CATALOG_CANDIDATE_GUIDE = """\
A catalog_candidate proposes one change to Arcadia's opportunity catalog. A submission that breaks
any rule below is refused at submit with 422 and a list of {path, rule} errors; nothing is stored.
Arcadia checks it again against the live catalog and may still refuse it; then the proposal is
closed as rejected and proposals_get shows Arcadia's code and field errors in decision_note.

Before you write a create or upsert, call catalog_get(target_key) with the same target_key
("concept:<slug>", "pair:<concept-slug>:<MARKET>" or "capability_map:<concept-slug>"). It
returns {target_key, target_type, exists, status, version, payload}:
- exists false -> propose a create (a capability map is never created: see "Capability map" below,
  it is always an upsert, with no base_version while no map exists). For a pair whose concept is
  not in the catalog either (catalog_get("concept:<slug>") says exists false), see "New concept
  with its first row" below.
- exists true -> propose an upsert, never a create. Start from "payload" (the row in the payload
  shape below). For a pair, send "version" as base_version; a concept has no version, so send none.
- status "deleted" (exists is still true): the target was soft-deleted; an upsert restores it.
If catalog_get fails or says it is not configured you cannot see the catalog: say so rather than
guess, and do not propose a create.

action fields (proposals_submit(kind="catalog_candidate", action=...)):
- action_type: "create" | "upsert" | "delete".
- target_id: "concept:<slug>" for a concept, "pair:<concept-slug>:<MARKET>" for one concept in one
  market, "capability_map:<concept-slug>" for a concept's capability map. <slug> is lowercase words
  joined by single hyphens ([a-z0-9]+(-[a-z0-9]+)*); <MARKET> is exactly two capital letters, such
  as US. No other form is accepted.
- create / upsert: "payload" (required) is the schema's ConceptPayload for a concept target,
  ConceptMarketPayload for a pair target or CapabilityMapPayload for a capability map target, and
  must name the same slug (and market) as target_id.
  Also required: "fact_check", a non-empty list of rounds {round >= 1, agreement_score 0-100,
  issues_high/medium/low >= 0, open_issue_count >= 0}; no minimum score, at most 20 rounds.
  Optional: "citations" (at most 10, each resolving to YOUR OWN stored sources; same shape as Arcana
  brain proposals), "reason" (text, at most 2000 characters).
- upsert only: "base_version" (integer >= 1), the catalog version you edited. Arcadia
  requires it when it already holds that pair (or capability map); omit it only if it is new.
  Never on create.
- delete: only target_id, action_type and "reason" (required, non-empty, at most 2000 characters);
  "fact_check" and "citations" are optional. No payload: the schema's DeletePayload definition is
  built by the approvals service from target_id and reason; never send a payload on a delete.
- New concept with its first row: a brand-new idea is ONE proposal, a create of
  "pair:<slug>:<MARKET>" whose payload also carries "concept", an object with the fields of a
  concept create (slug, name, summary, domain_code, value_types). concept.slug must equal
  concept_slug, the payload must say schema_version 3, 4, 5, 6 or 7, and one approval creates the
  concept and
  the row's first version. Rules: send "concept" only on a create and only when the concept does
  not exist (the concept exists -> never send it; otherwise Arcadia refuses with CONCEPT_EXISTS
  or, on an upsert, CONCEPT_NOT_ALLOWED); only one open candidate may create a given concept, so a
  second row for the same new concept waits until the first is decided and is then sent WITHOUT
  "concept" (CONCEPT_CREATION_PENDING); an unknown domain_code is refused at
  payload.concept.domain_code.
- Payload rules the schema alone cannot say: a related company's source_url is lowercase http:// or
  https:// with a host and no spaces; a "works" version has exactly one assessment per kind (impact,
  technical, uptake) plus research_depth and sources_as_of; value_low is not above value_high;
  no repeated assessment kind, assessment flag or fact-check round; citation "supports" entries
  name a real assessment kind or an in-range index into related_companies/replaces (version 5: also
  outcomes/signals).
- Schema version 5 adds optional fields; omit any you have no evidence for. On a concept (also
  payload.concept): taxonomy_area_code (the code of a taxonomy area) and workflow_label; value_types
  may also use "quality" and "experience". Choose taxonomy_area_code from the list catalog_taxonomy
  returns (read it once per task); never invent a code, an unknown one is refused with
  unknown_taxonomy_area, and do not copy the example's code unless it fits your
  concept. The list has three levels: domain, functional area, area. Only an AREA code is sent,
  as taxonomy_area_code; domain and functional-area codes are for orientation only, and a
  taxonomy DOMAIN code is not the concept's domain_code (different lists). Use each area's
  definition to choose the one that fits. If catalog_taxonomy is unavailable or not configured,
  leave taxonomy_area_code and workflow_label out, say so, and never guess. On a
  pair's version: problem, solution_approach,
  likely_sponsor_role, next_step, impact_formula, impact_inputs [{name, value (number or
  text), unit,
  source_note}], outcomes [{outcome_type clinical | financial | patient_experience |
  staff_experience | operational, summary}], data_and_systems_needed [{kind data | system, name,
  note}] and signals [{kind portfolio_traction | market | regulatory | other, summary}]; an
  assessment may carry grid_version, grid_row and evidence_tier; a related company category and
  disclosure_label. Any payload may carry research_skill_version. A citation may support an outcome
  or a signal: {"target_type": "outcome" | "signal", "index": <0-based index into that
  list>}. Arcadia
  refuses every version 5 field on a payload that says schema_version 2, 3 or 4, so a payload that
  uses one must say 5, 6 or 7. Say the schema_version this tool reports (the board's current one)
  only when your skill says Arcadia serves that version; the board accepts a version before
  Arcadia does, and Arcadia would refuse it. Version 5 and 6 fields stay valid under version 7.
- Schema version 6 adds one optional field on a pair's version: first_page, the first-level page, a
  general one-page summary of the opportunity for a hospital reader. It needs schema_version 6
  (Arcadia refuses it on a payload that says 2 to 5), so send it only when your skill says Arcadia
  serves version 6. The board checks only the SHAPE of the page (field names, types, the listed
  values); Arcadia enforces every limit below and refuses the whole page, naming the field. Fields:
  summary, faces, typical_sponsor, problem, approaches [{label, text}], signals, ratings,
  hospital_needs, building_blocks [{name, kind}], and either examples [{organisation, what_changed,
  meta}] with peers_saw, or build_factors [{name, sentence, status}] with adoption_path; the page
  needs examples or else both build_factors and adoption_path. Limits (Arcadia's first_page_rules):
  summary at most 28 words; typical_sponsor at most 5 words; faces one or two of Clinicians,
  Patients, Operations, none repeated; problem at most 3 items of 20 words; signals at most 2
  items of 16 words; peers_saw at most 3 items of 16 words; hospital_needs at most 3 items of 14
  words; adoption_path at most 4 items of 20 words; approaches 2 or 3, each label at most 4 words
  and text at most 24 words; examples at most 3, each what_changed at most 24 words and meta at
  most 3 tags of 4 words; build_factors at most 3, each sentence at most 24 words and status at
  most 3 words; building_blocks at most 4, kind application or platform, name at most 4 words.
  ratings has impact, difficulty_to_build, path_to_adoption and execution_risk, each {level, why}
  with why at most 22 words; impact level is low, medium, high or transformative, the other three
  low, medium or high. path_to_adoption cannot be high when there are no examples. No text may
  contain a figure: a number followed by % or the word percent, a currency symbol ($, euro, pound,
  yen) or a currency code (USD, EUR, GBP, CAD) next to a number. No blank text. The page's ratings
  are separate from the version's assessments: neither is derived from the other.
- Schema version 7 adds two optional texts on first_page: short_title (at most 5 words) and
  impact_line (at most 10 words). Both need schema_version 7 (Arcadia refuses them on a payload
  that says 2 to 6), so send them only when your skill says Arcadia serves version 7. The board
  checks only that they are text; Arcadia enforces the word limits.
- Capability map (since schema version 4): a concept's mapping to the capability rubric is a
  catalog_candidate with target_id "capability_map:<concept-slug>" and action_type "upsert" only
  (no create, no delete). Call catalog_capabilities first: it returns {rubric_sha256, capabilities:
  [{capability, sub_capability, description}]}. The payload is the schema's CapabilityMapPayload:
  {schema_version 4, 5, 6 or 7, concept_slug (the <concept-slug> part of target_id), rubric_sha256
  (exactly as
  catalog_capabilities gave it), items}, 1 to 8 items, each {capability, sub_capability (labels
  exactly as listed), relation "addresses" | "requires", weight 1-3, min_level 2 or 3 (required for
  "requires", never for "addresses"), rationale (at most 400 characters)}; no item repeats a
  (capability, sub_capability, relation). catalog_get("capability_map:<slug>") returns the current
  map and its version: when a map exists send that version as base_version (Arcadia refuses an
  upsert without it, BASE_VERSION_REQUIRED). Arcadia may refuse with CONCEPT_NOT_FOUND,
  UNKNOWN_CAPABILITY or RUBRIC_MISMATCH. fact_check is required as for any create or upsert.
- No unknown fields anywhere. Do not include health-system material; it is refused.
- schema_version in a payload: a capability map must say 4, 5, 6 or 7. Concept, pair and delete
  payloads may say 2 to 7 (an embedded concept needs 3 to 7); it defaults to the schema's version
  when omitted.
"""


SITE_CATALOG_MATCH_GUIDE = """\
A site_catalog_match returns ONE catalog match for ONE site: your score, your call and the evidence
lines behind it. One proposal per match. The board checks structure only; Arcadia checks the site,
that you are that site's agent, that the row is in your shortlist and every citation, and staff
decide. It is never auto-approved. A submission that breaks any rule below is refused at submit
with 422 and a list of {path, rule} errors; nothing is stored. Arcadia may still refuse it; then the
proposal is closed as rejected and proposals_get shows Arcadia's code and errors. When staff decide,
proposals_get shows applied (accepted) or rejected (dismissed, or superseded by a newer run).

action fields (proposals_submit(kind="site_catalog_match", action=...)):
- action_type: exactly "rank".
- target_id: "site-match:<site-slug>:<concept-slug>:<MARKET>:r<seq>". <site-slug> and <concept-slug>
  are lowercase words joined by single hyphens; <MARKET> is exactly two capital letters, such as DE;
  <seq> is the ranking request sequence number you were given. A new run uses a new <seq>, so it
  never collides with an earlier pending proposal. An open proposal is never edited in place: to
  change it, withdraw it and submit again.
- payload (required): the schema's root object (schema_version 1). target_key is
  "pair:<concept-slug>:<MARKET>" and must match target_id. Send row_version exactly as the shortlist
  gave it.
- agent_score 0-100 and proposed_call "strong" | "possible" | "blocked".
- need: up to 6 lines {type, strength high|medium|low, statement, citations}. type is one of
  interview_pain_point, interview_priority, sponsor_interest, document, champion_role_present.
  capability_gap and market_fit are Arcadia's own computed lines: never send them.
- risk: up to 6 lines {type, severity high|medium|low, statement, citations}. type is one of
  regulatory_or_market, interview_objection, existing_solution, no_sponsor, data_or_infrastructure,
  obstacle_role_present, other. geography_not_viable, prerequisite_missing, weak_catalog_evidence
  and prior_dismissal are Arcadia's: never send them.
- Every line needs at least one citation. The only exception is a risk line of type no_sponsor or
  other that carries "absence": {"searched": "<what you read and found nothing in>"}.
- Citations point into text Arcadia already holds; there is no quote field. Kinds:
  interview_answer {review_id, start, length}, site_document {document_id, start, length},
  assessment_score {run_seq, capability, sub_capability}, catalog_row {target_key, version, field}.
  start is a 0-based character offset.
- Text limits: statement 400 characters, rationale 600, client_summary_draft 300 (optional, no
  names, quotes or scores), follow_up_questions at most 3 (optional, each 300).
- No quotes and no person names. Paraphrase by role ("the Chief Nursing Officer") and cite by id and
  offset. Arcadia refuses a name of a site contact.
- No unknown fields anywhere. action is capped at 64 KiB serialized.
- Do not call verify_citations or add brain citations: this kind has none of the board's citation
  check. The board's health-system content screen is not applied either: this is site content.
"""


APPLIED_BRIEF_GUIDE = """\
An applied_brief is a site agent's brief for ONE site and ONE catalog opportunity: only the parts
of the generic brief that this site's own evidence changes. Submit one only for a task Arcadia
sent you that asks for one. One proposal per site and opportunity per task. The board checks
structure only; Arcadia checks the site, that you are that site's agent, the request and every
citation, and a person decides in Arcadia. It is never auto-approved. A submission that breaks any
rule below is refused at submit with 422 and a list of {path, rule} errors; nothing is stored.
Arcadia may still refuse it; then proposals_get shows rejected, with Arcadia's code and errors.

action fields (proposals_submit(kind="applied_brief", action=...)):
- action_type: exactly "draft".
- target_id: "applied-brief:<site-slug>:<concept-slug>:<MARKET>". Slugs are lowercase words joined
  by single hyphens; <MARKET> is exactly two capital letters, such as DE. It must match the
  payload's site_slug and target_key.
- payload (required): the schema's root object (schema_version 1). Copy request_id, site_slug,
  target_key ("pair:<concept-slug>:<MARKET>") and row_version from the task. Do not invent them.
- mode: "first_draft"; "update" (send only what new site knowledge changes); "revision" (after a
  reviewer's note). site_knowledge_as_of (date-time) is always required. outside_research_as_of
  (YYYY-MM-DD) only when outside research was done in this draft: otherwise leave the key out. null
  is refused. summary: at most 400 characters.
- rows: include a row only when the site's evidence changes it. Leave a row out to keep the generic
  text. Each row is {text, citations}. The keys: stated_priority (what the site says it wants),
  problem_in_site_words (the problem as the site describes it), site_data (the site's own data on
  it), readiness (what the site has or lacks to adopt it), site_baseline (where the site stands
  today).
- facts: up to 12 typed site facts {type, statement, citations, value optional}. You state facts.
  You never move a rating and never compute sizing: Arcadia does that.
- open_questions: up to 12. Required thinking, not filler. Ask one for each thing you could not
  ground. Give the row (affects_row) and rating (affects_rating) it affects, why_it_matters, and
  role_to_ask: a role, never a person's name. Set rank 1 on the question whose answer would change
  the brief most.
- Citations. Site evidence is cited exactly as for a site_catalog_match: interview_answer,
  site_document, assessment_score, catalog_row. Use arcana_source {source_id, start, length} for
  something found in the site's Arcana knowledge. Use external {url, title, retrieved_on, tier} for
  an outside source; tier is "structured_data" or "public_web". The site's own word wins a conflict.
  A fact supported only by external citations is shown as "confirm with the site".
- No person's name in any free text. Optional keys are left out, never null. No unknown fields.
  action is capped at 64 KiB serialized.
- It cannot be edited after submitting. To change it, withdraw it and submit again.
"""


def _concept_example() -> dict[str, Any]:
    return {
        "target_id": "concept:remote-patient-monitoring",
        "action_type": "create",
        "payload": {
            "schema_version": 3,
            "slug": "remote-patient-monitoring",
            "name": "Remote patient monitoring",
            "summary": "Devices and workflows that track patients at home.",
            "domain_code": "remote-monitoring-home-health-wearables",
            "value_types": ["cost"],
        },
        "fact_check": copy.deepcopy(_FACT_CHECK),
    }


def _assessment(kind: str, rating: str, **extra: Any) -> dict[str, Any]:
    return {
        "kind": kind,
        "rating": rating,
        "confidence": "medium",
        "rationale": f"Why {kind} is {rating}.",
        **extra,
    }


def _pair_example() -> dict[str, Any]:
    return {
        "target_id": "pair:remote-patient-monitoring:US",
        "action_type": "upsert",
        "base_version": 3,
        "payload": {
            "schema_version": 3,
            "concept_slug": "remote-patient-monitoring",
            "market_code": "US",
            "version": {
                "viability": "works",
                "works_score": 70,
                "confidence_score": 60,
                "build_scope": "core",
                "deciding_feature": "Finance owns the budget",
                "research_depth": "web_checked",
                "sources_as_of": "2026-06-30",
                "assessments": [
                    _assessment(
                        "impact",
                        "green",
                        value_low=1000000,
                        value_high=2000000,
                        value_unit="USD per year",
                        value_basis="range",
                    ),
                    _assessment("technical", "amber"),
                    _assessment("uptake", "amber", flags=["vendor_sourced"]),
                ],
                "citations": [
                    {
                        "title": "Hospital finance survey",
                        "year": 2025,
                        "url": "https://example.org/survey",
                        "source_type": "survey",
                        "supports": [
                            {"target_type": "assessment", "assessment_kind": "impact"},
                            {"target_type": "related_company", "index": 0},
                        ],
                    }
                ],
                "related_companies": [
                    {
                        "company": "Incumbent Co",
                        "source_url": "https://example.org/incumbent",
                        "role_in_space": "Incumbent",
                        "description": "Sells the report today.",
                    }
                ],
                "fact_check_rounds": [{"round": 1, "agreement_score": 85}],
            },
        },
        "fact_check": copy.deepcopy(_FACT_CHECK),
    }


def _new_concept_example() -> dict[str, Any]:
    return {
        "target_id": "pair:remote-patient-monitoring:US",
        "action_type": "create",
        "payload": {
            "schema_version": 3,
            "concept_slug": "remote-patient-monitoring",
            "market_code": "US",
            "concept": {
                "slug": "remote-patient-monitoring",
                "name": "Remote patient monitoring",
                "summary": "Devices and workflows that track patients at home.",
                "domain_code": "remote-monitoring-home-health-wearables",
                "value_types": ["cost"],
            },
            "version": {
                "viability": "not_viable",
                "works_score": 30,
                "confidence_score": 45,
                "build_scope": "n_a",
                "deciding_feature": "Payers already bundle the same monitoring.",
            },
        },
        "fact_check": copy.deepcopy(_FACT_CHECK),
    }


def _brief_example() -> dict[str, Any]:
    """A version 5 create of a new concept and its first row, with the generic brief fields."""
    return {
        "target_id": "pair:prior-authorization-automation:US",
        "action_type": "create",
        "payload": {
            "schema_version": 5,
            "research_skill_version": "0.3.1",
            "concept_slug": "prior-authorization-automation",
            "market_code": "US",
            "concept": {
                "slug": "prior-authorization-automation",
                "name": "Prior authorization automation",
                "summary": "Checks payer rules and assembles the request before staff touch it.",
                "domain_code": "revenue-cycle-management",
                "value_types": ["cost", "quality"],
                "taxonomy_area_code": "prior-authorization",
                "workflow_label": "Prior authorization",
            },
            "version": {
                "viability": "not_viable",
                "works_score": 55,
                "confidence_score": 50,
                "build_scope": "n_a",
                "deciding_feature": "Payer rules change faster than a vendor can track them.",
                "problem": "Staff spend hours per order on payer portals and delays hold up care.",
                "solution_approach": "Read the order, check the payer rule, prepare the request.",
                "likely_sponsor_role": "VP Revenue Cycle",
                "next_step": "Interview two revenue cycle leaders about denial rates.",
                "impact_formula": "orders per month x hours saved per order x loaded hourly cost",
                "impact_inputs": [
                    {"name": "orders per month", "value": 4000, "unit": "orders"},
                    {
                        "name": "hours saved per order",
                        "value": 0.5,
                        "unit": "hours",
                        "source_note": "Assumption; confirm in interviews.",
                    },
                ],
                "outcomes": [
                    {"outcome_type": "financial", "summary": "Fewer denied or delayed claims."},
                    {"outcome_type": "staff_experience", "summary": "Less time on payer portals."},
                ],
                "data_and_systems_needed": [
                    {"kind": "system", "name": "EHR", "note": "Orders and clinical notes."},
                    {"kind": "data", "name": "Payer rule sets"},
                ],
                "signals": [
                    {
                        "kind": "portfolio_traction",
                        "summary": "Two portfolio companies sell into this workflow.",
                    }
                ],
                "citations": [
                    {
                        "title": "Hospital finance survey",
                        "year": 2025,
                        "url": "https://example.org/survey",
                        "source_type": "survey",
                        "supports": [{"target_type": "outcome", "index": 0}],
                    }
                ],
            },
        },
        "fact_check": copy.deepcopy(_FACT_CHECK),
    }


def _first_page_pair_example() -> dict[str, Any]:
    """The brief example as a version 6 payload carrying a first page."""
    action = _brief_example()
    action["payload"]["schema_version"] = 6
    action["payload"]["version"]["first_page"] = _first_page_example()
    return action


def _first_page_example() -> dict[str, Any]:
    """A first-level page (schema version 6), examples shape: no figures, within the limits."""
    return {
        "summary": "Checks payer rules and prepares each authorization request for staff.",
        "faces": ["Operations", "Clinicians"],
        "typical_sponsor": "VP Revenue Cycle",
        "problem": ["Staff lose hours on payer portals and care waits on approvals."],
        "approaches": [
            {"label": "Rule checks", "text": "Check the payer rule before the request is sent."},
            {"label": "Request assembly", "text": "Prepare the request from the order and notes."},
        ],
        "signals": ["Two portfolio companies sell into this workflow."],
        "ratings": {
            "impact": {"level": "high", "why": "Faster approvals and less staff rework."},
            "difficulty_to_build": {"level": "medium", "why": "Payer rules vary often."},
            "path_to_adoption": {"level": "high", "why": "Peer hospitals already run it."},
            "execution_risk": {"level": "low", "why": "The pattern is proven elsewhere."},
        },
        "hospital_needs": ["Order and notes feed", "Payer rule access"],
        "building_blocks": [
            {"name": "EHR", "kind": "application"},
            {"name": "Rules engine", "kind": "platform"},
        ],
        "examples": [
            {
                "organisation": "Example General Hospital",
                "what_changed": "Staff stopped keying requests by hand.",
                "meta": ["Revenue cycle"],
            }
        ],
        "peers_saw": ["Fewer delayed approvals."],
    }


def _capability_map_example() -> dict[str, Any]:
    return {
        "target_id": "capability_map:remote-patient-monitoring",
        "action_type": "upsert",
        "base_version": 1,
        "payload": {
            "schema_version": 4,
            "concept_slug": "remote-patient-monitoring",
            "rubric_sha256": "0" * 64,
            "items": [
                {
                    "capability": "11. Tools and Technology",
                    "sub_capability": "Data",
                    "relation": "addresses",
                    "weight": 3,
                    "rationale": "Builds the shared data layer this sub-capability measures.",
                },
                {
                    "capability": "11. Tools and Technology",
                    "sub_capability": "Interoperability",
                    "relation": "requires",
                    "weight": 2,
                    "min_level": 2,
                    "rationale": "Needs feeds from clinical systems.",
                },
            ],
        },
        "fact_check": copy.deepcopy(_FACT_CHECK),
    }


def _delete_example() -> dict[str, Any]:
    return {
        "target_id": "pair:remote-patient-monitoring:CA",
        "action_type": "delete",
        "reason": "The market row duplicates another concept.",
    }


def _site_match_example() -> dict[str, Any]:
    return {
        "action_type": "rank",
        "target_id": "site-match:example-health-system:discharge-coordination:DE:r3",
        "payload": {
            "schema_version": 1,
            "ranking_request_id": "7d0c4f1e-2b6a-4c51-9a37-1f5e8d2a0b64",
            "site_slug": "example-health-system",
            "target_key": "pair:discharge-coordination:DE",
            "row_version": 3,
            "agent_score": 86,
            "proposed_call": "strong",
            "rationale": "Two senior roles state the pain and one offers to sponsor it.",
            "need": [
                {
                    "type": "interview_pain_point",
                    "strength": "high",
                    "statement": "The Chief Nursing Officer says discharge to rehab is delayed "
                    "daily and has no owner.",
                    "citations": [
                        {
                            "kind": "interview_answer",
                            "review_id": "rev-0192",
                            "start": 112,
                            "length": 96,
                        }
                    ],
                },
                {
                    "type": "document",
                    "strength": "medium",
                    "statement": "The site's bed-days report shows 2.7 delayed-discharge days "
                    "per case.",
                    "citations": [
                        {
                            "kind": "site_document",
                            "document_id": "doc-0457",
                            "start": 4410,
                            "length": 58,
                        }
                    ],
                },
            ],
            "risk": [
                {
                    "type": "existing_solution",
                    "severity": "high",
                    "statement": "The Head of IT says a bed-management product is contracted "
                    "and goes live in March.",
                    "citations": [
                        {
                            "kind": "interview_answer",
                            "review_id": "rev-0188",
                            "start": 40,
                            "length": 88,
                        }
                    ],
                },
                {
                    "type": "no_sponsor",
                    "severity": "medium",
                    "statement": "No confirmed answer offers sponsorship for this.",
                    "absence": {"searched": "all 14 confirmed answers in the brief"},
                    "citations": [],
                },
            ],
            "follow_up_questions": ["Would finance sponsor a service-line margin view?"],
            "client_summary_draft": "Your teams described delays in discharge to rehabilitation.",
        },
    }


def _applied_brief_example() -> dict[str, Any]:
    """A first draft that changes three of the five rows (the other two keep the generic text)."""
    answer = {"kind": "interview_answer", "review_id": "rev-0192", "start": 0, "length": 120}
    document = {"kind": "site_document", "document_id": "doc-0457", "start": 4410, "length": 58}
    arcana = {"kind": "arcana_source", "source_id": "src-0031", "start": 10, "length": 40}
    external = {
        "kind": "external",
        "url": "https://example.org/reports/discharge-delays",
        "title": "A public report on discharge delays",
        "retrieved_on": "2026-12-07",
        "tier": "public_web",
    }
    return {
        "action_type": "draft",
        "target_id": "applied-brief:example-health-system:discharge-coordination:DE",
        "payload": {
            "schema_version": 1,
            "request_id": "6f1b7c52-0a43-4f0e-9a55-3c2f4d9a1b10",
            "site_slug": "example-health-system",
            "target_key": "pair:discharge-coordination:DE",
            "row_version": 3,
            "mode": "first_draft",
            "site_knowledge_as_of": "2026-12-08T14:30:00Z",
            "outside_research_as_of": "2026-12-07",
            "rows": {
                "stated_priority": {
                    "text": "The Chief Nursing Officer ranks faster discharge to rehab first.",
                    "citations": [answer],
                },
                "site_data": {
                    "text": "The bed-days report shows 2.7 delayed-discharge days per case.",
                    "citations": [document, external],
                },
                "readiness": {
                    "text": "A legacy discharge tool is in place, so the work is integration.",
                    "citations": [document, arcana],
                },
            },
            "facts": [
                {
                    "type": "incumbent_tool",
                    "statement": "Discharge planning runs in a legacy tool.",
                    "citations": [document, arcana],
                    "value": "LegacyPlan",
                }
            ],
            "open_questions": [
                {
                    "question": "Who owns the discharge lounge budget?",
                    "affects_row": "sponsor",
                    "affects_rating": "uptake",
                    "why_it_matters": "A budget owner changes the next step.",
                    "role_to_ask": "Chief Nursing Officer",
                    "rank": 1,
                }
            ],
            "summary": "This site already has a discharge tool, so the work is integration.",
        },
    }


def _read_json(name: str) -> dict[str, Any]:
    loaded = json.loads((resources.files("providers") / name).read_text(encoding="utf-8"))
    assert isinstance(loaded, dict)
    return loaded


def schema_bytes(resource: str = SCHEMA_RESOURCE) -> bytes:
    return (resources.files("providers") / resource).read_bytes()


def canonical_sha256(schema: dict[str, Any]) -> str:
    """SHA-256 of the schema as Arcadia's ``GET /catalog/v1/schema`` hashes it:
    canonical JSON (``sort_keys``, no spaces, ``ensure_ascii`` off, UTF-8). This
    is the hash the approvals forwarder compares; the pin file's ``sha256`` is
    the raw file's."""
    canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def catalog_candidate_schema() -> dict[str, Any]:
    pin = _read_json(PIN_RESOURCE)
    schema = _read_json(SCHEMA_RESOURCE)
    return {
        "kind": "catalog_candidate",
        "schema_version": pin["schema_version"],
        "schema_sha256": canonical_sha256(schema),
        "schema_source": {"repo": pin["repo"], "path": pin["path"], "commit": pin["commit"]},
        "schema": schema,
        "guide": CATALOG_CANDIDATE_GUIDE,
        "examples": {
            "create": _concept_example(),
            "upsert": _pair_example(),
            "create_pair_with_concept": _new_concept_example(),
            "create_pair_with_brief_v5": _brief_example(),
            "create_pair_with_first_page_v6": _first_page_pair_example(),
            "delete": _delete_example(),
            "upsert_capability_map": _capability_map_example(),
        },
    }


def site_catalog_match_schema() -> dict[str, Any]:
    pin = _read_json(SITE_MATCH_PIN_RESOURCE)
    schema = _read_json(SITE_MATCH_SCHEMA_RESOURCE)
    return {
        "kind": "site_catalog_match",
        "schema_version": pin["schema_version"],
        "schema_sha256": canonical_sha256(schema),
        "schema_source": {"repo": pin["repo"], "path": pin["path"], "commit": pin["commit"]},
        "schema": schema,
        "guide": SITE_CATALOG_MATCH_GUIDE,
        "examples": {"rank": _site_match_example()},
    }


def applied_brief_schema() -> dict[str, Any]:
    pin = _read_json(APPLIED_BRIEF_PIN_RESOURCE)
    schema = _read_json(APPLIED_BRIEF_SCHEMA_RESOURCE)
    return {
        "kind": "applied_brief",
        "schema_version": pin["schema_version"],
        "schema_sha256": canonical_sha256(schema),
        "schema_source": {"repo": pin["repo"], "path": pin["path"], "commit": pin["commit"]},
        "schema": schema,
        "guide": APPLIED_BRIEF_GUIDE,
        "examples": {"draft": _applied_brief_example()},
    }


SCHEMAS = {
    "catalog_candidate": catalog_candidate_schema,
    "site_catalog_match": site_catalog_match_schema,
    "applied_brief": applied_brief_schema,
}


def schema_for_kind(kind: str) -> dict[str, Any] | None:
    builder = SCHEMAS.get(kind) if isinstance(kind, str) else None
    return builder() if builder is not None else None
