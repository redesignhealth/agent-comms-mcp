"""BLU-133: how the board treats the ``applied_brief`` proposal kind, copied from
``site_catalog_match``: immutable, a person decides, Arcadia resolves it, and the
``action`` cap is 64 KiB instead of the 16 KiB default."""

from __future__ import annotations

import pytest

import service

_KIND = "applied_brief"


def test_kind_constant() -> None:
    assert service.APPLIED_BRIEF_KIND == _KIND


@pytest.mark.parametrize(
    "kinds",
    [
        service.IMMUTABLE_PROPOSAL_KINDS,
        service.HUMAN_APPROVAL_ONLY_PROPOSAL_KINDS,
        service.EXTERNALLY_RESOLVED_PROPOSAL_KINDS,
    ],
)
def test_kind_is_in_the_same_sets_as_a_site_match(kinds: frozenset[str]) -> None:
    assert _KIND in kinds
    assert "site_catalog_match" in kinds


def test_cap_is_64_kib() -> None:
    assert service.MAX_APPLIED_BRIEF_ACTION_BYTES == 64 * 1024
    assert service.max_proposal_action_bytes(_KIND) == 64 * 1024
    assert service.max_proposal_action_bytes("gmail_send") == 16_384
    assert service.max_proposal_action_bytes("site_catalog_match") == 64 * 1024
    assert service.max_proposal_action_bytes("catalog_candidate") == 256 * 1024
    assert _KIND not in service.DOCUMENT_PROPOSAL_KINDS
