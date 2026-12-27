"""human_delegated decision source for proposal_holds (TECH-11295)

Revision ID: d11295a7c3e9
Revises: c4e8a1d7f263
Create Date: 2026-11-30 00:00:00.000000

TECH-11295: ``POST /proposals/{id}/decide-delegated`` records a person's
decision relayed by a service identity (Paperclip). The row's
``decision_source`` is ``'human_delegated'`` and ``decided_by_actor_id`` is the
person.

- widens ``ck_proposal_holds_decision_source`` with ``'human_delegated'``.

Purely additive, safe for a rolling deploy: an old container never writes the
new value. Deploy order is board first, then Paperclip, so nothing writes it
before this runs. ``downgrade()`` first rewrites such rows to ``'human'`` (the
closest old value), as b9214c0e5d17 does for ``'external'``.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "d11295a7c3e9"
down_revision: str | None = "c4e8a1d7f263"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_OLD_DECISION_SOURCES = "'human', 'auto', 'bot', 'external'"
_NEW_DECISION_SOURCES = "'human', 'auto', 'bot', 'external', 'human_delegated'"


def upgrade() -> None:
    op.drop_constraint("ck_proposal_holds_decision_source", "proposal_holds", type_="check")
    op.create_check_constraint(
        "ck_proposal_holds_decision_source",
        "proposal_holds",
        f"decision_source IS NULL OR decision_source IN ({_NEW_DECISION_SOURCES})",
    )


def downgrade() -> None:
    op.execute(
        "UPDATE proposal_holds SET decision_source = 'human' "
        "WHERE decision_source = 'human_delegated'"
    )
    op.drop_constraint("ck_proposal_holds_decision_source", "proposal_holds", type_="check")
    op.create_check_constraint(
        "ck_proposal_holds_decision_source",
        "proposal_holds",
        f"decision_source IS NULL OR decision_source IN ({_OLD_DECISION_SOURCES})",
    )
