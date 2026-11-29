"""Directory seam: who is an agent, beyond what the board itself knows.

``plugins.DIRECTORY_PROVIDER`` selects the provider behind the read-only
``comms_get_agent_profile`` / ``comms_search_agents`` / ``comms_lookup_agent``
tools. The built-in ``board`` provider answers from the board's own ``agents``
table; a deployment can plug in a richer one (``pkg.module:factory``) that fills
the provider-only profile fields. Each provider is authoritative for the profiles
it returns -- the board never merges two providers' answers.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from sqlalchemy import func, or_, select

import plugins
import service
from db import get_session_factory
from models import Agent

MAX_SEARCH_LIMIT = 50

# Board agent status "suspended" is reported to directory readers as "inactive".
_STATUS = {"active": "active", "suspended": "inactive"}


@dataclass(frozen=True)
class DirectoryCaller:
    """Verified caller identity; built from token claims only, never tool params."""

    identity: str
    kind: Literal["agent", "human"]
    agent_key: str | None


@dataclass(frozen=True)
class DirectoryPage:
    """``error`` is None, ``"unavailable"``, or ``"invalid_request: <reason>"``."""

    profiles: list[dict[str, Any]]
    next_cursor: str | None
    error: str | None


class DirectoryProvider(Protocol):
    async def get_profile(self, caller: DirectoryCaller, directory_id: str | None) -> DirectoryPage:
        """``directory_id=None`` means the caller's own profile; none found -> empty page."""
        ...

    async def search(
        self, caller: DirectoryCaller, query: str, limit: int, cursor: str | None
    ) -> DirectoryPage: ...

    async def lookup(
        self, caller: DirectoryCaller, id_type: str, id_value: str
    ) -> DirectoryPage: ...


def build_profile(
    *,
    directory_id: str,
    status: str,
    board_sub: str | None = None,
    board_agent_id: str | None = None,
    display_name: str | None = None,
    owner_email: str | None = None,
    is_shared: bool | None = None,
    description: str | None = None,
    capabilities: list[str] | None = None,
    platform: str | None = None,
    external_ids: dict[str, list[str]] | None = None,
    agent_card: dict[str, Any] | None = None,
    links: list[dict[str, Any]] | None = None,
    updated_at: str | None = None,
) -> dict[str, Any]:
    """The generic profile: every key always present, empty values per the schema."""
    return {
        "directory_id": directory_id,
        "board_sub": board_sub,
        "board_agent_id": board_agent_id,
        "display_name": display_name,
        "owner_email": owner_email,
        "is_shared": is_shared,
        "status": status,
        "description": description,
        "capabilities": capabilities or [],
        "platform": platform,
        "external_ids": external_ids or {},
        "agent_card": agent_card,
        "links": links or [],
        "updated_at": updated_at,
    }


def _board_profile(agent: Agent) -> dict[str, Any]:
    return build_profile(
        directory_id=str(agent.id),
        board_sub=agent.sub,
        board_agent_id=str(agent.id),
        display_name=agent.display_name,
        owner_email=agent.owner_email,
        is_shared=agent.is_shared,
        status=_STATUS.get(agent.status, "inactive"),
    )


async def _page(agents: list[Agent], next_cursor: str | None = None) -> DirectoryPage:
    """Drop agents the configured ``ActiveChecker`` reports retired, like comms_list_agents."""
    checker = plugins.get_active_checker()
    flags = await asyncio.gather(*(service._is_active_safe(checker, a.sub) for a in agents))
    visible = [a for a, active in zip(agents, flags, strict=True) if active]
    return DirectoryPage([_board_profile(a) for a in visible], next_cursor, None)


class BoardDirectoryProvider:
    """``board`` -- the default. Answers only from the board's ``agents`` table."""

    async def get_profile(self, caller: DirectoryCaller, directory_id: str | None) -> DirectoryPage:
        if directory_id is None:
            stmt = select(Agent).where(Agent.sub == caller.identity)
        else:
            try:
                agent_id = uuid.UUID(directory_id)
            except ValueError:
                return DirectoryPage([], None, "invalid_request: directory_id must be a UUID")
            stmt = select(Agent).where(Agent.id == agent_id)
        async with get_session_factory()() as session:
            agent = (await session.execute(stmt)).scalar_one_or_none()
        return await _page([agent] if agent else [])

    async def search(
        self, caller: DirectoryCaller, query: str, limit: int, cursor: str | None
    ) -> DirectoryPage:
        # Suspended agents are omitted from enumeration, as in comms_list_agents.
        stmt = (
            select(Agent)
            .where(
                Agent.status == "active",
                or_(
                    Agent.display_name.icontains(query, autoescape=True),
                    Agent.owner_email.icontains(query, autoescape=True),
                ),
            )
            .order_by(Agent.sub)
            .limit(limit + 1)
        )
        if cursor:
            stmt = stmt.where(Agent.sub > cursor)
        async with get_session_factory()() as session:
            rows = list((await session.execute(stmt)).scalars())
        has_more = len(rows) > limit
        rows = rows[:limit]
        return await _page(rows, rows[-1].sub if has_more else None)

    async def lookup(self, caller: DirectoryCaller, id_type: str, id_value: str) -> DirectoryPage:
        if id_type == "board_sub":
            cond = Agent.sub == id_value
        elif id_type == "owner_email":
            cond = func.lower(Agent.owner_email) == id_value.strip().lower()
        elif id_type == "board_agent_id":
            try:
                cond = Agent.id == uuid.UUID(id_value)
            except ValueError:
                return await _page([])
        else:
            return await _page([])
        stmt = select(Agent).where(cond).order_by(Agent.sub).limit(MAX_SEARCH_LIMIT)
        async with get_session_factory()() as session:
            rows = list((await session.execute(stmt)).scalars())
        return await _page(rows)


def board_provider_factory() -> DirectoryProvider:
    return BoardDirectoryProvider()


__all__ = [
    "BoardDirectoryProvider",
    "DirectoryCaller",
    "DirectoryPage",
    "DirectoryProvider",
    "board_provider_factory",
    "build_profile",
]
