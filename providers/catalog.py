"""``catalog_get`` and ``catalog_capabilities``: read Arcadia's opportunity catalog.

``catalog_get``: read one row of Arcadia's opportunity catalog (TECH-9214).

A bot proposing a ``catalog_candidate`` needs to know whether its target already
exists (create versus upsert) and, for a concept-market pair, the version it is
editing (``base_version``). This read-only tool asks Arcadia:

    GET {ARCADIA_CATALOG_INTAKE_URL}/catalog/v1/rows/{target_key}

``ARCADIA_CATALOG_INTAKE_URL`` is Arcadia's API base INCLUDING ``/api/v1``
(for example ``https://arcadia-dev.example/api/v1``). The read uses a short-lived
service token the board gets by exchanging a long-lived key:

    POST {ARCADIA_CATALOG_INTAKE_URL}/service/v1/token  {"api_key": "rai_svc_..."}
    -> {"access_token": "...", "token_type": "bearer", "expires_in": <seconds>}

OFF unless both ``ARCADIA_CATALOG_INTAKE_URL`` and ``ARCADIA_CATALOG_INTAKE_KEY``
are set (the tool then answers ``catalog_get is not configured``). The key and
token are never returned or logged. Rate-limited per bot (in memory, per process).

Arcadia answers ``{target_key, target_type, exists, status, version, payload}``;
a missing target is 200 ``{exists: false, status: null, version: null, payload:
null}`` (so a 404 means the route is not deployed, never "no such row"), and a
malformed key is 422 ``INVALID_TARGET_KEY``. The tool returns those six fields:
``payload`` is the row in the candidate payload shape
(``proposals_schema`` explains it), ``status`` is ``active``, ``deleted`` (a
soft-deleted target reads ``exists: true``; an upsert restores it) or ``null``,
and ``version`` is the pair's (or capability map's) current version (``null`` for a
concept). A ``capability_map:<concept-slug>`` key reads the concept's current capability map.

``catalog_capabilities`` reads ``GET {URL}/catalog/v1/capabilities`` (same token exchange):
``{rubric_sha256, capabilities: [{capability, sub_capability, description}]}``.

``catalog_taxonomy`` reads ``GET {URL}/catalog/v1/taxonomy`` (same token exchange):
``{sha256, domains: [{code, label, position, functional_areas: [{code, label, position,
areas: [{code, label, position, definition}]}]}]}`` (domain, functional area, area). An older
Arcadia answers two levels, ``domains: [{..., areas: [{code, label, position}]}]``, and that
shape is passed through unchanged.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from collections import deque
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

from providers.proposals import _require_bot_sub

logger = logging.getLogger(__name__)

catalog_server: FastMCP[Any] = FastMCP("catalog")

URL_ENV = "ARCADIA_CATALOG_INTAKE_URL"
KEY_ENV = "ARCADIA_CATALOG_INTAKE_KEY"
RATE_ENV = "CATALOG_GET_RATE_PER_MINUTE"
DEFAULT_RATE_PER_MINUTE = 30
MAX_RATE_PER_MINUTE = 600
TOKEN_PATH = "/service/v1/token"
ROWS_PATH = "/catalog/v1/rows/"
CAPABILITIES_PATH = "/catalog/v1/capabilities"
TAXONOMY_PATH = "/catalog/v1/taxonomy"
REFRESH_MARGIN = 120.0
KEY_PREFIX = "rai_svc_"
COOLDOWN_REJECTED = 300.0  # 401 INVALID_API_KEY: unknown or revoked; do not hammer
COOLDOWN_RATE_LIMITED = 30.0  # 429 without a usable Retry-After
COOLDOWN_UNAVAILABLE = 15.0  # 503 EXCHANGE_UNAVAILABLE and anything else
MAX_COOLDOWN = 300.0
MAX_EXPIRES_IN = 86400
TIMEOUT = httpx.Timeout(15.0, connect=5.0)
MAX_TARGET_LENGTH = 300
MAX_CONTENT_BYTES = 256 * 1024

_SLUG = r"[a-z0-9]+(?:-[a-z0-9]+)*"
_TARGET_RE = re.compile(rf"concept:{_SLUG}|pair:{_SLUG}:[A-Z]{{2}}|capability_map:{_SLUG}")
_TARGET_FORMS = "concept:<slug>, pair:<concept-slug>:<MARKET> or capability_map:<concept-slug>"
MAX_CAPABILITIES = 500
MAX_TAXONOMY_DOMAINS = 100
MAX_TAXONOMY_FUNCTIONAL_AREAS = 200  # across all domains
MAX_TAXONOMY_AREAS = 1000  # across all domains and functional areas
MAX_TAXONOMY_DEFINITION = 500  # characters; a longer definition is cut, not refused
_SHA256_RE = re.compile(r"[0-9a-f]{64}")

_NOT_CONFIGURED = "catalog_get is not configured"
_UNAVAILABLE = (
    "catalog_unavailable: the catalog lookup is unavailable, so whether the row exists is "
    "unknown; try again later and do not propose a create meanwhile"
)
_UNAVAILABLE_RUBRIC = (
    "catalog_unavailable: the capability rubric is unavailable; try again later and do not "
    "guess capability labels"
)
_UNAVAILABLE_TAXONOMY = (
    "catalog_unavailable: the taxonomy list is unavailable; try again later and do not guess "
    "taxonomy_area_code"
)
_TAXONOMY_NOT_DEPLOYED = (
    "catalog_unavailable: the taxonomy list could not be found at the configured Arcadia "
    "address (not deployed yet, or the address is wrong); do not guess taxonomy_area_code, "
    "leave it out"
)


def build_client() -> httpx.AsyncClient:
    """The HTTP client for Arcadia (tailnet proxy mounts when configured). Tests
    replace this."""
    from proposal_apply_http_client import tailnet_proxy_mounts

    return httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False, mounts=tailnet_proxy_mounts())


def _config() -> tuple[str, str] | None:
    url = os.environ.get(URL_ENV, "").strip()
    key = os.environ.get(KEY_ENV, "").strip()
    if not url or not key.startswith(KEY_PREFIX):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if not parts.hostname or parts.scheme not in ("https", "http"):
        return None
    if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
        return None
    return url.rstrip("/"), key


class _TokenCache:
    """One exchanged token, refreshed ``REFRESH_MARGIN`` before it expires."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = asyncio.Lock()
        self._ident: tuple[str, str] | None = None
        self._token: str | None = None
        self._refresh_at = 0.0
        self._blocked_until = 0.0

    def invalidate(self, token: str) -> None:
        if self._token == token:
            self._token = None

    async def get(
        self, client: httpx.AsyncClient, url: str, key: str, *, force: bool = False
    ) -> str | None:
        async with self._lock:
            ident = (url, key)
            if (
                not force
                and self._ident == ident
                and self._token is not None
                and self._clock() < self._refresh_at
            ):
                return self._token
            self._token, self._ident = None, ident
            if self._clock() < self._blocked_until:
                return None  # cooling down after a refusal
            try:
                resp = await client.post(url + TOKEN_PATH, json={"api_key": key})
            except httpx.HTTPError as exc:
                logger.warning("catalog_get: token exchange failed: %s", type(exc).__name__)
                self._blocked_until = self._clock() + COOLDOWN_UNAVAILABLE
                return None
            parsed = _parse_exchange(resp)
            if parsed is None:
                logger.warning("catalog_get: token exchange refused (HTTP %s)", resp.status_code)
                self._blocked_until = self._clock() + _cooldown(resp)
                return None
            token, lifetime = parsed
            margin = REFRESH_MARGIN if lifetime > 2 * REFRESH_MARGIN else lifetime / 2
            self._token, self._refresh_at = token, self._clock() + lifetime - margin
            return token


def _cooldown(resp: httpx.Response) -> float:
    """Seconds before the next exchange after a refusal."""
    if resp.status_code == 401:
        return COOLDOWN_REJECTED
    if resp.status_code == 429:
        try:
            after = float(resp.headers.get("retry-after", ""))
        except ValueError:
            return COOLDOWN_RATE_LIMITED
        return min(max(after, 1.0), MAX_COOLDOWN)
    return COOLDOWN_UNAVAILABLE


def _parse_exchange(resp: httpx.Response) -> tuple[str, int] | None:
    if resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    token, kind, expires = data.get("access_token"), data.get("token_type"), data.get("expires_in")
    if (
        not isinstance(token, str)
        or not token
        or any(c.isspace() for c in token)
        or not isinstance(kind, str)
        or kind.lower() != "bearer"
        or isinstance(expires, bool)
        or not isinstance(expires, int)
        or not 0 < expires <= MAX_EXPIRES_IN
    ):
        return None
    return token, expires


_tokens = _TokenCache()
_calls: dict[str, deque[float]] = {}


def _rate_limit() -> int:
    raw = os.environ.get(RATE_ENV, "").strip()
    try:
        value = int(raw) if raw else DEFAULT_RATE_PER_MINUTE
    except ValueError:
        return DEFAULT_RATE_PER_MINUTE
    return min(max(value, 1), MAX_RATE_PER_MINUTE)


def _check_rate(bot: str, now: float | None = None) -> None:
    now = time.monotonic() if now is None else now
    window = _calls.setdefault(bot, deque())
    while window and now - window[0] >= 60.0:
        window.popleft()
    if len(window) >= _rate_limit():
        raise ToolError(
            "rate_limited: too many catalog_get, catalog_capabilities and catalog_taxonomy calls; "
            "wait a minute and retry"
        )
    window.append(now)


def project(data: Any) -> dict[str, Any] | None:
    """Only ``target_key``, ``target_type``, ``exists``, ``status``, ``version`` and
    ``payload`` from Arcadia's reply, checked; ``None`` if it is not that shape."""
    if not isinstance(data, dict):
        return None
    exists, status = data.get("exists"), data.get("status")
    version, payload = data.get("version"), data.get("payload")
    target_key, target_type = data.get("target_key"), data.get("target_type")
    if not isinstance(exists, bool) or status not in (None, "active", "deleted"):
        return None
    if version is not None and (isinstance(version, bool) or not isinstance(version, int)):
        return None
    if payload is not None and not isinstance(payload, dict):
        return None
    if target_key is not None and not isinstance(target_key, str):
        return None
    if target_type not in (None, "concept", "pair", "capability_map"):
        return None
    return {
        "target_key": target_key,
        "target_type": target_type,
        "exists": exists,
        "status": status,
        "version": version,
        "payload": payload,
    }


@catalog_server.tool
async def get(target_key: str) -> dict[str, Any]:
    """Read-only: the current state of one catalog row in Arcadia, so you can
    choose ``create`` or ``upsert`` and set ``base_version`` before calling
    ``proposals_submit(kind="catalog_candidate")``.

    ``target_key`` is ``concept:<slug>``, ``pair:<concept-slug>:<MARKET>`` or
    ``capability_map:<concept-slug>`` (the same form as the proposal's ``target_id``).
    Returns ``{"target_key", "target_type": "concept" | "pair" | "capability_map",
    "exists": bool, "status": "active" |
    "deleted" | null, "version": int | null, "payload": object | null}``.
    ``exists`` false means propose a ``create``. ``exists`` true means propose an
    ``upsert`` (never a create): for a pair or a capability map send ``version`` as
    ``base_version`` (a concept has no version); ``payload`` is the row in the candidate
    payload shape (see ``proposals_schema``); for a ``capability_map`` it is the
    concept's current map and ``version`` its map version. A soft-deleted target reads
    ``exists: true, status: "deleted"``: an upsert restores it. If the lookup
    itself fails (``catalog_unavailable``) you do not know whether the row exists:
    do not propose a create. Available only when the board is configured for it
    (otherwise ``catalog_get is not configured``); rate-limited per bot.
    """
    bot = _require_bot_sub()
    if not isinstance(target_key, str) or not (
        len(target_key) <= MAX_TARGET_LENGTH and _TARGET_RE.fullmatch(target_key)
    ):
        raise ToolError(f"invalid_request: target_key must be {_TARGET_FORMS}")
    config = _config()
    if config is None:
        raise ToolError(_NOT_CONFIGURED)
    _check_rate(bot)
    resp = await _fetch(config, ROWS_PATH + quote(target_key, safe=":"), "catalog_get")
    if resp.status_code == 422:  # INVALID_TARGET_KEY: our own check should have caught it
        raise ToolError(f"invalid_request: target_key must be {_TARGET_FORMS}")
    # Arcadia answers 200 {"exists": false} for a row that is not there. A 404 means the
    # route itself is missing (not deployed): never read it as "does not exist", or an
    # agent would propose a create on a row that may exist.
    if resp.status_code != 200 or len(resp.content) > MAX_CONTENT_BYTES:
        logger.warning("catalog_get: Arcadia answered HTTP %s", resp.status_code)
        raise ToolError(_UNAVAILABLE)
    try:
        shaped = project(resp.json())
    except ValueError:
        shaped = None
    if shaped is None:
        logger.warning("catalog_get: Arcadia's reply was not the expected shape")
        raise ToolError(_UNAVAILABLE)
    return shaped


async def _fetch(
    config: tuple[str, str], path: str, tool: str, unavailable: str = _UNAVAILABLE
) -> httpx.Response:
    """GET ``path`` on Arcadia with the exchanged service token (one re-exchange on a 401).
    Raises ``catalog_unavailable`` when the token or the read cannot be had."""
    url, key = config
    try:
        async with build_client() as client, asyncio.timeout(30.0):
            token = await _tokens.get(client, url, key)
            if token is None:
                raise ToolError(unavailable)
            resp = await _read(client, url, token, path)
            if resp.status_code == 401:
                _tokens.invalidate(token)
                token = await _tokens.get(client, url, key, force=True)
                if token is None:
                    raise ToolError(unavailable)
                resp = await _read(client, url, token, path)
    except (httpx.HTTPError, TimeoutError, ValueError) as exc:
        logger.warning("%s: read failed: %s", tool, type(exc).__name__)
        raise ToolError(unavailable) from None
    return resp


def project_capabilities(data: Any) -> dict[str, Any] | None:
    """Only ``rubric_sha256`` and ``capabilities`` ({capability, sub_capability,
    description}) from Arcadia's reply, checked; ``None`` if it is not that shape."""
    if not isinstance(data, dict):
        return None
    digest, items = data.get("rubric_sha256"), data.get("capabilities")
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        return None
    if not isinstance(items, list) or len(items) > MAX_CAPABILITIES:
        return None
    out: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            return None
        row = {k: item.get(k) for k in ("capability", "sub_capability", "description")}
        label_ok = isinstance(row["capability"], str) and row["capability"]
        sub_ok = isinstance(row["sub_capability"], str) and row["sub_capability"]
        if not (label_ok and sub_ok and isinstance(row["description"], str)):
            return None
        out.append({k: v for k, v in row.items() if isinstance(v, str)})
    return {"rubric_sha256": digest, "capabilities": out}


@catalog_server.tool
async def capabilities() -> dict[str, Any]:
    """Read-only: the capability rubric a concept's capability map is written
    against. Call it before proposing ``catalog_candidate`` with target
    ``capability_map:<concept-slug>``. Returns ``{"rubric_sha256": str,
    "capabilities": [{"capability", "sub_capability", "description"}]}``: send
    ``rubric_sha256`` as the map payload's ``rubric_sha256`` and use the two labels
    exactly as listed (a label that is not in the list is refused as
    ``UNKNOWN_CAPABILITY``, a stale hash as ``RUBRIC_MISMATCH``). This is Redesign
    Health reference content, not site content. If the lookup fails
    (``catalog_unavailable``) do not guess labels. Available only when the board is
    configured for it (otherwise ``catalog_get is not configured``); shares
    ``catalog_get``'s per-bot rate limit.
    """
    bot = _require_bot_sub()
    config = _config()
    if config is None:
        raise ToolError(_NOT_CONFIGURED)
    _check_rate(bot)
    resp = await _fetch(config, CAPABILITIES_PATH, "catalog_capabilities", _UNAVAILABLE_RUBRIC)
    if resp.status_code != 200 or len(resp.content) > MAX_CONTENT_BYTES:
        logger.warning("catalog_capabilities: Arcadia answered HTTP %s", resp.status_code)
        raise ToolError(_UNAVAILABLE_RUBRIC)
    try:
        shaped = project_capabilities(resp.json())
    except ValueError:
        shaped = None
    if shaped is None:
        logger.warning("catalog_capabilities: Arcadia's reply was not the expected shape")
        raise ToolError(_UNAVAILABLE_RUBRIC)
    return shaped


async def _read(client: httpx.AsyncClient, url: str, token: str, path: str) -> httpx.Response:
    return await client.get(url + path, headers={"Authorization": f"Bearer {token}"})


def _taxonomy_entry(item: Any) -> dict[str, Any] | None:
    """One ``{code, label, position}`` (non-empty strings, integer position), or ``None``."""
    if not isinstance(item, dict):
        return None
    code, label, position = item.get("code"), item.get("label"), item.get("position")
    if not (isinstance(code, str) and code and isinstance(label, str) and label):
        return None
    if isinstance(position, bool) or not isinstance(position, int):
        return None
    return {"code": code, "label": label, "position": position}


def _taxonomy_area(item: Any) -> dict[str, Any] | None:
    """A three-level area: ``{code, label, position, definition}``; ``definition`` is a
    string (cut to ``MAX_TAXONOMY_DEFINITION`` characters) or ``None`` (null or absent)."""
    entry = _taxonomy_entry(item)
    if entry is None:
        return None
    definition = item.get("definition")
    if definition is not None and not isinstance(definition, str):
        return None
    if definition is not None:
        definition = definition[:MAX_TAXONOMY_DEFINITION]
    return {**entry, "definition": definition}


def project_taxonomy(data: Any) -> dict[str, Any] | None:
    """Only ``sha256`` and ``domains`` from Arcadia's reply, checked; ``None`` if it is not
    that shape. Two shapes, per domain: three levels (domain, ``functional_areas``, ``areas``
    with a ``definition``) or the older two (domain, ``areas`` without ``functional_areas``,
    returned as before)."""
    if not isinstance(data, dict):
        return None
    digest, domains = data.get("sha256"), data.get("domains")
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        return None
    if not isinstance(domains, list) or len(domains) > MAX_TAXONOMY_DOMAINS:
        return None
    out: list[dict[str, Any]] = []
    functional_total = 0
    area_total = 0
    for item in domains:
        domain = _taxonomy_entry(item)
        if domain is None or not isinstance(item, dict):
            return None
        if "functional_areas" not in item:
            areas = item.get("areas")
            if not isinstance(areas, list):
                return None
            area_total += len(areas)
            if area_total > MAX_TAXONOMY_AREAS:
                return None
            shaped_areas = [_taxonomy_entry(area) for area in areas]
            if any(area is None for area in shaped_areas):
                return None
            out.append({**domain, "areas": shaped_areas})
            continue
        functional_areas = item["functional_areas"]
        if not isinstance(functional_areas, list):
            return None
        functional_total += len(functional_areas)
        if functional_total > MAX_TAXONOMY_FUNCTIONAL_AREAS:
            return None
        shaped_functional: list[dict[str, Any]] = []
        for functional in functional_areas:
            entry = _taxonomy_entry(functional)
            areas = functional.get("areas") if isinstance(functional, dict) else None
            if entry is None or not isinstance(areas, list):
                return None
            area_total += len(areas)
            if area_total > MAX_TAXONOMY_AREAS:
                return None
            shaped_areas = [_taxonomy_area(area) for area in areas]
            if any(area is None for area in shaped_areas):
                return None
            shaped_functional.append({**entry, "areas": shaped_areas})
        out.append({**domain, "functional_areas": shaped_functional})
    return {"sha256": digest, "domains": out}


@catalog_server.tool
async def taxonomy() -> dict[str, Any]:
    """Read-only: Arcadia's managed taxonomy, in three levels: domains, the functional
    areas under each domain, and the areas (capabilities) under each functional area.
    Use it to choose ``taxonomy_area_code`` for a concept (on ``payload.concept`` or a
    concept create) in a ``catalog_candidate`` proposal. Returns ``{"sha256": str,
    "domains": [{"code", "label", "position", "functional_areas": [{"code", "label",
    "position", "areas": [{"code", "label", "position", "definition"}]}]}]}`` in display
    order; ``definition`` is one sentence on what the area covers, or null. Pick the area
    whose definition fits the concept and send only that AREA ``code`` as
    ``taxonomy_area_code``. Domain and functional-area codes are for orientation only and are
    never sent as an area code; a taxonomy DOMAIN code is also NOT the concept payload's
    ``domain_code`` (a different list). While Arcadia still answers two levels, a domain
    lists ``areas`` directly (no ``functional_areas``, no ``definition``). Never invent a
    code: one that is not listed is refused as ``unknown_taxonomy_area``. The list is
    small and does not change within a task, so read it once per task. If the lookup fails
    (``catalog_unavailable``) do not guess a code. Available only when the board is
    configured for it (otherwise ``catalog_get is not configured``); shares
    ``catalog_get``'s per-bot rate limit.
    """
    bot = _require_bot_sub()
    config = _config()
    if config is None:
        raise ToolError(_NOT_CONFIGURED)
    _check_rate(bot)
    resp = await _fetch(config, TAXONOMY_PATH, "catalog_taxonomy", _UNAVAILABLE_TAXONOMY)
    if resp.status_code == 404:  # the route is not deployed in this Arcadia yet
        logger.warning("catalog_taxonomy: Arcadia answered HTTP 404 (route not deployed)")
        raise ToolError(_TAXONOMY_NOT_DEPLOYED)
    if resp.status_code != 200 or len(resp.content) > MAX_CONTENT_BYTES:
        logger.warning("catalog_taxonomy: Arcadia answered HTTP %s", resp.status_code)
        raise ToolError(_UNAVAILABLE_TAXONOMY)
    try:
        shaped = project_taxonomy(resp.json())
    except ValueError:
        shaped = None
    if shaped is None:
        logger.warning("catalog_taxonomy: Arcadia's reply was not the expected shape")
        raise ToolError(_UNAVAILABLE_TAXONOMY)
    return shaped
