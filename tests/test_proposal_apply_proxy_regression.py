"""Regression tests for TECH-8246 targeted review findings.

Covers:
Finding (1): Transport/client construction failures raising non-ValueError
(e.g. FileNotFoundError, OSError) must be caught safely by apply_proposal
without violating its never-raise contract, and redundant transport
construction during apply_proposal pre-validation is eliminated.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import httpx
import pytest

import proposal_apply_http_client
from proposal_apply_http_client import (
    PROPOSAL_APPLY_TOKEN_ENV_VAR,
    PROPOSAL_APPLY_URL_ENV_VAR,
    TAILNET_HTTP_PROXY_ENV_VAR,
    apply_proposal,
    validate_proposal_apply_configuration,
)
from tests.test_proposal_apply_http_client import _ctx

_SERVICE_ROOT = Path(__file__).resolve().parents[1]


def _set_required_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        PROPOSAL_APPLY_URL_ENV_VAR,
        "https://comms-approvals.example.ts.net/actions",
    )
    monkeypatch.setenv(PROPOSAL_APPLY_TOKEN_ENV_VAR, "test-token")
    monkeypatch.setenv(TAILNET_HTTP_PROXY_ENV_VAR, "http://127.0.0.1:1055")


class TestTransportConstructionNonValueErrorNeverRaises:
    """Finding (1): non-ValueError exceptions during transport/client construction
    must not leak out of apply_proposal.
    """

    async def test_apply_proposal_never_raises_on_file_not_found_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _set_required_env(monkeypatch)

        def exploding_mounts() -> dict[str, httpx.AsyncBaseTransport]:
            raise FileNotFoundError("No such file or directory: '/nonexistent/ca-bundle.crt'")

        monkeypatch.setattr(proposal_apply_http_client, "tailnet_proxy_mounts", exploding_mounts)

        # Must not raise FileNotFoundError
        outcome = await apply_proposal(_ctx())
        assert outcome.applied is False
        assert outcome.indeterminate is False
        assert outcome.caller_error == "server configuration error"
        assert "ca-bundle.crt" in (outcome.log_detail or "")
        assert "failed to build HTTP client" in (outcome.log_detail or "")

    async def test_apply_proposal_never_raises_on_os_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _set_required_env(monkeypatch)

        def exploding_mounts() -> dict[str, httpx.AsyncBaseTransport]:
            raise OSError("Custom OS-level transport failure")

        monkeypatch.setattr(proposal_apply_http_client, "tailnet_proxy_mounts", exploding_mounts)

        outcome = await apply_proposal(_ctx())
        assert outcome.applied is False
        assert outcome.indeterminate is False
        assert outcome.caller_error == "server configuration error"
        assert "Custom OS-level transport failure" in (outcome.log_detail or "")

    def test_validate_configuration_hard_fails_on_non_value_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _set_required_env(monkeypatch)

        def exploding_mounts() -> dict[str, httpx.AsyncBaseTransport]:
            raise FileNotFoundError("Missing SSL bundle")

        monkeypatch.setattr(proposal_apply_http_client, "tailnet_proxy_mounts", exploding_mounts)

        with pytest.raises(RuntimeError, match="failed to initialize HTTP client transport"):
            validate_proposal_apply_configuration()

    async def test_apply_proposal_constructs_mounts_only_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Finding (1) & Low finding: redundant runtime construction of AsyncHTTPTransport
        at apply_proposal pre-validation is eliminated; mounts are created exactly once
        inside _build_apply_client.
        """
        _set_required_env(monkeypatch)

        call_count = 0
        real_mounts_fn = proposal_apply_http_client.tailnet_proxy_mounts

        def counting_mounts() -> dict[str, httpx.AsyncBaseTransport]:
            nonlocal call_count
            call_count += 1
            return real_mounts_fn()

        monkeypatch.setattr(proposal_apply_http_client, "tailnet_proxy_mounts", counting_mounts)

        def fake_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"applied": True, "result": {"status": "ok"}})

        def fake_build_apply_client(
            timeout_seconds: float, tls_sni_host: str | None
        ) -> httpx.AsyncClient:
            # Invokes counting_mounts once to construct mounts for the client
            counting_mounts()
            return httpx.AsyncClient(
                timeout=httpx.Timeout(timeout_seconds),
                transport=httpx.MockTransport(fake_handler),
            )

        monkeypatch.setattr(
            proposal_apply_http_client, "_build_apply_client", fake_build_apply_client
        )

        outcome = await apply_proposal(_ctx())
        assert outcome.applied is True
        # Must be called exactly once inside _build_apply_client, not twice
        assert call_count == 1


class TestNoPrivateTlsModuleImport:
    """The module must not import rh_comms_plugins, even when a fake
    rh_comms_plugins.tls is already in sys.modules or sits on sys.path.
    """

    def test_import_never_loads_rh_comms_plugins(self, tmp_path: Path) -> None:
        fake_root = tmp_path / "site"
        pkg = fake_root / "rh_comms_plugins"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("")
        sentinel = tmp_path / "imported"
        (pkg / "tls.py").write_text(f"open({str(sentinel)!r}, 'w').close()\n")

        script = textwrap.dedent(
            """
            import os, sys, types

            def boom(name):
                raise AssertionError(f"rh_comms_plugins.tls.{name} was touched")

            pkg = types.ModuleType("rh_comms_plugins")
            pkg.__path__ = []
            tls = types.ModuleType("rh_comms_plugins.tls")
            tls.__getattr__ = boom  # PEP 562: fires on any missing attribute
            sys.modules["rh_comms_plugins"] = pkg
            sys.modules["rh_comms_plugins.tls"] = tls

            import proposal_apply_http_client

            assert sys.modules["rh_comms_plugins.tls"] is tls

            del sys.modules["proposal_apply_http_client"]
            del sys.modules["rh_comms_plugins"]
            del sys.modules["rh_comms_plugins.tls"]
            sys.path.insert(0, sys.argv[1])

            import proposal_apply_http_client

            assert "rh_comms_plugins" not in sys.modules
            assert not os.path.exists(sys.argv[2])
            """
        )
        result = subprocess.run(
            [sys.executable, "-c", script, str(fake_root), str(sentinel)],
            cwd=_SERVICE_ROOT,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        assert not sentinel.exists()
