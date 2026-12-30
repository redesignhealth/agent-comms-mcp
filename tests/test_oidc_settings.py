"""Tests for the generic ``OIDC_*`` sign-in settings and their ``OKTA_*`` aliases."""

from __future__ import annotations

import logging
from unittest.mock import MagicMock, patch

import pytest

import auth

_MOCK_OIDC_CONFIG = MagicMock()
# Building the OIDCProxy normally fetches the Okta discovery document.
_OIDC_PATCH = patch(
    "fastmcp.server.auth.oidc_proxy.OIDCProxy.get_oidc_configuration",
    return_value=_MOCK_OIDC_CONFIG,
)

_ALIAS_VARS = (
    "OIDC_ISSUER_URL",
    "OKTA_ISSUER_URL",
    "OIDC_CLIENT_ID",
    "OKTA_CLIENT_ID",
    "OIDC_CLIENT_SECRET",
    "OKTA_CLIENT_SECRET",
)


@pytest.fixture
def alias_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start from no sign-in settings and a fresh once-per-process warning memo."""
    for name in _ALIAS_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(auth, "_WARNED_OKTA_ALIASES", set())


def test_new_name_only_is_used(
    alias_env: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("OIDC_ISSUER_URL", "https://new.example/oauth2/default")
    with caplog.at_level(logging.WARNING, logger="auth"):
        value = auth.require_oidc_env("ISSUER_URL")
    assert value == "https://new.example/oauth2/default"
    assert [r for r in caplog.records if "OKTA_ISSUER_URL" in r.getMessage()] == []


def test_old_name_only_warns_once_and_still_resolves(
    alias_env: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("OKTA_ISSUER_URL", "https://legacy.example/oauth2/default")
    with caplog.at_level(logging.WARNING, logger="auth"):
        first = auth.require_oidc_env("ISSUER_URL")
        second = auth.require_oidc_env("ISSUER_URL")
    assert first == "https://legacy.example/oauth2/default"
    assert second == "https://legacy.example/oauth2/default"
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    message = warnings[0].getMessage()
    assert "OKTA_ISSUER_URL" in message
    assert "https://legacy.example/oauth2/default" not in message


def test_both_names_same_value_is_accepted(
    alias_env: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("OIDC_CLIENT_ID", "same-client-id")
    monkeypatch.setenv("OKTA_CLIENT_ID", "same-client-id")
    with caplog.at_level(logging.WARNING, logger="auth"):
        assert auth.require_oidc_env("CLIENT_ID") == "same-client-id"
    assert [r for r in caplog.records if r.levelno == logging.WARNING] == []


def test_conflicting_values_fail_without_leaking_values(
    alias_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "new-secret-value")
    monkeypatch.setenv("OKTA_CLIENT_SECRET", "old-secret-value")
    with pytest.raises(RuntimeError) as excinfo:
        auth.require_oidc_env("CLIENT_SECRET")
    message = str(excinfo.value)
    assert "OIDC_CLIENT_SECRET" in message
    assert "OKTA_CLIENT_SECRET" in message
    assert "new-secret-value" not in message
    assert "old-secret-value" not in message


def test_neither_name_set_names_both_without_a_value(alias_env: None) -> None:
    with pytest.raises(RuntimeError) as excinfo:
        auth.require_oidc_env("ISSUER_URL")
    message = str(excinfo.value)
    assert "OIDC_ISSUER_URL" in message
    assert "OKTA_ISSUER_URL" in message
    assert "https://" not in message


def test_empty_new_name_falls_through_to_alias(
    alias_env: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("OIDC_ISSUER_URL", "")
    monkeypatch.setenv("OKTA_ISSUER_URL", "https://legacy.example/oauth2/default")
    with caplog.at_level(logging.WARNING, logger="auth"):
        value = auth.require_oidc_env("ISSUER_URL")
    assert value == "https://legacy.example/oauth2/default"
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "OKTA_ISSUER_URL" in warnings[0].getMessage()


def test_alias_warning_names_variable_and_never_the_value(
    alias_env: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("OKTA_CLIENT_SECRET", "legacy-secret-value")
    with caplog.at_level(logging.WARNING, logger="auth"):
        assert auth.require_oidc_env("CLIENT_SECRET") == "legacy-secret-value"
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    message = warnings[0].getMessage()
    assert "OKTA_CLIENT_SECRET" in message
    assert "legacy-secret-value" not in message


def test_build_okta_provider_reads_every_generic_name(
    alias_env: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Only ``OIDC_*`` set: a typo in a suffix literal fails here."""
    monkeypatch.setenv("OIDC_ISSUER_URL", "https://generic.example/oauth2/default")
    monkeypatch.setenv("OIDC_CLIENT_ID", "generic-client-id")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "generic-client-secret")
    with _OIDC_PATCH, patch.object(auth, "OktaOIDCProxy", wraps=auth.OktaOIDCProxy) as cls:
        with caplog.at_level(logging.WARNING, logger="auth"):
            auth.build_okta_provider()
    kwargs = cls.call_args.kwargs
    assert str(kwargs["config_url"]) == (
        "https://generic.example/oauth2/default/.well-known/openid-configuration"
    )
    assert kwargs["client_id"] == "generic-client-id"
    assert kwargs["client_secret"] == "generic-client-secret"
    assert [r for r in caplog.records if "OKTA_" in r.getMessage()] == []
