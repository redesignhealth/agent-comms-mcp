"""Tests for the generic ``OIDC_*`` sign-in settings and their ``OKTA_*`` aliases."""

from __future__ import annotations

import logging

import pytest

import auth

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


def test_new_name_only_is_used(alias_env: None, monkeypatch: pytest.MonkeyPatch, caplog) -> None:
    monkeypatch.setenv("OIDC_ISSUER_URL", "https://new.example/oauth2/default")
    with caplog.at_level(logging.WARNING, logger="auth"):
        value = auth.require_oidc_env("ISSUER_URL")
    assert value == "https://new.example/oauth2/default"
    assert [r for r in caplog.records if "OKTA_ISSUER_URL" in r.getMessage()] == []


def test_old_name_only_warns_once_and_still_resolves(
    alias_env: None, monkeypatch: pytest.MonkeyPatch, caplog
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
    alias_env: None, monkeypatch: pytest.MonkeyPatch, caplog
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
