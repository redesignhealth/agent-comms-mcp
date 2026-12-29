"""Guard against real internal identifiers leaking into this public repository.

A tracked file must not name a real tailnet host, a 12-digit account id, or a
secret parameter path, because each one describes the private deployment. The
allowed form is a placeholder: `<dev-board-host>`, `<prod-agents-host>`, `<tailnet>`,
`example.ts.net`. A host in front of a placeholder tailnet must be a placeholder or a
public service name, never a real machine name.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

SERVICE_ROOT = Path(__file__).parent.parent

_TAILNET_HOST = re.compile(r"[\w<>-]+(?:\.[\w<>-]+)*\.ts\.net", re.IGNORECASE)
_ACCOUNT_ID = re.compile(r"(?<!\d)\d{12}(?!\d)")
# A parameter-store path with an environment segment, for example /app/dev/ADMIN_TOKEN.
_SECRET_PARAM_PATH = re.compile(r"(?<![\w/.])/[\w-]+/(?:dev|prod|staging)/[A-Z][A-Z0-9_]+")
# Internal deployment names: a board ECS service or cluster, its CloudWatch log
# groups, and the Slack channel its alarms post to. Each name is assembled from
# parts so this public file does not spell out the names it guards against.
_INTERNAL_NAME = re.compile(
    "|".join(
        (
            "rh-re" + "claw-comms[\\w-]*",  # board ECS service and alarm prefix
            "rh-plat" + "form-(?:dev-)?cluster",  # board ECS cluster
            "/" + "ecs/[\\w-]+",  # CloudWatch log groups
            "#proj-[\\w-]+",  # alerts Slack channel
        )
    )
)

ALLOWED_TAILNET_LABELS = frozenset({"example", "<tailnet>"})
# Public service names, not machine names, so they may stand in front of a placeholder
# tailnet (docstring example URLs and this scanner's own self-checks).
ALLOWED_MACHINE_LABELS = frozenset({"example", "comms-approvals", "comms-approvals-dev", "wake"})

# Paths whose matches are synthetic fixtures, a non-secret documentation path,
# or this scanner's own pattern. A path entry silences every match in that
# file, so add one only with a reason that rules out a real host, id, or path.
ALLOWLIST: dict[str, str] = {
    "tests/test_no_internal_identifiers.py": "holds synthetic examples for its own self-checks",
    "tests/test_wake_targets.py": "hostname edge cases (a.ts.net, evil-example.ts.net)",
    "tests/test_admin_gate.py": "12-digit run inside a synthetic UUID fixture",
    "tests/test_agent_profile_immutable.py": "12-digit run inside a synthetic UUID fixture",
    "tests/test_scopes.py": "12-digit runs inside synthetic UUID fixtures",
}


def _is_placeholder(label: str) -> bool:
    return label.startswith("<") and label.endswith(">")


def _scan(text: str) -> list[str]:
    findings: list[str] = []
    for match in _TAILNET_HOST.finditer(text):
        host = match.group(0)
        labels = host.lower().split(".")
        tailnet = labels[-3]
        if tailnet not in ALLOWED_TAILNET_LABELS:
            findings.append(f"non-placeholder tailnet host: {host}")
        elif tailnet == "<tailnet>" and len(labels) >= 4:
            machine = labels[-4]
            if not _is_placeholder(machine) and machine not in ALLOWED_MACHINE_LABELS:
                findings.append(f"non-placeholder machine host: {host}")
    for match in _ACCOUNT_ID.finditer(text):
        if match.group(0).strip("0"):
            findings.append(f"12-digit account id: {match.group(0)}")
    for match in _SECRET_PARAM_PATH.finditer(text):
        findings.append(f"secret parameter path: {match.group(0)}")
    for match in _INTERNAL_NAME.finditer(text):
        findings.append(f"internal infrastructure name: {match.group(0)}")
    return findings


def _tracked_files() -> list[str]:
    result = subprocess.run(
        ["git", "ls-files"],
        cwd=SERVICE_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.splitlines()


def _read_text(name: str) -> str | None:
    data = (SERVICE_ROOT / name).read_bytes()
    if b"\x00" in data:  # binary
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def test_scan_flags_internal_host() -> None:
    assert _scan("https://x.corp-net.ts.net") == ["non-placeholder tailnet host: x.corp-net.ts.net"]


def test_scan_accepts_placeholder_host() -> None:
    assert _scan("https://a.example.ts.net") == []
    assert _scan("https://wake.<tailnet>.ts.net") == []


def test_scan_flags_mixed_case_host() -> None:
    assert _scan("https://Box.Tailnet.TS.NET") == [
        "non-placeholder tailnet host: Box.Tailnet.TS.NET"
    ]
    assert _scan("https://box.example.TS.NET") == []


def test_scan_flags_real_machine_in_front_of_placeholder_tailnet() -> None:
    assert _scan("https://real-machine.<tailnet>.ts.net") == [
        "non-placeholder machine host: real-machine.<tailnet>.ts.net"
    ]
    assert _scan("https://<machine>.<tailnet>.ts.net") == []


def test_scan_flags_internal_infrastructure_names() -> None:
    for name in (
        "rh-re" + "claw-comms",
        "rh-re" + "claw-comms-dev",
        "rh-plat" + "form-cluster",
        "rh-plat" + "form-dev-cluster",
        "/" + "ecs/board-dev",
        "#proj-" + "team",
    ):
        assert _scan(name) == [f"internal infrastructure name: {name}"]
    assert _scan("another-cluster and #general") == []


def test_scan_flags_account_id() -> None:
    assert _scan("123456789012") == ["12-digit account id: 123456789012"]
    assert _scan("000000000000") == []


def test_scan_flags_secret_parameter_path() -> None:
    assert _scan("/app/dev/ADMIN_TOKEN") == ["secret parameter path: /app/dev/ADMIN_TOKEN"]
    assert _scan("see docs/dev/notes.md") == []


def test_no_internal_identifiers_in_tracked_files() -> None:
    offenders: list[str] = []
    for name in _tracked_files():
        if name == "uv.lock" or name in ALLOWLIST:
            continue
        text = _read_text(name)
        if text is None:
            continue
        offenders += [f"{name}: {finding}" for finding in _scan(text)]
    assert offenders == []


def test_allowlist_entries_are_live() -> None:
    for name, reason in ALLOWLIST.items():
        assert (SERVICE_ROOT / name).is_file(), f"allowlisted path is missing: {name} ({reason})"
        text = _read_text(name)
        assert text is not None and _scan(text), f"allowlist entry matches nothing: {name}"
