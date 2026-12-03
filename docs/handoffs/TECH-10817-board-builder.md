# TECH-10817 board-builder handoff

- **Role:** board-builder (worker). Slice B1 done. B2–B4 not started.
- **Branch / PR / commits:** `agent/tech-10817-auto-clear-close` · https://github.com/redesignhealth/agent-comms-mcp/pull/159 · `18c2fcf`, plus the opener-fix commit on the branch head.
- **Not merged, no Argus, no Linear/Slack/deploy.**

## Done (verified)
- `service.py`: new `_apply_message_state_transition`; used by direct post, human approval, auto-clear (`_divert_high_risk_message`) and the `start_conversation` opener. Deleted the old inline cleared-opener block (it would double-write `conversation.close`).
- `tests/test_auto_clear_side_effects.py` (new, 5 tests): auto-cleared task_complete closes; task_decline cancels; note stays active; human-approved task_complete closes; terminal opener writes exactly one close audit (red against old code).
- Checks: `ruff check .` 0; `ruff format --check .` 0; `mypy .` 0.
- `DATABASE_URL=postgresql://postgres:postgres@localhost:55817/agent_comms uv run pytest tests/test_auto_clear_side_effects.py tests/test_approval_endpoint.py tests/test_service.py tests/test_state_machine.py -q`: 565 passed, 1 failed, 0 skipped.
- The 1 failure `TestRateLimits::test_approval_hold_rate_limit_window_rolls_after_one_minute` also fails on origin/main (verified by stash). Cause not investigated; the sandbox clock reads year 2122.

## Adversary pre-done (R1)
- High (opener double close): fixed. Medium (cleared `decline` skips participant cascade): open, pre-existing, same as human path; follow-up. Low (weak actor assert, no confirm/task_cancel auto-clear tests): open. Low (disk-full in Postgres during adversary run): environment; my full run passed.
- Open critical 0, open high 0.

## Blocked / next
- **B2 needs B1 merged first** (both edit `service.py`; no stacking). Then branch `agent/tech-10817-task-reply-fact` from new origin/main. Order stays B2 → B3 → B4.
- Test DB: container `tech10817-pg` (port 55817, image postgres:18.6; registry pull fails on an expired cert). Stop it by name when done: `docker rm -f tech10817-pg`.
- Next agent re-runs: the pytest command above.
