"""Comprehensive unit, concurrency, and regression tests for v1.0 + v1.1 quota-aware auto-routing."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time
from typing import Any
from unittest.mock import patch

import pytest

from gcmcp import config as cfg_mod, db, mcp_server, quota, routing, worker
from gcmcp.runners.agy import AgyRunner
from gcmcp.runners.base import ParsedRunResult, RunnerCapabilities
from gcmcp.runners.codex import CodexRunner


def _iso(dt: datetime) -> str:
    return quota.format_utc_iso(dt)


def _sample_caps(
    *,
    codex_ok: bool = True,
    agy_ok: bool = True,
    agy_usage: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    return {
        "draining": False,
        "runners": {
            "codex": {
                "name": "codex",
                "available": codex_ok,
                "models": [{"id": "gpt-6.3-astra", "efforts": ["low", "medium", "high"]}],
            },
            "agy": {
                "name": "agy",
                "available": agy_ok,
                "models": [{"id": "gemini-4-neon-xhigh"}, {"id": "claude-opus-5-5-high"}],
                "usage": agy_usage or [],
            },
        },
    }


def _snap(
    provider: str,
    limit_id: str,
    *,
    r5h: float | None = 80.0,
    reset_5h: str | None = None,
    rweek: float | None = 80.0,
    reset_week: str | None = None,
    state_5h: str = "known",
    state_week: str = "known",
    observed_at: str = "2026-12-30T00:00:00+00:00",
    last_known_exhausted: bool = False,
    version: int = 1,
) -> quota.BucketQuotaSnapshot:
    windows: dict[int, quota.QuotaWindow] = {}
    if state_5h != "omit":
        windows[quota.WINDOW_5H_SECONDS] = quota.QuotaWindow(
            window_seconds=quota.WINDOW_5H_SECONDS,
            remaining_pct=r5h,
            reset_at=reset_5h,
            observed_at=observed_at,
            state=state_5h,
            source="test",
        )
    if state_week != "omit":
        windows[quota.WINDOW_WEEK_SECONDS] = quota.QuotaWindow(
            window_seconds=quota.WINDOW_WEEK_SECONDS,
            remaining_pct=rweek,
            reset_at=reset_week,
            observed_at=observed_at,
            state=state_week,
            source="test",
        )
    return quota.BucketQuotaSnapshot(
        bucket=quota.QuotaBucket(provider=provider, account_scope="default", limit_id=limit_id),
        windows=windows,
        observed_at=observed_at,
        observation_version=version,
        last_known_exhausted=last_known_exhausted,
    )


# ---------------------------------------------------------------------------
# 1. Quota Adapter Tests (agy + codex)
# ---------------------------------------------------------------------------


def test_agy_usage_parsing_and_model_bucket_mapping() -> None:
    obs = "2026-12-30T02:00:00+00:00"
    rows = [
        {"group": "Gemini", "metric": "5h Quota", "remaining": "5.01%", "reset_at": "2026-12-30T05:00:00Z"},
        {"group": "Gemini", "metric": "Weekly Quota", "remaining": "42%", "reset_at": "2027-01-03T00:00:00Z"},
        {"group": "Claude / GPT", "metric": "5h", "remaining": "Disabled", "reset_at": "invalid-date"},
        {"group": "Claude / GPT", "metric": "7d", "remaining": "2%", "reset_at": "2027-01-04T00:00:00Z"},
    ]
    snaps = quota.parse_agy_usage_to_windows(rows, observed_at=obs)
    gem = snaps[("agy", "default", "gemini")]
    assert gem[quota.WINDOW_5H_SECONDS].remaining_pct == pytest.approx(5.01)
    assert gem[quota.WINDOW_5H_SECONDS].state == "known"
    assert gem[quota.WINDOW_5H_SECONDS].reset_at == "2026-12-30T05:00:00Z"
    assert gem[quota.WINDOW_WEEK_SECONDS].remaining_pct == pytest.approx(42.0)

    cg = snaps[("agy", "default", "claude_gpt")]
    assert cg[quota.WINDOW_5H_SECONDS].state == "disabled"
    assert cg[quota.WINDOW_5H_SECONDS].remaining_pct is None
    assert cg[quota.WINDOW_5H_SECONDS].reset_at is None
    assert cg[quota.WINDOW_WEEK_SECONDS].remaining_pct == pytest.approx(2.0)

    # Multi-model shared bucket mapping
    b_claude = quota.resolve_model_quota_bucket("agy", "claude-opus-5-5-high")
    b_gpt = quota.resolve_model_quota_bucket("agy", "gpt-5.4-pro")
    b_gem = quota.resolve_model_quota_bucket("agy", "gemini-4-neon-xhigh")
    b_codex = quota.resolve_model_quota_bucket("codex", "gpt-6.3-astra")
    assert b_claude is not None and b_gpt is not None and b_claude.key == b_gpt.key == ("agy", "default", "claude_gpt")
    assert b_gem is not None and b_gem.key == ("agy", "default", "gemini")
    assert b_codex is not None and b_codex.key == ("codex", "default", "codex")


def test_codex_passive_session_collection_ignores_premium_null_and_skips_auth(tmp_path: Path) -> None:
    sessions = tmp_path / "sessions" / "2026" / "12"
    sessions.mkdir(parents=True)
    # Place an auth.json sibling to ensure we never touch or read it
    auth_file = tmp_path / "auth.json"
    auth_file.write_text('{"secret_token": "DO_NOT_READ"}', encoding="utf-8")

    # Valid session JSONL with both `codex` and null-null `premium` rate_limits + user text
    jl = sessions / "rollout-1.jsonl"
    reset_5h_epoch = int(datetime(2026, 12, 30, 7, 0, tzinfo=timezone.utc).timestamp())
    reset_week_epoch = int(datetime(2027, 1, 5, 0, 0, tzinfo=timezone.utc).timestamp())
    lines = [
        json.dumps({"type": "message", "content": "CONFIDENTIAL_SESSION_TEXT"}),
        json.dumps(
            {
                "type": "event_msg",
                "timestamp": "2026-12-30T02:00:00Z",
                "payload": {
                    "type": "token_count",
                    "rate_limits": {
                        "limit_id": "codex",
                        "primary": {"used_percent": 25.0, "window_minutes": 300, "resets_at": reset_5h_epoch},
                        "secondary": {"used_percent": 10.5, "window_minutes": 10080, "resets_at": reset_week_epoch},
                    },
                },
            }
        ),
        json.dumps(
            {
                "type": "event_msg",
                "timestamp": "2026-12-30T02:01:00Z",
                "payload": {
                    "type": "token_count",
                    "rate_limits": {
                        "limit_id": "premium",
                        "primary": None,
                        "secondary": None,
                    },
                },
            }
        ),
    ]
    jl.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Oversized file must be skipped by max_file_bytes
    big_jl = sessions / "rollout-big.jsonl"
    big_jl.write_text("x" * 2048, encoding="utf-8")

    snaps = quota.collect_codex_quota_snapshots(
        [tmp_path / "sessions"],
        max_file_bytes=1024,
        now=datetime(2026, 12, 30, 2, 5, tzinfo=timezone.utc),
    )
    assert ("codex", "default", "codex") in snaps
    assert ("codex", "default", "premium") not in snaps
    codex_wins = snaps[("codex", "default", "codex")]
    assert codex_wins[quota.WINDOW_5H_SECONDS].remaining_pct == pytest.approx(75.0)
    assert codex_wins[quota.WINDOW_WEEK_SECONDS].remaining_pct == pytest.approx(89.5)
    assert codex_wins[quota.WINDOW_5H_SECONDS].reset_at == "2026-12-30T07:00:00Z"
    # Ensure no session text leaked into any field
    assert "CONFIDENTIAL_SESSION_TEXT" not in json.dumps({str(k): {wk: w.to_dict() for wk, w in v.items()} for k, v in snaps.items()})


# ---------------------------------------------------------------------------
# 2. Pure Routing Engine Tests (5 stages, thresholds, reset_at, scoring)
# ---------------------------------------------------------------------------


def test_routing_hard_gate_thresholds_and_missing_windows() -> None:
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=4))
    cfg = routing.default_routing_config(enabled=True)

    # Case A: codex 5% (hard gate <= 5%), agy/gemini 5.01% (fails admission: 5.01 - 3 = 2.01 < 5),
    # agy/claude_gpt week 2% (hard gate <= 2%) -> ALL excluded -> fail-closed!
    snaps = {
        ("codex", "default", "codex"): _snap("codex", "codex", r5h=5.0, reset_5h=r5, rweek=90.0, reset_week=rw),
        ("agy", "default", "gemini"): _snap("agy", "gemini", r5h=5.01, reset_5h=r5, rweek=90.0, reset_week=rw),
        ("agy", "default", "claude_gpt"): _snap("agy", "claude_gpt", r5h=90.0, reset_5h=r5, rweek=2.0, reset_week=rw),
    }
    ev = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(),
        snapshots=snaps,
        reservations={},
        cooldowns={},
        inflight_by_bucket={},
        worker_alive=True,
    )
    assert ev.selected is None
    assert ev.retry_at == r5
    reasons_by_model = {c.candidate.model: c.reasons for c in ev.candidates}
    assert any("quota_5h_at_or_below_floor" in r for r in reasons_by_model["gpt-6.3-astra"])
    assert any("reservation_budget_exhausted_5h" in r for r in reasons_by_model["gemini-4-neon-xhigh"])
    assert any("quota_week_at_or_below_floor" in r for r in reasons_by_model["claude-opus-5-5-high"])

    # Case B: 8.0% 5h passes admission (8 - 3 = 5 >= 5) and 3.0% week passes (3 - 1 = 2 >= 2)
    snaps[("agy", "default", "gemini")] = _snap("agy", "gemini", r5h=8.0, reset_5h=r5, rweek=3.0, reset_week=rw)
    ev2 = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(),
        snapshots=snaps,
        reservations={},
        cooldowns={},
        inflight_by_bucket={},
        worker_alive=True,
    )
    assert ev2.selected is not None
    assert ev2.selected.candidate.model == "gemini-4-neon-xhigh"
    assert ev2.selected.tier == 2


def test_routing_now_equals_reset_at_and_expired_zero_quota_not_assumed_100() -> None:
    now = datetime(2026, 12, 30, 5, 0, tzinfo=timezone.utc)
    rw = _iso(now + timedelta(days=3))
    cfg = routing.default_routing_config(enabled=True)

    # codex has now == reset_at and 0% remaining -> MUST mark refresh_required and MUST NOT assume 100% restored
    snaps = {
        ("codex", "default", "codex"): _snap(
            "codex", "codex", r5h=0.0, reset_5h=_iso(now), rweek=80.0, reset_week=rw, last_known_exhausted=True
        ),
        ("agy", "default", "gemini"): _snap("agy", "gemini", r5h=0.0, reset_5h=_iso(now - timedelta(seconds=10)), rweek=80.0, reset_week=rw),
        ("agy", "default", "claude_gpt"): _snap("agy", "claude_gpt", r5h=None, state_5h="disabled", rweek=90.0, reset_week=rw),
    }
    ev = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(),
        snapshots=snaps,
        reservations={},
        cooldowns={},
        inflight_by_bucket={},
        worker_alive=True,
    )
    assert ev.selected is None
    assert ev.refresh_required is True
    by_m = {c.candidate.model: c for c in ev.candidates}
    assert by_m["gpt-6.3-astra"].refresh_required is True
    assert by_m["gemini-4-neon-xhigh"].refresh_required is True


def test_routing_unknown_fallback_blocked_when_previously_exhausted() -> None:
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    cfg = routing.default_routing_config(enabled=True)

    # codex unknown & previously exhausted -> Tier 0 (must NOT fall back to Tier 1)
    # agy/gemini unknown & never exhausted -> Tier 1 (eligible when inflight < 1)
    # agy/claude_gpt unknown & inflight == 1 -> Tier 0 (unknown_max_inflight=1)
    snaps = {
        ("codex", "default", "codex"): _snap(
            "codex", "codex", r5h=None, rweek=None, state_5h="unknown", state_week="unknown", last_known_exhausted=True
        ),
        ("agy", "default", "gemini"): _snap(
            "agy", "gemini", r5h=None, rweek=None, state_5h="unknown", state_week="unknown", last_known_exhausted=False
        ),
        ("agy", "default", "claude_gpt"): _snap(
            "agy", "claude_gpt", r5h=None, rweek=None, state_5h="unknown", state_week="unknown", last_known_exhausted=False
        ),
    }
    ev = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(),
        snapshots=snaps,
        reservations={},
        cooldowns={},
        inflight_by_bucket={("agy", "default", "claude_gpt"): 1},
        worker_alive=True,
    )
    assert ev.selected is not None
    assert ev.selected.candidate.model == "gemini-4-neon-xhigh"
    assert ev.selected.tier == 1
    by_m = {c.candidate.model: c for c in ev.candidates}
    assert any("exhausted" in r for r in by_m["gpt-6.3-astra"].reasons)
    assert any("unknown" in r and "inflight" in r for r in by_m["claude-opus-5-5-high"].reasons)


def test_routing_dual_window_scoring_and_tiebreak() -> None:
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    r5_soon = _iso(now + timedelta(hours=1))   # T=0.2
    r5_far = _iso(now + timedelta(hours=4))    # T=0.8
    rw = _iso(now + timedelta(days=3.5))       # T=0.5
    cfg = routing.default_routing_config(enabled=True)

    # Same remaining %, but agy/gemini resets sooner -> higher S_5h -> wins!
    snaps = {
        ("codex", "default", "codex"): _snap("codex", "codex", r5h=60.0, reset_5h=r5_far, rweek=80.0, reset_week=rw),
        ("agy", "default", "gemini"): _snap("agy", "gemini", r5h=60.0, reset_5h=r5_soon, rweek=80.0, reset_week=rw),
        ("agy", "default", "claude_gpt"): _snap("agy", "claude_gpt", r5h=60.0, reset_5h=r5_soon, rweek=80.0, reset_week=rw),
    }
    ev = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(),
        snapshots=snaps,
        reservations={},
        cooldowns={},
        inflight_by_bucket={("agy", "default", "gemini"): 2, ("agy", "default", "claude_gpt"): 0},
        worker_alive=True,
    )
    # Tie on score between gemini and claude_gpt -> fewer inflight wins (claude_gpt)!
    assert ev.selected is not None
    assert ev.selected.candidate.model == "claude-opus-5-5-high"


def test_routing_toml_override(tmp_path: Path) -> None:
    toml_path = tmp_path / "routing.toml"
    toml_path.write_text(
        """
enabled = true

[profiles.code_review]
floor_5h = 10.0
cost_5h = 5.0
allow_unknown_fallback = false
""",
        encoding="utf-8",
    )
    cfg = routing.load_routing_config({"GCMCP_ROUTING_ENABLED": "1", "GCMCP_ROUTING_CONFIG": str(toml_path)})
    assert cfg.enabled is True
    p = cfg.profiles["code_review"]
    assert p.floor_5h == 10.0
    assert p.cost_5h == 5.0
    assert p.allow_unknown_fallback is False


# ---------------------------------------------------------------------------
# 3. Concurrency, Idempotency & Reservation Lifecycle (SQLite)
# ---------------------------------------------------------------------------


def test_20_concurrent_auto_enqueues_never_oversell_10pct_bucket(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))

    # Only codex has 10% 5h remaining (F=5, C=3 -> 10 - 3 = 7 >= 5 fits 1st task; 7 - 3 = 4 < 5 rejects 2nd!).
    # Other two buckets are exhausted (0%).
    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 10.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 80.0, rw, _iso(now), "known", "test"),
            },
            ("agy", "default", "gemini"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 0.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 80.0, rw, _iso(now), "known", "test"),
            },
            ("agy", "default", "claude_gpt"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 0.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 80.0, rw, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )

    cfg = routing.default_routing_config(enabled=True)
    caps = _sample_caps()

    def _one(i: int) -> tuple[dict[str, Any] | None, bool, routing.RouteEvaluation | None]:
        return db.enqueue_auto_routed_task(
            task_profile="code_review",
            prompt=f"review #{i}",
            cwd=str(tmp_path),
            mode="read_only",
            approval_mode="default",
            group_id=None,
            parent_task_id=None,
            client_request_id=f"req-{i}",
            write_policy="readonly",
            timeout_seconds=None,
            routing_config=cfg,
            capabilities=caps,
            worker_alive=True,
            now=now,
            bus_dir=bus,
        )

    with ThreadPoolExecutor(max_workers=20) as ex:
        results = list(ex.map(_one, range(20)))

    enqueued = [row for row, _dedup, _ev in results if row is not None]
    rejected = [ev for row, _dedup, ev in results if row is None]
    assert len(enqueued) == 1
    assert len(rejected) == 19
    assert all(ev is not None and ev.selected is None for ev in rejected)
    # Never write "auto" to tasks.runner
    row = db.get_task(enqueued[0]["id"], bus_dir=bus)
    assert row is not None
    assert row["runner"] == "codex"
    assert row["model"] == "gpt-6.3-astra"
    assert row["effort"] == "medium"


def test_idempotent_replay_does_not_rescore_or_double_reserve(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))

    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            },
            ("agy", "default", "gemini"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 50.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 50.0, rw, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )

    cfg = routing.default_routing_config(enabled=True)
    caps = _sample_caps()
    first_row, first_dedup, _first_ev = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="review pr",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="idem-key-1",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=caps,
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert first_row is not None
    assert first_dedup is False
    assert first_row["runner"] == "codex"

    # Now mutate quotas so codex is 0% and gemini is 95%, then replay same client_request_id
    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 0.0, r5, _iso(now + timedelta(seconds=10)), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 0.0, rw, _iso(now + timedelta(seconds=10)), "known", "test"),
            },
            ("agy", "default", "gemini"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 95.0, r5, _iso(now + timedelta(seconds=10)), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 95.0, rw, _iso(now + timedelta(seconds=10)), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now + timedelta(seconds=10)),
    )

    replay_row, replay_dedup, _replay_ev = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="review pr",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="idem-key-1",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=caps,
        worker_alive=True,
        now=now + timedelta(seconds=15),
        bus_dir=bus,
    )
    assert replay_row is not None
    assert replay_row["id"] == first_row["id"]
    assert replay_dedup is True
    assert replay_row["runner"] == "codex"
    assert replay_row["routing_decision"]["model"] == "gpt-6.3-astra"

    # Exactly 1 reservation row for the single task (no double reservation)
    _snaps, res, _cds, _inf = db.get_routing_state(bus_dir=bus)
    codex_res = [r for r in res if r.bucket_key == ("codex", "default", "codex")]
    assert len(codex_res) == 1
    assert codex_res[0].cost_5h == pytest.approx(3.0)
    assert codex_res[0].cost_week == pytest.approx(1.0)


def test_reservation_lifecycle_cancel_reconcile_and_crash_recovery(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))
    cfg = routing.default_routing_config(enabled=True)
    caps = _sample_caps()

    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )

    # 1. Queued cancel releases immediately
    r1, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="t1",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="c1",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=caps,
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert r1 is not None
    assert db.cancel_task(r1["id"], bus_dir=bus)["status"] == "cancelled"
    _s, res, _c, _i = db.get_routing_state(bus_dir=bus)
    assert [r for r in res if r.bucket_key == ("codex", "default", "codex")] == []

    # 2. Completed task moves to awaiting_reconcile (stays reserved until newer snapshot version arrives)
    r2, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="t2",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="c2",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=caps,
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert r2 is not None
    db.claim_next_task(bus_dir=bus)
    db.complete_task(task_id=r2["id"], status="done", exit_code=0, summary="ok", failure_class="ok", bus_dir=bus)
    _s, res_after_done, _c, _i = db.get_routing_state(bus_dir=bus)
    assert len([r for r in res_after_done if r.bucket_key == ("codex", "default", "codex")]) == 1  # still awaiting_reconcile

    # Newer trusted snapshot with observed_at >= completed_at reconciles and releases it!
    post_done_iso = _iso(datetime.now(timezone.utc) + timedelta(seconds=30))
    reconciled = db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 87.0, r5, post_done_iso, "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 89.0, rw, post_done_iso, "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=post_done_iso,
    )
    assert reconciled == 1
    _s, res_after_reconcile, _c, _i = db.get_routing_state(bus_dir=bus)
    assert [r for r in res_after_reconcile if r.bucket_key == ("codex", "default", "codex")] == []

    # 3. Crash recovery releases orphaned running task reservations
    r3, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="t3",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="c3",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=caps,
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert r3 is not None
    db.claim_next_task(bus_dir=bus)
    assert len(db.recover_orphaned_tasks(bus_dir=bus)) == 1
    _s, res_after_crash, _c, _i = db.get_routing_state(bus_dir=bus)
    assert [r for r in res_after_crash if r.bucket_key == ("codex", "default", "codex")] == []


# ---------------------------------------------------------------------------
# 4. MCP Server Interface & Legacy / PR #8 Regression Tests
# ---------------------------------------------------------------------------


def test_mcp_recommend_route_and_enqueue_auto_conflicts_and_legacy_behavior(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))
    monkeypatch.setenv("GCMCP_ROUTING_ENABLED", "1")
    monkeypatch.delenv("GCMCP_ROUTING_CONFIG", raising=False)

    now = datetime.now(timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=4))
    import asyncio

    caps_payload = _sample_caps(
        agy_usage=[{"group": "Gemini Models", "metric": "Five Hour Quota", "remaining": "0%", "reset_at": r5}]
    )
    caps_payload["worker_pid"] = 999999
    caps_payload["heartbeat_at"] = _iso(now)
    (bus / "capabilities.json").write_text(json.dumps(caps_payload), encoding="utf-8")
    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 85.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            },
            ("agy", "default", "gemini"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 10.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 50.0, rw, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )

    async def _run_mcp() -> None:
        with patch.object(mcp_server, "compute_worker_liveness", return_value=(True, 0.0)):
            # 1. Read-only recommend_route creates no tasks & no reservations
            rec = await mcp_server.recommend_route(task_profile="code_review", cwd=str(tmp_path), mode="read_only")
            assert rec["recommended"]["runner"] == "codex"
            assert rec["recommended"]["model"] == "gpt-6.3-astra"
            assert db.list_tasks(bus_dir=bus) == []

            # 2. Parameter conflicts rejected
            with pytest.raises(ValueError, match="cannot be combined"):
                await mcp_server.enqueue_task(prompt="hi", cwd=str(tmp_path), runner="auto", task_profile="code_review", model="gpt-6.3-astra")
            with pytest.raises(ValueError, match="cannot be combined"):
                await mcp_server.enqueue_task(prompt="hi", cwd=str(tmp_path), runner="auto", task_profile="code_review", effort="high")
            with pytest.raises(ValueError, match="cannot be combined"):
                await mcp_server.enqueue_task(prompt="hi", cwd=str(tmp_path), runner="auto", task_profile="code_review", session_id="s1")
            with pytest.raises(ValueError, match="only valid when runner='auto'"):
                await mcp_server.enqueue_task(prompt="hi", cwd=str(tmp_path), runner="codex", task_profile="code_review")

            # 3. Auto enqueue succeeds and surfaces routing_decision in both enqueue & get_task_status
            enq = await mcp_server.enqueue_task(
                prompt="review diff",
                cwd=str(tmp_path),
                runner="auto",
                task_profile="code_review",
                mode="read_only",
            )
            assert enq["runner"] == "codex"
            assert enq["routing_decision"]["model"] == "gpt-6.3-astra"

            st = await mcp_server.get_task_status(task_id=enq["task_id"])
            assert st["runner"] == "codex"
            assert st["routing_decision"]["profile"] == "code_review"

            # 4. Legacy explicit agy call preserves PR #8 quota_warning soft reminder untouched
            legacy = await mcp_server.enqueue_task(
                prompt="explicit agy call",
                cwd=str(tmp_path),
                runner="agy",
                model="gemini-4-neon-xhigh",
                mode="read_only",
            )
            assert legacy["runner"] == "agy"
            assert legacy.get("routing_decision") is None
            assert "quota_warning" in legacy

    asyncio.run(_run_mcp())


# ---------------------------------------------------------------------------
# 5. Worker Coalesced Refresh, Cooldown Persistence & 429 Classification
# ---------------------------------------------------------------------------


def test_agy_and_codex_429_classification_refinement() -> None:
    agy = AgyRunner()
    c_transient = agy.classify_failure(
        exit_code=1,
        parsed=ParsedRunResult(summary="HTTP 429 Too Many Requests. Retry-After: 45"),
        stderr_tail="",
    )
    assert c_transient.failure_class == "rate_limited"
    assert c_transient.retry_after_seconds == pytest.approx(45.0)

    c_exhausted = agy.classify_failure(
        exit_code=1,
        parsed=ParsedRunResult(summary="429 weekly quota exhausted for this account"),
        stderr_tail="",
    )
    assert c_exhausted.failure_class == "quota_exhausted"

    codex = CodexRunner()
    c_codex = codex.classify_failure(
        exit_code=1,
        parsed=ParsedRunResult(summary="", structured_error="rate limit exceeded, please retry in 30 seconds"),
        stderr_tail="",
    )
    assert c_codex.failure_class == "rate_limited"
    assert c_codex.retry_after_seconds == pytest.approx(30.0)


def test_worker_cooldown_persistence_and_prestart_hard_gate(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)

    # Record rate_limited cooldown -> survives creating a brand-new Worker instance
    db.apply_task_routing_outcome(
        bucket_key=("codex", "default", "codex"),
        failure_class="rate_limited",
        retry_after_seconds=120.0,
        bus_dir=bus,
    )

    _snaps, _res, cds, _inf = db.get_routing_state(bus_dir=bus)
    cd = cds[("codex", "default", "codex")]
    assert cd.reason == "rate_limited"
    assert cd.until_at is not None

    # Pre-start hard gate blocks queued auto-routed task while cooldown is active
    ok, reason = routing.check_prestart_hard_gate(
        now=datetime.now(timezone.utc),
        runner="codex",
        model="gpt-6.3-astra",
        profile_config=routing.DEFAULT_CODE_REVIEW_PROFILE,
        snapshots={},
        cooldowns=cds,
        draining=False,
    )
    assert ok is False
    assert reason is not None and "cooldown:rate_limited" in reason


def test_worker_refresh_storm_coalescing_and_reset_wakeup_schedule(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    wcfg = cfg_mod.WorkerConfig(bus_dir=bus, capabilities_interval=300.0)
    w = worker.GCmcpWorker(worker_config=wcfg)

    # Multiple rapid invalidations coalesce into one pending provider set with incremented generation
    for _ in range(10):
        w.invalidate_capabilities(providers=["agy"])
    assert w._probe_req_gen == 10
    assert w._probe_pending_providers == {"agy"}

    # Seed last probe mono so regular interval is 300s away, and seed a reset_at 20s from now
    now_mono = time.monotonic()
    for r in w.registry.all():
        w._provider_last_probe_mono[r.name] = now_mono
    w._probe_pending_providers.clear()

    now_utc = datetime.now(timezone.utc)
    reset_soon = _iso(now_utc + timedelta(seconds=20))
    db.upsert_quota_snapshots(
        {
            ("agy", "default", "gemini"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 0.0, reset_soon, _iso(now_utc), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now_utc),
    )

    wait_s = w._compute_next_probe_wait_seconds()
    # Should be ~23s (reset_at + 3s buffer), far less than regular 300s interval
    assert 18.0 <= wait_s <= 26.0


# ---------------------------------------------------------------------------
# 6. Adversarial Review Round 1 Regression Tests (P1-01 .. P1-12 + P2-07)
# ---------------------------------------------------------------------------


def test_p1_01_codex_runner_telemetry_roots_and_worker_collection(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    codex_src = tmp_path / "codex_src"
    sessions_dir = codex_src / "sessions" / "2026" / "12"
    sessions_dir.mkdir(parents=True)
    reset_5h = int((datetime.now(timezone.utc) + timedelta(hours=2)).timestamp())
    reset_wk = int((datetime.now(timezone.utc) + timedelta(days=4)).timestamp())
    (sessions_dir / "rollout-live.jsonl").write_text(
        json.dumps(
            {
                "type": "event_msg",
                "timestamp": _iso(datetime.now(timezone.utc)),
                "payload": {
                    "type": "token_count",
                    "rate_limits": {
                        "limit_id": "codex",
                        "primary": {"used_percent": 15.0, "window_minutes": 300, "resets_at": reset_5h},
                        "secondary": {"used_percent": 5.0, "window_minutes": 10080, "resets_at": reset_wk},
                    },
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    runner = CodexRunner(codex_source_dir=codex_src)
    assert (codex_src / "sessions") in runner.telemetry_sessions_roots()

    w = worker.GCmcpWorker(worker_config=cfg_mod.WorkerConfig(bus_dir=bus))
    w._collect_and_persist_provider_quota(runner, {"available": True}, now_iso=_iso(datetime.now(timezone.utc)))
    snaps, _res, _cds, _inf = db.get_routing_state(bus_dir=bus)
    assert ("codex", "default", "codex") in snaps
    assert snaps[("codex", "default", "codex")].windows[quota.WINDOW_5H_SECONDS].remaining_pct == pytest.approx(85.0)


def test_p1_02_partial_window_known_fails_admission_no_tier1_bypass() -> None:
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    cfg = routing.default_routing_config(enabled=True)

    # 5h is 6% (above 5% floor, but 6 - 3 = 3 < 5 -> MUST fail admission and NOT fall into Tier 1!)
    snaps = {
        ("codex", "default", "codex"): _snap(
            "codex", "codex", r5h=6.0, reset_5h=r5, rweek=None, state_week="unknown"
        ),
        ("agy", "default", "gemini"): _snap("agy", "gemini", r5h=0.0, reset_5h=r5, rweek=0.0, reset_week=r5),
        ("agy", "default", "claude_gpt"): _snap("agy", "claude_gpt", r5h=0.0, reset_5h=r5, rweek=0.0, reset_week=r5),
    }
    ev = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(),
        snapshots=snaps,
        reservations={},
        cooldowns={},
        inflight_by_bucket={},
        worker_alive=True,
    )
    assert ev.selected is None
    by_m = {c.candidate.model: c for c in ev.candidates}
    assert any("reservation_budget_exhausted_5h" in r for r in by_m["gpt-6.3-astra"].reasons)


def test_p1_03_per_window_reconciliation_and_causal_completed_at(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now = datetime.now(timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))
    cfg = routing.default_routing_config(enabled=True)
    caps = _sample_caps()

    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )
    row, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="causal test",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="p1-03",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=caps,
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert row is not None
    db.claim_next_task(bus_dir=bus)
    db.complete_task(task_id=row["id"], status="done", exit_code=0, summary="ok", failure_class="ok", bus_dir=bus)

    # 1. Pre-completion observed_at MUST NOT reconcile!
    pre_iso = _iso(now - timedelta(seconds=60))
    reconciled_pre = db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 88.0, r5, pre_iso, "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 89.0, rw, pre_iso, "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=pre_iso,
    )
    assert reconciled_pre == 0

    # 2. Post-completion update for 5h ONLY reconciles 5h, leaving week reserved!
    post_1 = _iso(datetime.now(timezone.utc) + timedelta(seconds=10))
    reconciled_5h = db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 87.0, r5, post_1, "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=post_1,
    )
    assert reconciled_5h == 0
    _s, res_mid, _c, _i = db.get_routing_state(bus_dir=bus)
    assert len(res_mid) == 1
    assert res_mid[0].cost_5h == pytest.approx(0.0)
    assert res_mid[0].cost_week == pytest.approx(1.0)

    # 3. Post-completion update for week completes full reconciliation!
    post_2 = _iso(datetime.now(timezone.utc) + timedelta(seconds=20))
    reconciled_wk = db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 89.0, rw, post_2, "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=post_2,
    )
    assert reconciled_wk == 1
    _s, res_final, _c, _i = db.get_routing_state(bus_dir=bus)
    assert res_final == []


def test_p1_04_p1_05_probe_loop_reset_deadline_and_throttled_invalidation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading
    from gcmcp.runners import RunnerRegistry

    bus = tmp_path / "bus"
    db.init_db(bus)
    monkeypatch.setattr(worker, "QUOTA_PROBE_MIN_INTERVAL_SECONDS", 0.08)
    monkeypatch.setattr(worker, "QUOTA_RESET_LEAD_BUFFER_SECONDS", 0.05)

    probe_times: list[float] = []

    class _FakeAgy:
        name = "agy"
        pool_type = "agent"

        def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
            del timeout
            probe_times.append(time.monotonic())
            if len(probe_times) == 2:
                # Probe #2 returns a near-future reset_at (format_utc_iso has 1s granularity) so
                # _probe_and_prune_loop schedules an automatic reset-driven probe (#3) far sooner than 300s!
                reset_iso = _iso(datetime.now(timezone.utc) + timedelta(seconds=1, milliseconds=200))
                return RunnerCapabilities(
                    name="agy",
                    available=True,
                    usage=[{"group": "Gemini", "metric": "5h Quota", "remaining": "0%", "reset_at": reset_iso}],
                )
            far_reset = _iso(datetime.now(timezone.utc) + timedelta(hours=4))
            return RunnerCapabilities(
                name="agy",
                available=True,
                usage=[{"group": "Gemini", "metric": "5h Quota", "remaining": "80%", "reset_at": far_reset}],
            )

    reg = RunnerRegistry()
    reg.register(_FakeAgy())  # type: ignore[arg-type]
    w = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus, capabilities_interval=300.0),
        registry=reg,
    )

    t = threading.Thread(target=w._probe_and_prune_loop, daemon=True)
    t.start()
    try:
        # Wait for initial probe (#1)
        deadline = time.monotonic() + 2.0
        while len(probe_times) < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(probe_times) >= 1

        # P1-05: Trigger throttled invalidation immediately -> must wake after 0.08s (not 300s!)
        w.invalidate_capabilities(providers=["agy"])
        deadline = time.monotonic() + 2.0
        while len(probe_times) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(probe_times) >= 2

        # P1-04: Probe #2 persisted reset_at=+150ms -> probe loop MUST wake and execute probe #3!
        deadline = time.monotonic() + 2.5
        while len(probe_times) < 3 and time.monotonic() < deadline:
            time.sleep(0.03)
        assert len(probe_times) >= 3
    finally:
        w.stop()
        t.join(timeout=2.0)


def test_p1_06_auth_error_not_cleared_by_version_or_empty_usage_probe(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now_iso = _iso(datetime.now(timezone.utc))
    db.record_route_cooldown(("codex", "default", "codex"), reason="auth_error", until_at=None, bus_dir=bus)
    db.record_route_cooldown(("agy", "default", "gemini"), reason="auth_error", until_at=None, bus_dir=bus)

    w = worker.GCmcpWorker(worker_config=cfg_mod.WorkerConfig(bus_dir=bus))
    # Codex version-only probe must NOT clear auth_error
    w._collect_and_persist_provider_quota(CodexRunner(codex_source_dir=tmp_path / "empty"), {"available": True}, now_iso=now_iso)
    # Agy probe without usage rows must NOT clear auth_error
    w._collect_and_persist_provider_quota(AgyRunner(), {"available": True, "usage": []}, now_iso=now_iso)

    _s, _r, cds, _i = db.get_routing_state(bus_dir=bus)
    assert ("codex", "default", "codex") in cds and cds[("codex", "default", "codex")].reason == "auth_error"
    assert ("agy", "default", "gemini") in cds and cds[("agy", "default", "gemini")].reason == "auth_error"

    # Authenticated agy usage rows observed AFTER auth_error clear agy/gemini auth_error
    post_auth_iso = _iso(datetime.now(timezone.utc) + timedelta(seconds=5))
    w._collect_and_persist_provider_quota(
        AgyRunner(),
        {
            "available": True,
            "usage": [{"group": "Gemini", "metric": "5h Quota", "remaining": "80%", "reset_at": _iso(datetime.now(timezone.utc) + timedelta(hours=2))}],
        },
        now_iso=post_auth_iso,
        probe_started_at=post_auth_iso,
    )
    _s, _r, cds2, _i = db.get_routing_state(bus_dir=bus)
    assert ("agy", "default", "gemini") not in cds2
    assert ("codex", "default", "codex") in cds2


def test_p1_07_p1_08_atomic_cooldown_hierarchy_causal_ok_and_exhausted_sentinel(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    t0 = datetime.now(timezone.utc)

    # 1. Record rate_limited, then a stale ok (started before cooldown) MUST NOT clear it
    db.apply_task_routing_outcome(
        bucket_key=("codex", "default", "codex"),
        failure_class="rate_limited",
        retry_after_seconds=120.0,
        bus_dir=bus,
    )
    db.apply_task_routing_outcome(
        bucket_key=("codex", "default", "codex"),
        failure_class="ok",
        task_started_at=_iso(t0 - timedelta(seconds=30)),
        bus_dir=bus,
    )
    _s, _r, cds, _i = db.get_routing_state(bus_dir=bus)
    assert cds[("codex", "default", "codex")].reason == "rate_limited"

    # 2. auth_error cannot be downgraded to rate_limited
    db.apply_task_routing_outcome(
        bucket_key=("codex", "default", "codex"),
        failure_class="auth_error",
        bus_dir=bus,
    )
    db.apply_task_routing_outcome(
        bucket_key=("codex", "default", "codex"),
        failure_class="rate_limited",
        retry_after_seconds=30.0,
        bus_dir=bus,
    )
    _s, _r, cds2, _i = db.get_routing_state(bus_dir=bus)
    assert cds2[("codex", "default", "codex")].reason == "auth_error"
    assert cds2[("codex", "default", "codex")].until_at is None

    # 3. P1-08: quota_exhausted on a bucket with NO prior snapshot persists last_known_exhausted=1 sentinel
    db.apply_task_routing_outcome(
        bucket_key=("agy", "default", "gemini"),
        failure_class="quota_exhausted",
        bus_dir=bus,
    )
    snaps, _r, _cds3, _i = db.get_routing_state(bus_dir=bus)
    assert ("agy", "default", "gemini") in snaps
    assert snaps[("agy", "default", "gemini")].last_known_exhausted is True


def test_p1_09_p1_10_prestart_gate_last_known_exhausted_and_reservation_release(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now = datetime.now(timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))
    cfg = routing.default_routing_config(enabled=True)

    # P1-09: prestart gate blocks unknown bucket when last_known_exhausted=True
    snaps = {
        ("codex", "default", "codex"): _snap(
            "codex", "codex", r5h=None, rweek=None, state_5h="unknown", state_week="unknown", last_known_exhausted=True
        )
    }
    ok, reason = routing.check_prestart_hard_gate(
        now=now,
        runner="codex",
        model="gpt-6.3-astra",
        profile_config=cfg.profiles["code_review"],
        snapshots=snaps,
        cooldowns={},
        draining=False,
        routing_config=cfg,
        profile_name="code_review",
        effort="medium",
    )
    assert ok is False
    assert reason == "previously_exhausted_unknown"

    # P1-09: disabled routing_config blocks prestart gate
    ok_dis, reason_dis = routing.check_prestart_hard_gate(
        now=now,
        runner="codex",
        model="gpt-6.3-astra",
        profile_config=cfg.profiles["code_review"],
        snapshots={},
        cooldowns={},
        draining=False,
        routing_config=routing.default_routing_config(enabled=False),
        profile_name="code_review",
    )
    assert ok_dis is False
    assert reason_dis == "routing_disabled"

    # P1-10: complete_task(..., failure_class="prestart_gate_blocked") releases reservation immediately
    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )
    row, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="blocked test",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="p1-10",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=_sample_caps(),
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert row is not None
    db.claim_next_task(bus_dir=bus)
    db.complete_task(
        task_id=row["id"],
        status="failed",
        exit_code=1,
        summary="blocked",
        failure_class="prestart_gate_blocked",
        bus_dir=bus,
    )
    _s, res_after, _c, _i = db.get_routing_state(bus_dir=bus)
    assert res_after == []


def test_p1_11_mcp_uses_authoritative_worker_routing_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import asyncio

    bus = tmp_path / "bus"
    db.init_db(bus)
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus))
    # Local MCP env says enabled=1, but Worker capabilities.json says enabled=False!
    monkeypatch.setenv("GCMCP_ROUTING_ENABLED", "1")
    now = datetime.now(timezone.utc)
    caps_payload = _sample_caps()
    caps_payload["worker_pid"] = 999999
    caps_payload["heartbeat_at"] = _iso(now)
    caps_payload["routing_config"] = routing.default_routing_config(enabled=False).to_dict()
    (bus / "capabilities.json").write_text(json.dumps(caps_payload), encoding="utf-8")

    async def _run() -> None:
        with patch.object(mcp_server, "compute_worker_liveness", return_value=(True, 0.0)):
            rec = await mcp_server.recommend_route(task_profile="code_review", cwd=str(tmp_path), mode="read_only")
            assert rec["routing_enabled"] is False
            with pytest.raises(ValueError, match="disabled"):
                await mcp_server.enqueue_task(
                    prompt="should reject",
                    cwd=str(tmp_path),
                    runner="auto",
                    task_profile="code_review",
                    mode="read_only",
                )

    asyncio.run(_run())


def test_p1_12_and_p2_07_malformed_reset_preserves_zero_pct_and_retry_after_units() -> None:
    obs = "2026-12-30T02:00:00Z"
    snaps_raw = quota.parse_agy_usage_to_windows(
        [
            {"group": "Gemini", "metric": "5h Quota", "remaining": "0%", "reset_at": "malformed-ts"},
            {"group": "Gemini", "metric": "Weekly Quota", "remaining": "80%", "reset_at": "2027-01-03T00:00:00Z"},
        ],
        observed_at=obs,
    )
    w5 = snaps_raw[("agy", "default", "gemini")][quota.WINDOW_5H_SECONDS]
    assert w5.state == "known"
    assert w5.remaining_pct == pytest.approx(0.0)
    assert w5.reset_at is None

    # Routing must block 0% even with reset_at=None and request refresh!
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    cfg = routing.default_routing_config(enabled=True)
    snap_obj = quota.BucketQuotaSnapshot(
        bucket=quota.QuotaBucket("agy", "default", "gemini"),
        windows=snaps_raw[("agy", "default", "gemini")],
        observed_at=obs,
        observation_version=1,
    )
    ev = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(codex_ok=False),
        snapshots={("agy", "default", "gemini"): snap_obj},
        reservations={},
        cooldowns={},
        inflight_by_bucket={},
        worker_alive=True,
    )
    by_m = {c.candidate.model: c for c in ev.candidates}
    assert any("quota_5h_at_or_below_floor" in r for r in by_m["gemini-4-neon-xhigh"].reasons)
    assert by_m["gemini-4-neon-xhigh"].refresh_required is True

    # P2-07 / R4-P2-01: Retry-After unit & compound duration parsing
    assert quota.parse_retry_after_seconds("Please retry in 5 minutes") == pytest.approx(300.0)
    assert quota.parse_retry_after_seconds("Retry-After: 2h") == pytest.approx(7200.0)
    assert quota.parse_retry_after_seconds("try again in 45s") == pytest.approx(45.0)
    assert quota.parse_retry_after_seconds("retry in 1m30s") == pytest.approx(90.0)
    assert quota.parse_retry_after_seconds("retry in 1 minute 30 seconds") == pytest.approx(90.0)
    assert quota.parse_retry_after_seconds("Retry-After: 1h 2m 3s") == pytest.approx(3723.0)
    assert quota.parse_retry_after_seconds("retry in 1h0m") == pytest.approx(3600.0)
    assert quota.parse_retry_after_seconds("retry in 2h 0m 30s") == pytest.approx(7230.0)
    assert quota.parse_retry_after_seconds("retry in 1 hour, 30 minutes") == pytest.approx(5400.0)
    assert quota.parse_retry_after_seconds("retry in 0s") is None
    assert quota.parse_retry_after_seconds("Retry-After: 5 bananas") is None
    assert quota.parse_retry_after_seconds("Retry-After: 10 20") is None


# ---------------------------------------------------------------------------
# 7. Adversarial Review Round 2 Regression Tests (R2-P1-01 .. R2-P1-08)
# ---------------------------------------------------------------------------


def test_r2_p1_01_custom_bucket_key_persisted_and_extracted(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))

    custom_bucket = quota.QuotaBucket(provider="codex", account_scope="work", limit_id="codex")
    custom_profile = routing.ProfileConfig(
        name="code_review",
        candidates=(
            routing.RouteCandidate(
                runner="codex",
                model="gpt-6.3-astra",
                effort="medium",
                bucket_provider="codex",
                bucket_limit_id="codex",
                account_scope="work",
            ),
        ),
    )
    cfg = routing.RoutingConfig(enabled=True, profiles={"code_review": custom_profile})
    db.upsert_quota_snapshots(
        {
            custom_bucket.key: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 85.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )

    row, _, ev = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="custom bucket",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="r2-p1-01",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=_sample_caps(),
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert row is not None and ev is not None
    rd = row["routing_decision"]
    assert rd["bucket_key"] == ["codex", "work", "codex"]
    assert rd["bucket_info"]["account_scope"] == "work"

    w = worker.GCmcpWorker(worker_config=cfg_mod.WorkerConfig(bus_dir=bus))
    assert w._extract_routing_bucket_key(row, row["id"], "codex", "gpt-6.3-astra") == ("codex", "work", "codex")

    # Legacy string-only decision falls back to quota_reservations bucket key
    legacy_row = dict(row)
    legacy_row["routing_decision"] = {"profile": "code_review", "bucket": "codex/codex"}
    assert w._extract_routing_bucket_key(legacy_row, row["id"], "codex", "gpt-6.3-astra") == ("codex", "work", "codex")

    # Prestart gate rejects mismatched bucket_key
    ok, reason = routing.check_prestart_hard_gate(
        now=now,
        runner="codex",
        model="gpt-6.3-astra",
        profile_config=custom_profile,
        snapshots={},
        cooldowns={},
        draining=False,
        routing_config=cfg,
        profile_name="code_review",
        bucket_key=("codex", "default", "codex"),
        effort="medium",
    )
    assert ok is False and reason == "candidate_not_in_profile"


def test_r2_p1_02_running_cancel_keeps_reservation_until_reconcile(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now = datetime.now(timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))
    cfg = routing.default_routing_config(enabled=True)
    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )

    r1, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="running cancel",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="r2-p1-02-a",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=_sample_caps(),
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert r1 is not None
    db.claim_next_task(bus_dir=bus)
    # Cancelled AFTER launch gate opened -> must remain reserved (awaiting_reconcile)
    db.complete_task(
        task_id=r1["id"],
        status="cancelled",
        exit_code=-15,
        summary="cancelled while running",
        failure_class="cancelled",
        release_reservation_immediately=False,
        bus_dir=bus,
    )
    _s, res_after_running_cancel, _c, _i = db.get_routing_state(bus_dir=bus)
    assert len(res_after_running_cancel) == 1
    assert res_after_running_cancel[0].task_id == r1["id"]

    # Cancelled BEFORE launch gate opened -> released immediately
    r2, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="prelaunch cancel",
        cwd=str(tmp_path),
        mode="read_only",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="r2-p1-02-b",
        write_policy="readonly",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=_sample_caps(),
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert r2 is not None
    db.claim_next_task(bus_dir=bus)
    db.complete_task(
        task_id=r2["id"],
        status="cancelled",
        exit_code=-15,
        summary="cancelled before launch",
        failure_class="cancelled",
        release_reservation_immediately=True,
        bus_dir=bus,
    )
    _s, res_after_prelaunch_cancel, _c, _i = db.get_routing_state(bus_dir=bus)
    assert [r.task_id for r in res_after_prelaunch_cancel] == [r1["id"]]


def test_r2_p1_03_weekly_exhausted_sentinel_does_not_borrow_5h_reset(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now = datetime.now(timezone.utc)
    reset_5h_soon = _iso(now + timedelta(seconds=20))

    # Only 5h window exists in DB
    db.upsert_quota_snapshots(
        {
            ("agy", "default", "gemini"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 80.0, reset_5h_soon, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )

    # Weekly quota_exhausted must NOT use 5h reset_at (20s) and must persist weekly last_known_exhausted=1
    db.apply_task_routing_outcome(
        bucket_key=("agy", "default", "gemini"),
        failure_class="quota_exhausted",
        exhausted_window_seconds=quota.WINDOW_WEEK_SECONDS,
        bus_dir=bus,
    )
    snaps, _r, cds, _i = db.get_routing_state(bus_dir=bus)
    cd = cds[("agy", "default", "gemini")]
    assert cd.reason == "quota_exhausted"
    until_dt = quota.parse_utc_iso(cd.until_at)
    assert until_dt is not None
    assert (until_dt - now).total_seconds() >= 250.0  # default fallback (~300s), NOT 20s!

    # A subsequent healthy 5h update must NOT clear the weekly last_known_exhausted sentinel
    post_iso = _iso(now + timedelta(seconds=5))
    db.upsert_quota_snapshots(
        {
            ("agy", "default", "gemini"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 85.0, reset_5h_soon, post_iso, "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=post_iso,
    )
    snaps2, _r2, _cds2, _i2 = db.get_routing_state(bus_dir=bus)
    assert snaps2[("agy", "default", "gemini")].last_known_exhausted is True


def test_r2_p1_04_cooldown_monotonic_deadline_preserved_on_severity_upgrade(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    now = datetime.now(timezone.utc)

    db.apply_task_routing_outcome(
        bucket_key=("codex", "default", "codex"),
        failure_class="rate_limited",
        retry_after_seconds=7200.0,
        bus_dir=bus,
    )
    db.apply_task_routing_outcome(
        bucket_key=("codex", "default", "codex"),
        failure_class="quota_exhausted",
        bus_dir=bus,
    )
    _s, _r, cds, _i = db.get_routing_state(bus_dir=bus)
    cd = cds[("codex", "default", "codex")]
    assert cd.reason == "quota_exhausted"
    until_dt = quota.parse_utc_iso(cd.until_at)
    assert until_dt is not None
    assert (until_dt - now).total_seconds() >= 7000.0


def test_r2_p1_05_reset_due_mono_preserved_across_lead_buffer_and_db_error(tmp_path: Path) -> None:
    import sqlite3

    bus = tmp_path / "bus"
    db.init_db(bus)
    w = worker.GCmcpWorker(worker_config=cfg_mod.WorkerConfig(bus_dir=bus, capabilities_interval=300.0))
    now_mono = time.monotonic()
    for r in w.registry.all():
        w._provider_last_probe_mono[r.name] = now_mono - 30.0
    w._provider_reset_due_mono["agy"] = now_mono + 2.5

    # Empty provider_events (during 3s lead buffer after reset_at) must NOT pop reset_due_mono
    with patch.object(db, "earliest_next_quota_events_by_provider", return_value={}):
        wait_s = w._compute_next_probe_wait_seconds()
        assert "agy" in w._provider_reset_due_mono
        assert wait_s <= 3.5

    # Transient SQLite error must NOT pop reset_due_mono either
    with patch.object(db, "earliest_next_quota_events_by_provider", side_effect=sqlite3.OperationalError("locked")):
        wait_s2 = w._compute_next_probe_wait_seconds()
        assert "agy" in w._provider_reset_due_mono
        assert wait_s2 <= 3.5


def test_r2_p1_06_stale_or_unknown_probe_cannot_clear_newer_auth_error(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    bkey = ("agy", "default", "gemini")
    t_before = _iso(datetime.now(timezone.utc) - timedelta(seconds=30))
    db.record_route_cooldown(bkey, reason="auth_error", until_at=None, bus_dir=bus)
    t_after = _iso(datetime.now(timezone.utc) + timedelta(seconds=30))
    r5 = _iso(datetime.now(timezone.utc) + timedelta(hours=2))

    # 1. Stale probe started BEFORE auth_error MUST NOT clear it
    db.upsert_quota_snapshots(
        {bkey: {quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, t_before, "known", "agy_usage")}},
        bus_dir=bus,
        now_iso=t_before,
        clear_auth_error_buckets={bkey},
        probe_started_at=t_before,
    )
    _s, _r, cds1, _i = db.get_routing_state(bus_dir=bus)
    assert bkey in cds1 and cds1[bkey].reason == "auth_error"

    # 2. Unknown-only probe started AFTER auth_error MUST NOT clear it
    db.upsert_quota_snapshots(
        {bkey: {quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, None, None, t_after, "unknown", "agy_usage")}},
        bus_dir=bus,
        now_iso=t_after,
        clear_auth_error_buckets={bkey},
        probe_started_at=t_after,
    )
    _s, _r, cds2, _i = db.get_routing_state(bus_dir=bus)
    assert bkey in cds2 and cds2[bkey].reason == "auth_error"

    # 3. Authoritative known probe started AFTER auth_error DOES clear it
    t_after2 = _iso(datetime.now(timezone.utc) + timedelta(seconds=45))
    db.upsert_quota_snapshots(
        {bkey: {quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 95.0, r5, t_after2, "known", "agy_usage")}},
        bus_dir=bus,
        now_iso=t_after2,
        clear_auth_error_buckets={bkey},
        probe_started_at=t_after2,
    )
    _s, _r, cds3, _i = db.get_routing_state(bus_dir=bus)
    assert bkey not in cds3


def test_r2_p1_07_prestart_gate_rechecked_at_launch_gate_and_missing_db_fails_closed(tmp_path: Path) -> None:
    from gcmcp.runners import RunnerRegistry
    from gcmcp.runners.base import BuiltCommand, FailureClassification, RunnerPreparationPlan

    # Missing bus.db must fail closed when read_only_conn=False
    with pytest.raises(FileNotFoundError):
        db.get_routing_state(bus_dir=tmp_path / "nonexistent_bus", read_only_conn=False)

    bus = tmp_path / "bus"
    db.init_db(bus)
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / ".git").mkdir()
    now = datetime.now(timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))
    cfg = routing.default_routing_config(enabled=True)
    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            },
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )

    marker = tmp_path / "should_not_run.txt"

    class _DummyParser:
        def feed_line(self, line: str, *, stream: str) -> Any:
            del line, stream
            return None

        def finalize(self, *, exit_code: int | None, aux_files: Any, prefer_error: bool) -> ParsedRunResult:
            del exit_code, aux_files, prefer_error
            return ParsedRunResult(summary="(no output)")

    prepare_called = False

    class _LateGateRunner:
        name = "codex"
        pool_type = "agent"

        def validate_task(self, task: Any, policy: Any) -> None:
            del task, policy

        def plan_preparation(self, task: Any, policy: Any, task_tmp_dir: Path, base_env: dict[str, str]) -> RunnerPreparationPlan:
            del task, policy, task_tmp_dir
            return RunnerPreparationPlan(child_env=dict(base_env))

        def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
            nonlocal prepare_called
            del plan
            prepare_called = True
            # Cooldown arrives AFTER initial pre-start check, BEFORE launch gate release!
            db.record_route_cooldown(
                ("codex", "default", "codex"),
                reason="rate_limited",
                until_at=_iso(datetime.now(timezone.utc) + timedelta(minutes=5)),
                bus_dir=bus,
            )

        def build_command(self, task: Any, policy: Any, task_tmp_dir: Path, plan: RunnerPreparationPlan) -> BuiltCommand:
            del task, policy, task_tmp_dir, plan
            return BuiltCommand(argv=["/bin/sh", "-c", f"echo ran > {marker}"])

        def create_stream_parser(self) -> _DummyParser:
            return _DummyParser()

        def classify_failure(self, *, exit_code: int | None, parsed: ParsedRunResult, stderr_tail: str) -> FailureClassification:
            del exit_code, parsed, stderr_tail
            return FailureClassification(failure_class="runtime_error")

    row, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="late gate check",
        cwd=str(proj),
        mode="full",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="r2-p1-07",
        write_policy="host",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=_sample_caps(),
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert row is not None
    claimed = db.claim_next_task(bus_dir=bus)
    assert claimed is not None

    reg = RunnerRegistry()
    reg.register(_LateGateRunner())  # type: ignore[arg-type]
    w = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus),
        isolation_config=worker.isolation.IsolationConfig(
            allowed_project_roots=(str(proj),),
            host_allowed_roots=(str(proj),),
            allow_host_policy=True,
            max_policy="host",
        ),
        registry=reg,
    )
    w._routing_config = cfg
    w.execute_task(claimed)

    final = db.get_task(row["id"], bus_dir=bus)
    assert final is not None
    assert prepare_called is True
    assert final["status"] == "failed"
    assert final["failure_class"] == "prestart_gate_blocked", final.get("summary")
    assert "cooldown:rate_limited" in str(final.get("summary") or "")
    assert not marker.exists()
    # Reservation must be released immediately because launch gate never opened
    _s, res_after, _c, _i = db.get_routing_state(bus_dir=bus)
    assert res_after == []

    # Positive E2E path: healthy auto-routed task passes both pre-start gates and finishes done!
    db.clear_route_cooldown(("codex", "default", "codex"), bus_dir=bus)
    ok_marker = tmp_path / "ok_ran.txt"

    class _HealthyRunner(_LateGateRunner):
        def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
            del plan

        def build_command(self, task: Any, policy: Any, task_tmp_dir: Path, plan: RunnerPreparationPlan) -> BuiltCommand:
            del task, policy, task_tmp_dir, plan
            return BuiltCommand(argv=["/bin/sh", "-c", f"echo ok > {ok_marker}"])

    reg_ok = RunnerRegistry()
    reg_ok.register(_HealthyRunner())  # type: ignore[arg-type]
    w_ok = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus),
        isolation_config=worker.isolation.IsolationConfig(
            allowed_project_roots=(str(proj),),
            host_allowed_roots=(str(proj),),
            allow_host_policy=True,
            max_policy="host",
        ),
        registry=reg_ok,
    )
    w_ok._routing_config = cfg
    row_ok, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="healthy e2e",
        cwd=str(proj),
        mode="full",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="r2-p1-07-ok",
        write_policy="host",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=_sample_caps(),
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert row_ok is not None
    claimed_ok = db.claim_next_task(bus_dir=bus)
    assert claimed_ok is not None
    w_ok.execute_task(claimed_ok)
    final_ok = db.get_task(row_ok["id"], bus_dir=bus)
    assert final_ok is not None
    assert final_ok["status"] == "done", final_ok.get("summary")
    assert ok_marker.is_file()


def test_r2_p1_08_future_codex_telemetry_rejected_and_quarantined(tmp_path: Path) -> None:
    now = datetime(2026, 12, 30, 2, 0, tzinfo=timezone.utc)
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    r5 = int((now + timedelta(hours=3)).timestamp())
    rw = int((now + timedelta(days=3)).timestamp())

    # Spoofed future-dated (+1 day) 100% event alongside legitimate current 20% event
    (sessions / "rollout-mixed.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "type": "event_msg",
                        "timestamp": _iso(now + timedelta(days=1)),
                        "payload": {
                            "type": "token_count",
                            "rate_limits": {
                                "limit_id": "codex",
                                "primary": {"used_percent": 0.0, "window_minutes": 300, "resets_at": r5},
                                "secondary": {"used_percent": 0.0, "window_minutes": 10080, "resets_at": rw},
                            },
                        },
                    }
                ),
                json.dumps(
                    {
                        "type": "event_msg",
                        "timestamp": _iso(now - timedelta(seconds=10)),
                        "payload": {
                            "type": "token_count",
                            "rate_limits": {
                                "limit_id": "codex",
                                "primary": {"used_percent": 80.0, "window_minutes": 300, "resets_at": r5},
                                "secondary": {"used_percent": 70.0, "window_minutes": 10080, "resets_at": rw},
                            },
                        },
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    snaps = quota.collect_codex_quota_snapshots([sessions], now=now)
    assert snaps[("codex", "default", "codex")][quota.WINDOW_5H_SECONDS].remaining_pct == pytest.approx(20.0)

    # DB layer also rejects future-dated codex_session_jsonl and prevents stale regression
    bus = tmp_path / "bus"
    db.init_db(bus)
    bkey = ("codex", "default", "codex")
    r5_iso = _iso(now + timedelta(hours=3))
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    quota.WINDOW_5H_SECONDS, 20.0, r5_iso, _iso(now), "known", "codex_session_jsonl"
                ),
            }
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )
    # Attempt to inject future-dated (+1 day) 100% snapshot -> ignored!
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    quota.WINDOW_5H_SECONDS, 100.0, r5_iso, _iso(now + timedelta(days=1)), "known", "codex_session_jsonl"
                ),
            }
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )
    # Attempt to inject older (-5 min) 99% snapshot -> ignored!
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    quota.WINDOW_5H_SECONDS, 99.0, r5_iso, _iso(now - timedelta(minutes=5)), "known", "codex_session_jsonl"
                ),
            }
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )
    stored, _r, _c, _i = db.get_routing_state(bus_dir=bus)
    assert stored[bkey].windows[quota.WINDOW_5H_SECONDS].remaining_pct == pytest.approx(20.0)


# ---------------------------------------------------------------------------
# 8. Adversarial Review Round 3 Regression Tests (R3-P1-02 .. R3-P2-03)
# ---------------------------------------------------------------------------


def test_r3_p1_02_auth_error_layers_over_timed_cooldown_and_restores_on_recovery(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    bkey = ("agy", "default", "gemini")
    now = datetime.now(timezone.utc)

    # 1. Start with a 2-hour rate_limited cooldown, then layer auth_error on top
    db.apply_task_routing_outcome(bucket_key=bkey, failure_class="rate_limited", retry_after_seconds=7200.0, bus_dir=bus)
    db.apply_task_routing_outcome(bucket_key=bkey, failure_class="auth_error", bus_dir=bus)
    _s, _r, cds1, _i = db.get_routing_state(bus_dir=bus)
    assert cds1[bkey].reason == "auth_error"
    assert cds1[bkey].until_at is None

    # 2. A concurrent 3-hour rate_limited while auth_error is active extends the layered timed deadline
    db.apply_task_routing_outcome(bucket_key=bkey, failure_class="rate_limited", retry_after_seconds=10800.0, bus_dir=bus)
    _s, _r, cds2, _i = db.get_routing_state(bus_dir=bus)
    assert cds2[bkey].reason == "auth_error"

    # 3. Authenticated probe clears auth_error -> restores the still-active 3-hour rate_limited cooldown!
    t_after = _iso(now + timedelta(seconds=30))
    r5 = _iso(now + timedelta(hours=4))
    db.upsert_quota_snapshots(
        {bkey: {quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, t_after, "known", "agy_usage")}},
        bus_dir=bus,
        now_iso=t_after,
        clear_auth_error_buckets={bkey},
        probe_started_at=t_after,
    )
    _s, _r, cds3, _i = db.get_routing_state(bus_dir=bus)
    assert bkey in cds3
    assert cds3[bkey].reason == "rate_limited"
    until_dt = quota.parse_utc_iso(cds3[bkey].until_at)
    assert until_dt is not None
    assert (until_dt - now).total_seconds() >= 10000.0


def test_r3_p1_03_pre_exhaustion_snapshot_cannot_clear_newer_exhausted_sentinel(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    bkey = ("codex", "default", "codex")
    now = datetime.now(timezone.utc)
    r5 = _iso(now + timedelta(hours=3))

    # Task hits quota_exhausted at t_now -> sets last_known_exhausted=1 and exhausted_at=t_now
    db.apply_task_routing_outcome(
        bucket_key=bkey,
        failure_class="quota_exhausted",
        exhausted_window_seconds=quota.WINDOW_5H_SECONDS,
        bus_dir=bus,
    )

    # Stale healthy observation from BEFORE exhaustion (t_now - 60s) MUST NOT clear last_known_exhausted!
    t_before = _iso(now - timedelta(seconds=60))
    db.upsert_quota_snapshots(
        {bkey: {quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 80.0, r5, t_before, "known", "codex_session_jsonl")}},
        bus_dir=bus,
        now_iso=_iso(now),
    )
    snaps1, _r1, _c1, _i1 = db.get_routing_state(bus_dir=bus)
    assert snaps1[bkey].last_known_exhausted is True

    # Fresh healthy observation strictly AFTER exhaustion (t_now + 60s) DOES clear last_known_exhausted!
    t_after = _iso(now + timedelta(seconds=60))
    db.upsert_quota_snapshots(
        {bkey: {quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 80.0, r5, t_after, "known", "codex_session_jsonl")}},
        bus_dir=bus,
        now_iso=t_after,
    )
    snaps2, _r2, _c2, _i2 = db.get_routing_state(bus_dir=bus)
    assert snaps2[bkey].last_known_exhausted is False


def test_r3_p1_04_codex_runner_excludes_runner_writable_home_and_quarantines_future_db_rows(tmp_path: Path) -> None:
    codex_src = tmp_path / "src_codex"
    codex_home = tmp_path / "writable_codex_home"
    (codex_src / "sessions").mkdir(parents=True)
    (codex_home / "sessions").mkdir(parents=True)
    runner = CodexRunner(codex_source_dir=codex_src, codex_home_root=codex_home)
    roots = runner.telemetry_sessions_roots()
    assert (codex_src / "sessions") in roots
    assert (codex_home / "sessions") not in roots

    # Pre-existing future-dated DB row is quarantined to state='unknown' on read!
    import sqlite3

    bus = tmp_path / "bus"
    db.init_db(bus)
    future_obs = _iso(datetime.now(timezone.utc) + timedelta(days=2))
    r5 = _iso(datetime.now(timezone.utc) + timedelta(hours=3))
    with sqlite3.connect(str(bus / "bus.db")) as conn:
        conn.execute(
            """
            INSERT INTO quota_snapshots (
                provider, account_scope, limit_id, window_seconds,
                remaining_pct, reset_at, observed_at, state, source,
                observation_version, last_known_exhausted, updated_at
            ) VALUES ('codex', 'default', 'codex', ?, 99.0, ?, ?, 'known', 'codex_session_jsonl', 1, 0, ?);
            """,
            (quota.WINDOW_5H_SECONDS, r5, future_obs, future_obs),
        )
        conn.commit()
    snaps, _r, _c, _i = db.get_routing_state(bus_dir=bus)
    win = snaps[("codex", "default", "codex")].windows[quota.WINDOW_5H_SECONDS]
    assert win.state == "unknown"
    assert win.remaining_pct is None


def test_r3_p1_05_and_r3_p2_01_03_reset_due_cleared_only_on_success_and_retry_after_single_line(tmp_path: Path) -> None:
    # R3-P2-01: Retry-After regex must NOT cross newlines
    assert quota.parse_retry_after_seconds("Retry-After: 45\nseconds remaining") == pytest.approx(45.0)
    assert quota.parse_retry_after_seconds("Retry-After: 10\nhours") == pytest.approx(10.0)

    # R3-P1-05: Failed probe must NOT pop _provider_reset_due_mono; successful probe after due_mono DOES pop it
    bus = tmp_path / "bus"
    db.init_db(bus)

    class _FlakyAgy:
        name = "agy"
        pool_type = "agent"

        def __init__(self) -> None:
            self.fail = True

        def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
            del timeout
            if self.fail:
                raise RuntimeError("transient cli timeout")
            far_reset = _iso(datetime.now(timezone.utc) + timedelta(hours=4))
            return RunnerCapabilities(
                name="agy",
                available=True,
                usage=[{"group": "Gemini", "metric": "5h Quota", "remaining": "80%", "reset_at": far_reset}],
            )

    from gcmcp.runners import RunnerRegistry

    flaky = _FlakyAgy()
    reg = RunnerRegistry()
    reg.register(flaky)  # type: ignore[arg-type]
    w = worker.GCmcpWorker(worker_config=cfg_mod.WorkerConfig(bus_dir=bus), registry=reg)
    due = time.monotonic() - 1.0
    w._provider_reset_due_mono["agy"] = due

    w._probe_single_runner(flaky)  # type: ignore[arg-type]
    assert "agy" in w._provider_reset_due_mono  # kept after failure!

    flaky.fail = False
    w._probe_single_runner(flaky)  # type: ignore[arg-type]
    assert "agy" not in w._provider_reset_due_mono  # cleared after success!

    # R3-P2-03: Prestart gate fails closed if routing_decision bucket mismatches quota_reservations
    proj = tmp_path / "proj_mismatch"
    proj.mkdir()
    (proj / ".git").mkdir()
    now = datetime.now(timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))
    cfg = routing.default_routing_config(enabled=True)
    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            }
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )
    row, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="mismatch check",
        cwd=str(proj),
        mode="full",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="r3-p2-03",
        write_policy="host",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=_sample_caps(),
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert row is not None
    claimed = db.claim_next_task(bus_dir=bus)
    assert claimed is not None
    claimed["routing_decision"] = dict(claimed["routing_decision"], bucket_key=["agy", "default", "gemini"])

    class _NoopCodex:
        name = "codex"
        pool_type = "agent"

        def validate_task(self, task: Any, policy: Any) -> None:
            del task, policy

    reg2 = RunnerRegistry()
    reg2.register(_NoopCodex())  # type: ignore[arg-type]
    w2 = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus),
        isolation_config=worker.isolation.IsolationConfig(
            allowed_project_roots=(str(proj),),
            host_allowed_roots=(str(proj),),
            allow_host_policy=True,
            max_policy="host",
        ),
        registry=reg2,
    )
    w2._routing_config = cfg
    w2.execute_task(claimed)
    final = db.get_task(row["id"], bus_dir=bus)
    assert final is not None
    assert final["status"] == "failed"
    assert final["failure_class"] == "prestart_gate_blocked"
    assert "routing_bucket_mismatch" in str(final.get("summary") or "")


# ---------------------------------------------------------------------------
# 9. Adversarial Review Round 4 Regression Tests (R4-P1-01 .. R4-P2-03)
# ---------------------------------------------------------------------------


def test_r4_p1_01_ok_task_auth_recovery_preserves_layered_timed_cooldown(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    bkey = ("codex", "default", "codex")
    now = datetime.now(timezone.utc)

    # 1. Record 2-hour rate_limited cooldown, then layer auth_error on top
    db.apply_task_routing_outcome(
        bucket_key=bkey,
        failure_class="rate_limited",
        retry_after_seconds=7200.0,
        bus_dir=bus,
    )
    db.apply_task_routing_outcome(
        bucket_key=bkey,
        failure_class="auth_error",
        bus_dir=bus,
    )
    _s, _r, cds1, _i = db.get_routing_state(bus_dir=bus)
    assert cds1[bkey].reason == "auth_error"

    # 2. A successful task started AFTER auth_error clears auth_error ONLY and restores rate_limited!
    db.apply_task_routing_outcome(
        bucket_key=bkey,
        failure_class="ok",
        task_started_at=_iso(now + timedelta(seconds=30)),
        bus_dir=bus,
    )
    _s, _r, cds2, _i = db.get_routing_state(bus_dir=bus)
    assert bkey in cds2
    assert cds2[bkey].reason == "rate_limited"
    until_dt = quota.parse_utc_iso(cds2[bkey].until_at)
    assert until_dt is not None
    assert (until_dt - now).total_seconds() >= 7000.0

    # 3. A second explicit successful task MUST NOT erase the still-unexpired timed cooldown (R5-P1-01)
    db.apply_task_routing_outcome(
        bucket_key=bkey,
        failure_class="ok",
        task_started_at=_iso(now + timedelta(seconds=60)),
        bus_dir=bus,
    )
    _s2, _r2, cds2, _i2 = db.get_routing_state(bus_dir=bus)
    assert bkey in cds2
    assert cds2[bkey].reason == "rate_limited"

    # Routing remains blocked by the restored rate_limited cooldown
    cfg = routing.default_routing_config(enabled=True)
    ev = routing.evaluate_route(
        now=now + timedelta(seconds=35),
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(agy_ok=False),
        snapshots={},
        reservations=[],
        cooldowns=cds2,
        inflight_by_bucket={},
        worker_alive=True,
    )
    assert ev.selected is None
    assert any("cooldown:rate_limited" in r for r in ev.candidates[0].reasons)


def test_r4_p1_02_preserved_exhausted_sentinel_cannot_bypass_via_tier2_or_prestart_gate(tmp_path: Path) -> None:
    import sqlite3

    bus = tmp_path / "bus"
    db.init_db(bus)
    bkey = ("codex", "default", "codex")
    t_now = datetime.now(timezone.utc)
    r5 = _iso(t_now + timedelta(hours=3))
    rw = _iso(t_now + timedelta(days=3))

    # T-90s healthy dual-window snapshot
    t_m90 = _iso(t_now - timedelta(seconds=90))
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 85.0, r5, t_m90, "known", "codex_session_jsonl"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, t_m90, "known", "codex_session_jsonl"),
            }
        },
        bus_dir=bus,
        now_iso=t_m90,
    )

    # T: runner reports quota_exhausted
    db.apply_task_routing_outcome(
        bucket_key=bkey,
        failure_class="quota_exhausted",
        exhausted_window_seconds=quota.WINDOW_5H_SECONDS,
        bus_dir=bus,
    )

    # T+1s: delayed T-5s healthy observation arrives -> must NOT overwrite exhausted row or allow Tier 2!
    t_m5 = _iso(t_now - timedelta(seconds=5))
    r5_later = _iso(t_now + timedelta(hours=4))
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 80.0, r5_later, t_m5, "known", "codex_session_jsonl"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 88.0, rw, t_m5, "known", "codex_session_jsonl"),
            }
        },
        bus_dir=bus,
        now_iso=_iso(t_now + timedelta(seconds=1)),
    )

    # Evaluate after cooldown expiry -> MUST be excluded (NOT Tier 2!) and prestart gate MUST block
    snaps, res, _cds, inf = db.get_routing_state(bus_dir=bus)
    assert snaps[bkey].last_known_exhausted is True
    cfg = routing.default_routing_config(enabled=True)
    eval_time = t_now + timedelta(seconds=40)
    ev = routing.evaluate_route(
        now=eval_time,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(agy_ok=False),
        snapshots=snaps,
        reservations=res,
        cooldowns={},
        inflight_by_bucket=inf,
        worker_alive=True,
    )
    assert ev.selected is None
    assert any("previously_exhausted_unknown" in r for r in ev.candidates[0].reasons)

    ok_gate, gate_reason = routing.check_prestart_hard_gate(
        now=eval_time,
        runner="codex",
        model="gpt-6.3-astra",
        profile_config=cfg.profiles["code_review"],
        snapshots=snaps,
        cooldowns={},
        draining=False,
        routing_config=cfg,
        profile_name="code_review",
        effort="medium",
    )
    assert ok_gate is False
    assert gate_reason == "previously_exhausted_unknown"

    # Verify init_db backfills exhausted_at on legacy rows where last_known_exhausted=1 and exhausted_at IS NULL
    with sqlite3.connect(str(bus / "bus.db")) as conn:
        conn.execute("UPDATE quota_snapshots SET exhausted_at = NULL WHERE last_known_exhausted = 1;")
        conn.commit()
    db.init_db(bus)
    with sqlite3.connect(str(bus / "bus.db")) as conn:
        null_cnt = conn.execute(
            "SELECT COUNT(*) FROM quota_snapshots WHERE last_known_exhausted = 1 AND exhausted_at IS NULL;"
        ).fetchone()[0]
    assert null_cnt == 0


def test_r4_p1_03_quarantined_future_telemetry_stays_quarantined_past_clock_catchup(tmp_path: Path) -> None:
    import sqlite3

    bus = tmp_path / "bus"
    db.init_db(bus)
    bkey = ("codex", "default", "codex")
    t0 = datetime.now(timezone.utc)
    spoofed_obs = _iso(t0 + timedelta(seconds=3600))
    upd_t0 = _iso(t0)
    r5 = _iso(t0 + timedelta(hours=5))
    rw = _iso(t0 + timedelta(days=5))

    with sqlite3.connect(str(bus / "bus.db")) as conn:
        for wsec, rts in ((quota.WINDOW_5H_SECONDS, r5), (quota.WINDOW_WEEK_SECONDS, rw)):
            conn.execute(
                """
                INSERT INTO quota_snapshots (
                    provider, account_scope, limit_id, window_seconds,
                    remaining_pct, reset_at, observed_at, state, source,
                    observation_version, last_known_exhausted, updated_at
                ) VALUES ('codex', 'default', 'codex', ?, 99.0, ?, ?, 'known', 'codex_session_jsonl', 1, 0, ?);
                """,
                (wsec, rts, spoofed_obs, upd_t0),
            )
        conn.commit()

    # Even BEFORE init_db runs again, reading at T+3541s (when wall clock caught up to spoofed_obs - 59s)
    # MUST still quarantine because observed_at > updated_at + 60s, and aggregate observed_at != spoofed_obs!
    with db._db_conn(bus) as conn:
        snaps_catchup, _r, _c, _i = db._load_routing_state_conn(conn, now_dt=t0 + timedelta(seconds=3541))
    snap = snaps_catchup[bkey]
    assert snap.observed_at != spoofed_obs
    assert snap.windows[quota.WINDOW_5H_SECONDS].state == "unknown"
    assert snap.windows[quota.WINDOW_5H_SECONDS].remaining_pct is None
    assert snap.windows[quota.WINDOW_WEEK_SECONDS].state == "unknown"

    # init_db persists quarantine permanently in SQLite
    db.init_db(bus)
    with sqlite3.connect(str(bus / "bus.db")) as conn:
        rows = conn.execute("SELECT state, source, remaining_pct FROM quota_snapshots;").fetchall()
    assert len(rows) == 2
    assert all(r == ("unknown", "quarantined_future_telemetry", None) for r in rows)

    # A legitimate new observation cleanly replaces the quarantined row
    t_real = _iso(t0 + timedelta(seconds=10))
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 72.0, r5, t_real, "known", "codex_session_jsonl"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 80.0, rw, t_real, "known", "codex_session_jsonl"),
            }
        },
        bus_dir=bus,
        now_iso=t_real,
    )
    snaps_clean, _r2, _c2, _i2 = db.get_routing_state(bus_dir=bus)
    assert snaps_clean[bkey].windows[quota.WINDOW_5H_SECONDS].state == "known"
    assert snaps_clean[bkey].windows[quota.WINDOW_5H_SECONDS].remaining_pct == pytest.approx(72.0)


def test_r4_p1_04_and_p2_03_cancel_during_final_prestart_recheck_and_missing_reservation(tmp_path: Path) -> None:
    import sqlite3
    import threading
    from gcmcp.runners import RunnerRegistry
    from gcmcp.runners.base import BuiltCommand, FailureClassification, RunnerPreparationPlan

    bus = tmp_path / "bus"
    db.init_db(bus)
    proj = tmp_path / "proj_r4"
    proj.mkdir()
    (proj / ".git").mkdir()
    now = datetime.now(timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))
    cfg = routing.default_routing_config(enabled=True)
    db.upsert_quota_snapshots(
        {
            ("codex", "default", "codex"): {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 90.0, r5, _iso(now), "known", "test"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 90.0, rw, _iso(now), "known", "test"),
            }
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )

    marker = tmp_path / "r4_cancel_should_not_exist.txt"

    class _DummyParser:
        def feed_line(self, line: str, *, stream: str) -> Any:
            del line, stream
            return None

        def finalize(self, *, exit_code: int | None, aux_files: Any, prefer_error: bool) -> ParsedRunResult:
            del exit_code, aux_files, prefer_error
            return ParsedRunResult(summary="(no output)")

    class _SimpleCodex:
        name = "codex"
        pool_type = "agent"

        def validate_task(self, task: Any, policy: Any) -> None:
            del task, policy

        def plan_preparation(self, task: Any, policy: Any, task_tmp_dir: Path, base_env: dict[str, str]) -> RunnerPreparationPlan:
            del task, policy, task_tmp_dir
            return RunnerPreparationPlan(child_env=dict(base_env))

        def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
            del plan

        def build_command(self, task: Any, policy: Any, task_tmp_dir: Path, plan: RunnerPreparationPlan) -> BuiltCommand:
            del task, policy, task_tmp_dir, plan
            return BuiltCommand(argv=["/bin/sh", "-c", f"echo ran > {marker}"])

        def create_stream_parser(self) -> _DummyParser:
            return _DummyParser()

        def classify_failure(self, *, exit_code: int | None, parsed: ParsedRunResult, stderr_tail: str) -> FailureClassification:
            del exit_code, parsed, stderr_tail
            return FailureClassification(failure_class="runtime_error")

    # Case A (R4-P1-04): Cancellation arrives while suspended inside final get_prestart_gate_snapshot
    row, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="cancel race",
        cwd=str(proj),
        mode="full",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="r4-p1-04",
        write_policy="host",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=_sample_caps(),
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert row is not None
    claimed = db.claim_next_task(bus_dir=bus)
    assert claimed is not None

    reg = RunnerRegistry()
    reg.register(_SimpleCodex())  # type: ignore[arg-type]
    w = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus),
        isolation_config=worker.isolation.IsolationConfig(
            allowed_project_roots=(str(proj),),
            host_allowed_roots=(str(proj),),
            allow_host_policy=True,
            max_policy="host",
        ),
        registry=reg,
    )
    w._routing_config = cfg

    orig_snapshot = db.get_prestart_gate_snapshot
    call_count = 0
    entered_second = threading.Event()
    resume_second = threading.Event()

    def _hooked_snapshot(task_id: str, **kwargs: Any) -> Any:
        nonlocal call_count
        call_count += 1
        res = orig_snapshot(task_id, **kwargs)
        if call_count == 2:
            entered_second.set()
            resume_second.wait(timeout=5.0)
        return res

    with patch.object(db, "get_prestart_gate_snapshot", side_effect=_hooked_snapshot):
        th = threading.Thread(target=w.execute_task, args=(claimed,))
        th.start()
        assert entered_second.wait(timeout=5.0)
        # Trigger DB-only cancellation while suspended in final prestart recheck (without manual event propagation, R5-P1-02)!
        db.cancel_task(row["id"], bus_dir=bus)
        resume_second.set()
        th.join(timeout=5.0)

    final = db.get_task(row["id"], bus_dir=bus)
    assert final is not None
    assert final["status"] == "cancelled"
    assert not marker.exists()
    _s, res_after, _c, _i = db.get_routing_state(bus_dir=bus)
    assert res_after == []

    # Case B (R4-P2-03): Auto-routed task with missing reservation fails closed
    row2, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="missing reservation",
        cwd=str(proj),
        mode="full",
        approval_mode="default",
        group_id=None,
        parent_task_id=None,
        client_request_id="r4-p2-03",
        write_policy="host",
        timeout_seconds=None,
        routing_config=cfg,
        capabilities=_sample_caps(),
        worker_alive=True,
        now=now,
        bus_dir=bus,
    )
    assert row2 is not None
    claimed2 = db.claim_next_task(bus_dir=bus)
    assert claimed2 is not None
    with sqlite3.connect(str(bus / "bus.db")) as conn:
        conn.execute("DELETE FROM quota_reservations WHERE task_id = ?;", (row2["id"],))
        conn.commit()
    w.execute_task(claimed2)
    final2 = db.get_task(row2["id"], bus_dir=bus)
    assert final2 is not None
    assert final2["status"] == "failed"
    assert final2["failure_class"] == "prestart_gate_blocked"
    assert "missing_active_reservation" in str(final2.get("summary") or "")


def test_r4_p2_02_first_probe_error_backoff_respects_min_interval(tmp_path: Path) -> None:
    from gcmcp.runners import RunnerRegistry

    bus = tmp_path / "bus"
    db.init_db(bus)

    class _AlwaysFailAgy:
        name = "agy"
        pool_type = "agent"

        def probe_capabilities(self, timeout: float = 10.0) -> RunnerCapabilities:
            del timeout
            raise RuntimeError("probe failed")

    reg = RunnerRegistry()
    reg.register(_AlwaysFailAgy())  # type: ignore[arg-type]
    w = worker.GCmcpWorker(
        worker_config=cfg_mod.WorkerConfig(bus_dir=bus, capabilities_interval=300.0),
        registry=reg,
    )
    assert w._probe_single_runner(_AlwaysFailAgy()) is False  # type: ignore[arg-type]
    wait_s = w._compute_next_probe_wait_seconds()
    assert wait_s >= worker.QUOTA_PROBE_MIN_INTERVAL_SECONDS - 1.0


def test_r5_p2_01_custom_profile_lower_floor_admitted_over_default_floor(tmp_path: Path) -> None:
    bus = tmp_path / "bus"
    db.init_db(bus)
    bkey = ("codex", "default", "codex")
    now = datetime.now(timezone.utc)
    r5 = _iso(now + timedelta(hours=3))
    rw = _iso(now + timedelta(days=3))

    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 4.0, r5, _iso(now), "known", "codex_session_jsonl"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 80.0, rw, _iso(now), "known", "codex_session_jsonl"),
            }
        },
        bus_dir=bus,
        now_iso=_iso(now),
    )
    snaps, res, cds, inf = db.get_routing_state(bus_dir=bus)
    custom_profile = routing.ProfileConfig(
        name="code_review",
        candidates=(routing.DEFAULT_CODE_REVIEW_PROFILE.candidates[0],),
        floor_5h=1.0,
        cost_5h=2.0,
    )
    cfg = routing.RoutingConfig(enabled=True, profiles={"code_review": custom_profile})
    ev = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(agy_ok=False),
        snapshots=snaps,
        reservations=res,
        cooldowns=cds,
        inflight_by_bucket=inf,
        worker_alive=True,
    )
    assert ev.selected is not None
    assert ev.selected.tier == 2
    assert ev.selected.candidate.model == "gpt-6.3-astra"

    # R6-P1-01: Runner confirms 5h exhaustion at T, then a delayed T-5s 4% observation arrives.
    # Both admission and pre-start gate MUST reject until a causally newer observation (> T) arrives!
    db.apply_task_routing_outcome(
        bucket_key=bkey,
        failure_class="quota_exhausted",
        exhausted_window_seconds=quota.WINDOW_5H_SECONDS,
        bus_dir=bus,
    )
    t_delayed = _iso(now - timedelta(seconds=5))
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 4.0, r5, t_delayed, "known", "codex_session_jsonl"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 80.0, rw, t_delayed, "known", "codex_session_jsonl"),
            }
        },
        bus_dir=bus,
        now_iso=_iso(now + timedelta(seconds=5)),
    )
    snaps_stale, res_stale, _cds_stale, inf_stale = db.get_routing_state(bus_dir=bus)
    assert snaps_stale[bkey].windows[quota.WINDOW_5H_SECONDS].state == "unknown"
    assert snaps_stale[bkey].windows[quota.WINDOW_5H_SECONDS].remaining_pct is None
    ev_stale = routing.evaluate_route(
        now=now + timedelta(seconds=310),
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(agy_ok=False),
        snapshots=snaps_stale,
        reservations=res_stale,
        cooldowns={},
        inflight_by_bucket=inf_stale,
        worker_alive=True,
    )
    assert ev_stale.selected is None
    gate_stale, _reason_stale = routing.check_prestart_hard_gate(
        now=now + timedelta(seconds=310),
        runner="codex",
        model="gpt-6.3-astra",
        profile_config=custom_profile,
        snapshots=snaps_stale,
        cooldowns={},
        draining=False,
        routing_config=cfg,
        profile_name="code_review",
        effort="medium",
    )
    assert gate_stale is False

    # Causally newer observation (> T) legitimately restores 4% for the custom lower-floor profile
    t_newer = _iso(datetime.now(timezone.utc) + timedelta(seconds=30))
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 4.0, r5, t_newer, "known", "codex_session_jsonl"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 80.0, rw, t_newer, "known", "codex_session_jsonl"),
            }
        },
        bus_dir=bus,
        now_iso=t_newer,
    )
    snaps_new, res_new, _cds_new, inf_new = db.get_routing_state(bus_dir=bus)
    ev_new = routing.evaluate_route(
        now=now + timedelta(seconds=310),
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_sample_caps(agy_ok=False),
        snapshots=snaps_new,
        reservations=res_new,
        cooldowns={},
        inflight_by_bucket=inf_new,
        worker_alive=True,
    )
    assert ev_new.selected is not None and ev_new.selected.tier == 2


def test_r6_p1_02_shutdown_or_cancel_during_final_db_read_blocks_launch_gate(tmp_path: Path) -> None:
    import threading
    from gcmcp.runners import RunnerRegistry
    from gcmcp.runners.base import BuiltCommand, FailureClassification, RunnerPreparationPlan

    bus = tmp_path / "bus"
    db.init_db(bus)
    proj = tmp_path / "proj_r6"
    proj.mkdir()
    (proj / ".git").mkdir()

    class _DummyParser:
        def feed_line(self, line: str, *, stream: str) -> Any:
            del line, stream
            return None

        def finalize(self, *, exit_code: int | None, aux_files: Any, prefer_error: bool) -> ParsedRunResult:
            del exit_code, aux_files, prefer_error
            return ParsedRunResult(summary="(no output)")

    for trigger_mode in ("shutdown", "cancel_evt"):
        marker = tmp_path / f"r6_should_not_run_{trigger_mode}.txt"

        class _GateRunner:
            name = "codex"
            pool_type = "agent"

            def validate_task(self, task: Any, policy: Any) -> None:
                del task, policy

            def plan_preparation(self, task: Any, policy: Any, task_tmp_dir: Path, base_env: dict[str, str]) -> RunnerPreparationPlan:
                del task, policy, task_tmp_dir
                return RunnerPreparationPlan(child_env=dict(base_env))

            def prepare_runtime_state(self, plan: RunnerPreparationPlan) -> None:
                del plan

            def build_command(self, task: Any, policy: Any, task_tmp_dir: Path, plan: RunnerPreparationPlan) -> BuiltCommand:
                del task, policy, task_tmp_dir, plan
                return BuiltCommand(argv=["/bin/sh", "-c", f"echo ran > {marker}"])

            def create_stream_parser(self) -> _DummyParser:
                return _DummyParser()

            def classify_failure(self, *, exit_code: int | None, parsed: ParsedRunResult, stderr_tail: str) -> FailureClassification:
                del exit_code, parsed, stderr_tail
                return FailureClassification(failure_class="runtime_error")

        row, _dedup = db.enqueue_task(
            runner="codex",
            prompt=f"r6 gate {trigger_mode}",
            cwd=str(proj),
            mode="full",
            write_policy="host",
            bus_dir=bus,
        )
        claimed = db.claim_next_task(bus_dir=bus)
        assert claimed is not None

        reg = RunnerRegistry()
        reg.register(_GateRunner())  # type: ignore[arg-type]
        w = worker.GCmcpWorker(
            worker_config=cfg_mod.WorkerConfig(bus_dir=bus),
            isolation_config=worker.isolation.IsolationConfig(
                allowed_project_roots=(str(proj),),
                host_allowed_roots=(str(proj),),
                allow_host_policy=True,
                max_policy="host",
            ),
            registry=reg,
        )

        orig_cancel_check = db.is_cancel_requested
        call_count = 0
        entered_final = threading.Event()
        resume_final = threading.Event()

        def _hooked_cancel_check(task_id: str, **kwargs: Any) -> bool:
            nonlocal call_count
            call_count += 1
            res = orig_cancel_check(task_id, **kwargs)
            if call_count == 2:
                entered_final.set()
                resume_final.wait(timeout=5.0)
            return res

        with patch.object(db, "is_cancel_requested", side_effect=_hooked_cancel_check):
            th = threading.Thread(target=w.execute_task, args=(claimed,))
            th.start()
            assert entered_final.wait(timeout=5.0)
            if trigger_mode == "shutdown":
                w._shutdown.set()
            else:
                with w._lock:
                    w._active_cancel_events[row["id"]].set()
            resume_final.set()
            th.join(timeout=5.0)

        assert not marker.exists(), f"Launch gate leaked under {trigger_mode}"
        final = db.get_task(row["id"], bus_dir=bus)
        assert final is not None
        assert final["status"] == "cancelled"


def test_r5_p2_03_quarantined_future_exhausted_row_recovers_on_genuine_observation(tmp_path: Path) -> None:
    import sqlite3

    bus = tmp_path / "bus"
    db.init_db(bus)
    bkey = ("codex", "default", "codex")
    t0 = datetime.now(timezone.utc)
    future_ts = _iso(t0 + timedelta(hours=2))
    upd_t0 = _iso(t0)
    r5 = _iso(t0 + timedelta(hours=5))
    rw = _iso(t0 + timedelta(days=5))

    with sqlite3.connect(str(bus / "bus.db")) as conn:
        conn.execute(
            """
            INSERT INTO quota_snapshots (
                provider, account_scope, limit_id, window_seconds,
                remaining_pct, reset_at, observed_at, state, source,
                observation_version, last_known_exhausted, exhausted_at, updated_at
            ) VALUES ('codex', 'default', 'codex', ?, 0.0, ?, ?, 'known', 'codex_session_jsonl', 1, 1, ?, ?);
            """,
            (quota.WINDOW_5H_SECONDS, r5, future_ts, future_ts, upd_t0),
        )
        conn.commit()

    db.init_db(bus)
    t_real = _iso(t0 + timedelta(seconds=10))
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(quota.WINDOW_5H_SECONDS, 75.0, r5, t_real, "known", "codex_session_jsonl"),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(quota.WINDOW_WEEK_SECONDS, 85.0, rw, t_real, "known", "codex_session_jsonl"),
            }
        },
        bus_dir=bus,
        now_iso=t_real,
    )
    snaps, _r, _c, _i = db.get_routing_state(bus_dir=bus)
    assert snaps[bkey].last_known_exhausted is False
    assert snaps[bkey].windows[quota.WINDOW_5H_SECONDS].remaining_pct == pytest.approx(75.0)
