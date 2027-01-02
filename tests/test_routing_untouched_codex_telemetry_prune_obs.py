"""Unit tests for P1 (untouched 100% freshness), P2 (opt-in Codex bucket telemetry), and P3 (prune/WAL/doctor observability)."""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
from typing import Any

import pytest

from gcmcp import cli, config, db, isolation, quota, routing, worker
from gcmcp.runners.codex import CodexRunner


def _make_caps() -> dict[str, Any]:
    return {
        "draining": False,
        "runners": {
            "codex": {
                "available": True,
                "models": [{"id": "gpt-6.3-astra", "efforts": ["low", "medium", "high"]}],
            },
            "agy": {
                "available": True,
                "models": [
                    {"id": "gemini-4-neon-xhigh"},
                    {"id": "claude-opus-5-5-high"},
                ],
            },
        },
    }


def _make_snapshot(
    provider: str,
    limit_id: str,
    *,
    rem_5h: float | None,
    reset_5h: str | None,
    rem_week: float | None,
    reset_week: str | None,
    observed_at: str,
    state_5h: quota.QuotaState = "known",
    state_week: quota.QuotaState = "known",
    source: str = "agy_cli",
    last_known_exhausted: bool = False,
) -> quota.BucketQuotaSnapshot:
    bucket = quota.QuotaBucket(provider=provider, account_scope="default", limit_id=limit_id)
    return quota.BucketQuotaSnapshot(
        bucket=bucket,
        windows={
            quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                window_seconds=quota.WINDOW_5H_SECONDS,
                remaining_pct=rem_5h,
                reset_at=reset_5h,
                observed_at=observed_at,
                state=state_5h,
                source=source,
            ),
            quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(
                window_seconds=quota.WINDOW_WEEK_SECONDS,
                remaining_pct=rem_week,
                reset_at=reset_week,
                observed_at=observed_at,
                state=state_week,
                source=source,
            ),
        },
        observed_at=observed_at,
        source=source,
        last_known_exhausted=last_known_exhausted,
    )


def _write_codex_rate_limit_jsonl(
    path: Path,
    *,
    timestamp: str,
    used_5h: float,
    reset_5h: int,
    used_week: float,
    reset_week: int,
    limit_id: str = "codex",
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "timestamp": timestamp,
        "type": "event_msg",
        "payload": {
            "type": "token_count",
            "rate_limits": {
                "limit_id": limit_id,
                "primary": {"window_minutes": 300, "used_percent": used_5h, "resets_at": reset_5h},
                "secondary": {"window_minutes": 10080, "used_percent": used_week, "resets_at": reset_week},
            },
        },
    }
    path.write_text(json.dumps(record) + "\n", encoding="utf-8")


# =====================================================================
# P1: Untouched 100% full-quota window freshness & malformed reset_at
# =====================================================================


def test_p1_untouched_100_without_reset_at_enters_tier2_within_15m_and_scores_below_near_reset_99() -> None:
    now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    obs_fresh = quota.format_utc_iso(now - timedelta(seconds=600))  # 10 min ago <= 900s
    obs_exact_boundary = quota.format_utc_iso(now - timedelta(seconds=routing.DEFAULT_UNTOUCHED_SNAPSHOT_MAX_AGE_SECONDS))

    snap_untouched = _make_snapshot(
        "agy",
        "gemini",
        rem_5h=100.0,
        reset_5h=None,
        rem_week=100.0,
        reset_week=None,
        observed_at=obs_fresh,
    )
    # 99% bucket approaching reset soon (30m on 5h, 12h on week) -> much lower t_val -> higher score
    snap_near_reset = _make_snapshot(
        "agy",
        "claude_gpt",
        rem_5h=99.0,
        reset_5h=quota.format_utc_iso(now + timedelta(minutes=30)),
        rem_week=99.0,
        reset_week=quota.format_utc_iso(now + timedelta(hours=12)),
        observed_at=obs_fresh,
    )

    cfg = routing.default_routing_config()
    ev = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_make_caps(),
        snapshots={
            ("agy", "default", "gemini"): snap_untouched,
            ("agy", "default", "claude_gpt"): snap_near_reset,
        },
        reservations=[],
        cooldowns={},
    )
    by_bucket = {c.candidate.bucket.key: c for c in ev.candidates}
    gem = by_bucket[("agy", "default", "gemini")]
    claude = by_bucket[("agy", "default", "claude_gpt")]

    assert gem.tier == 2
    assert gem.refresh_required is False
    assert gem.score is not None
    assert claude.tier == 2
    assert claude.score is not None
    assert gem.score < claude.score
    assert ev.selected is not None
    assert ev.selected.candidate.bucket.key == ("agy", "default", "claude_gpt")

    # Exact 900s boundary is still fresh (Tier 2).
    snap_boundary = _make_snapshot(
        "agy",
        "gemini",
        rem_5h=100.0,
        reset_5h=None,
        rem_week=100.0,
        reset_week=None,
        observed_at=obs_exact_boundary,
    )
    ev_boundary = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=cfg,
        capabilities=_make_caps(),
        snapshots={("agy", "default", "gemini"): snap_boundary},
        reservations=[],
        cooldowns={},
    )
    gem_b = {c.candidate.bucket.key: c for c in ev_boundary.candidates}[("agy", "default", "gemini")]
    assert gem_b.tier == 2
    assert gem_b.refresh_required is False


@pytest.mark.parametrize(
    "rem_5h,rem_week,obs_offset_s,raw_obs",
    [
        (100.0, 100.0, -901, None),  # > 15m stale
        (100.0, 100.0, 61, None),    # > +60s future skew
        (100.0, 100.0, None, ""),    # missing observed_at
        (99.0, 100.0, -60, None),    # < 100% with reset_at=None
        (100.0, 80.0, -60, None),    # week < 100% with reset_at=None
    ],
)
def test_p1_stale_future_missing_obs_or_lt100_without_reset_falls_back_to_tier1(
    rem_5h: float,
    rem_week: float,
    obs_offset_s: int | None,
    raw_obs: str | None,
) -> None:
    now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    obs = raw_obs if raw_obs is not None else quota.format_utc_iso(now + timedelta(seconds=obs_offset_s or 0))
    snap = _make_snapshot(
        "agy",
        "gemini",
        rem_5h=rem_5h,
        reset_5h=None,
        rem_week=rem_week,
        reset_week=None,
        observed_at=obs,
    )
    ev = routing.evaluate_route(
        now=now,
        task_profile="code_review",
        routing_config=routing.default_routing_config(),
        capabilities=_make_caps(),
        snapshots={("agy", "default", "gemini"): snap},
        reservations=[],
        cooldowns={},
    )
    gem = {c.candidate.bucket.key: c for c in ev.candidates}[("agy", "default", "gemini")]
    assert gem.tier == 1
    assert gem.refresh_required is True


def test_p1_parse_agy_usage_malformed_reset_at_100_degrades_to_unknown_but_lt100_stays_known() -> None:
    obs = "2027-01-01T12:00:00Z"
    rows = [
        {"group": "Gemini Models", "metric": "Five hour", "remaining": "100%", "reset_at": "invalid-ts"},
        {"group": "Gemini Models", "metric": "Weekly", "remaining": "100%", "reset_at": None},
        {"group": "Claude and GPT Models", "metric": "Five hour", "remaining": "0%", "reset_at": "invalid-ts"},
        {"group": "Claude and GPT Models", "metric": "Weekly", "remaining": "42%", "reset_at": "invalid-ts"},
    ]
    parsed = quota.parse_agy_usage_to_windows(rows, observed_at=obs)

    gem_5h = parsed[("agy", "default", "gemini")][quota.WINDOW_5H_SECONDS]
    assert gem_5h.state == "unknown"
    assert gem_5h.remaining_pct is None
    assert gem_5h.reset_at is None

    gem_week = parsed[("agy", "default", "gemini")][quota.WINDOW_WEEK_SECONDS]
    assert gem_week.state == "known"
    assert gem_week.remaining_pct == 100.0
    assert gem_week.reset_at is None

    cg_5h = parsed[("agy", "default", "claude_gpt")][quota.WINDOW_5H_SECONDS]
    assert cg_5h.state == "known"
    assert cg_5h.remaining_pct == 0.0
    assert cg_5h.reset_at is None

    cg_week = parsed[("agy", "default", "claude_gpt")][quota.WINDOW_WEEK_SECONDS]
    assert cg_week.state == "known"
    assert cg_week.remaining_pct == 42.0
    assert cg_week.reset_at is None


def test_p1_prestart_hard_gate_consistent_with_untouched_100_freshness() -> None:
    now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    cfg = routing.default_routing_config()
    profile = cfg.profiles["code_review"]

    # Fresh untouched 100% passes even if last_known_exhausted was True.
    snap_fresh = _make_snapshot(
        "agy",
        "gemini",
        rem_5h=100.0,
        reset_5h=None,
        rem_week=100.0,
        reset_week=None,
        observed_at=quota.format_utc_iso(now - timedelta(seconds=120)),
        last_known_exhausted=True,
    )
    ok, reason = routing.check_prestart_hard_gate(
        now=now,
        runner="agy",
        model="gemini-4-neon-xhigh",
        profile_config=profile,
        snapshots={("agy", "default", "gemini"): snap_fresh},
        cooldowns={},
        routing_config=cfg,
        profile_name="code_review",
    )
    assert (ok, reason) == (True, None)

    # Stale untouched 100% (> 900s) is rejected when last_known_exhausted=True.
    snap_stale = _make_snapshot(
        "agy",
        "gemini",
        rem_5h=100.0,
        reset_5h=None,
        rem_week=100.0,
        reset_week=None,
        observed_at=quota.format_utc_iso(now - timedelta(seconds=901)),
        last_known_exhausted=True,
    )
    ok2, reason2 = routing.check_prestart_hard_gate(
        now=now,
        runner="agy",
        model="gemini-4-neon-xhigh",
        profile_config=profile,
        snapshots={("agy", "default", "gemini"): snap_stale},
        cooldowns={},
        routing_config=cfg,
        profile_name="code_review",
    )
    assert (ok2, reason2) == (False, "previously_exhausted_unknown")

    # < 100% with reset_at=None is rejected when last_known_exhausted=True.
    snap_partial = _make_snapshot(
        "agy",
        "gemini",
        rem_5h=85.0,
        reset_5h=None,
        rem_week=100.0,
        reset_week=None,
        observed_at=quota.format_utc_iso(now - timedelta(seconds=30)),
        last_known_exhausted=True,
    )
    ok3, reason3 = routing.check_prestart_hard_gate(
        now=now,
        runner="agy",
        model="gemini-4-neon-xhigh",
        profile_config=profile,
        snapshots={("agy", "default", "gemini"): snap_partial},
        cooldowns={},
        routing_config=cfg,
        profile_name="code_review",
    )
    assert (ok3, reason3) == (False, "previously_exhausted_unknown")


# =====================================================================
# P2: Opt-in Codex bucket telemetry & privilege downgrade protection
# =====================================================================


def test_p2_codex_bucket_telemetry_off_by_default_and_on_when_opted_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus_dir = tmp_path / "bus"
    codex_src = tmp_path / "codex_src"
    codex_home = tmp_path / "codex_home"
    (codex_src / "sessions").mkdir(parents=True)
    db.init_db(bus_dir)

    now = datetime.now(timezone.utc)
    obs_iso = quota.format_utc_iso(now - timedelta(seconds=10))
    reset_5h = int((now + timedelta(hours=3)).timestamp())
    reset_week = int((now + timedelta(days=5)).timestamp())
    bucket_jsonl = codex_home / "restricted" / "abcd1234abcd1234" / "sessions" / "rollout.jsonl"
    _write_codex_rate_limit_jsonl(
        bucket_jsonl,
        timestamp=obs_iso,
        used_5h=20.0,
        reset_5h=reset_5h,
        used_week=10.0,
        reset_week=reset_week,
    )

    runner = CodexRunner(codex_bin="/usr/bin/true", codex_home_root=codex_home, codex_source_dir=codex_src, bus_dir=bus_dir)
    # R3-P1-04 invariant: telemetry_sessions_roots() still excludes bucket dirs.
    assert runner.telemetry_sessions_roots() == [codex_src / "sessions"]

    w = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=()),
    )
    w.protected = dataclasses.replace(w.protected, install_root=tmp_path / "fake_install_root")

    # Disabled (GCMCP_CODEX_BUCKET_TELEMETRY=0): bucket is NOT scanned.
    monkeypatch.setenv("GCMCP_CODEX_BUCKET_TELEMETRY", "0")
    assert w._collect_and_persist_provider_quota(runner, {"available": True}, now_iso=quota.format_utc_iso(now)) is True
    snaps_off, _, _, _ = db.get_routing_state(bus_dir=bus_dir)
    assert ("codex", "default", "codex") not in snaps_off

    # Enabled (GCMCP_CODEX_BUCKET_TELEMETRY=1): bucket IS scanned and tagged codex_bucket_jsonl.
    monkeypatch.setenv("GCMCP_CODEX_BUCKET_TELEMETRY", "1")
    assert w._collect_and_persist_provider_quota(runner, {"available": True}, now_iso=quota.format_utc_iso(now)) is True
    snaps_on, _, _, _ = db.get_routing_state(bus_dir=bus_dir)
    codex_snap = snaps_on[("codex", "default", "codex")]
    w5 = codex_snap.window_5h()
    ww = codex_snap.window_week()
    assert w5 is not None and w5.remaining_pct == 80.0 and w5.source == "codex_bucket_jsonl"
    assert ww is not None and ww.remaining_pct == 90.0 and ww.source == "codex_bucket_jsonl"


def test_p2_codex_bucket_jsonl_cannot_clear_last_known_exhausted_or_auth_error(tmp_path: Path) -> None:
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir)
    bkey = ("codex", "default", "codex")
    now = datetime.now(timezone.utc)
    t0 = quota.format_utc_iso(now - timedelta(seconds=120))
    t1 = quota.format_utc_iso(now - timedelta(seconds=60))
    t2 = quota.format_utc_iso(now - timedelta(seconds=10))
    r5 = quota.format_utc_iso(now + timedelta(hours=4))
    rw = quota.format_utc_iso(now + timedelta(days=5))

    # Seed an exhausted codex snapshot (last_known_exhausted=1) and active auth_error cooldown.
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=0.0,
                    reset_at=r5,
                    observed_at=t0,
                    state="known",
                    source="codex_session_jsonl",
                ),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_WEEK_SECONDS,
                    remaining_pct=0.0,
                    reset_at=rw,
                    observed_at=t0,
                    state="known",
                    source="codex_session_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t0,
    )
    db.record_route_cooldown(bkey, reason="auth_error", until_at=None, bus_dir=bus_dir)

    # Attempt to overwrite with newer codex_bucket_jsonl claiming 95% + clear_auth_error_buckets.
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=95.0,
                    reset_at=r5,
                    observed_at=t1,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_WEEK_SECONDS,
                    remaining_pct=95.0,
                    reset_at=rw,
                    observed_at=t1,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t1,
        clear_auth_error_buckets={bkey},
        probe_started_at=t2,
    )

    snaps, _, cooldowns, _ = db.get_routing_state(bus_dir=bus_dir)
    assert snaps[bkey].last_known_exhausted is True
    assert snaps[bkey].window_5h() is not None and snaps[bkey].window_5h().remaining_pct == 0.0  # type: ignore[union-attr]
    assert snaps[bkey].window_week() is not None and snaps[bkey].window_week().remaining_pct == 0.0  # type: ignore[union-attr]
    assert bkey in cooldowns and cooldowns[bkey].reason == "auth_error"

    # Trusted codex_session_jsonl CAN recover last_known_exhausted.
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=95.0,
                    reset_at=r5,
                    observed_at=t2,
                    state="known",
                    source="codex_session_jsonl",
                ),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_WEEK_SECONDS,
                    remaining_pct=95.0,
                    reset_at=rw,
                    observed_at=t2,
                    state="known",
                    source="codex_session_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t2,
    )
    snaps2, _, _, _ = db.get_routing_state(bus_dir=bus_dir)
    assert snaps2[bkey].last_known_exhausted is False
    assert snaps2[bkey].window_5h() is not None and snaps2[bkey].window_5h().remaining_pct == 95.0  # type: ignore[union-attr]


def test_p2_codex_bucket_rejects_future_timestamp_symlinks_and_overlap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus_dir = tmp_path / "bus"
    codex_src = tmp_path / "codex_src"
    codex_home = tmp_path / "codex_home"
    outside = tmp_path / "outside"
    (codex_src / "sessions").mkdir(parents=True)
    outside.mkdir(parents=True)
    db.init_db(bus_dir)

    now = datetime.now(timezone.utc)
    future_iso = quota.format_utc_iso(now + timedelta(seconds=180))
    valid_iso = quota.format_utc_iso(now - timedelta(seconds=10))
    reset_5h = int((now + timedelta(hours=3)).timestamp())
    reset_week = int((now + timedelta(days=5)).timestamp())

    # 1. Symlink sessions dir inside valid 16-hex bucket is rejected.
    outside_sessions = outside / "sessions"
    _write_codex_rate_limit_jsonl(
        outside_sessions / "evil.jsonl",
        timestamp=valid_iso,
        used_5h=5.0,
        reset_5h=reset_5h,
        used_week=5.0,
        reset_week=reset_week,
    )
    symlink_proj = codex_home / "restricted" / "1111222233334444"
    symlink_proj.mkdir(parents=True)
    (symlink_proj / "sessions").symlink_to(outside_sessions)

    # 2. Symlink nested subdirectory inside sessions/ is rejected by dir_fd scanner.
    nested_proj_sess = codex_home / "restricted" / "aaaa1111bbbb2222" / "sessions"
    nested_proj_sess.mkdir(parents=True)
    (nested_proj_sess / "sub").symlink_to(outside_sessions)

    # 3. Non-whitelisted domain or non-16-hex proj_hash is ignored.
    _write_codex_rate_limit_jsonl(
        codex_home / "evil_domain" / "abcd1234abcd1234" / "sessions" / "x.jsonl",
        timestamp=valid_iso,
        used_5h=5.0,
        reset_5h=reset_5h,
        used_week=5.0,
        reset_week=reset_week,
    )
    _write_codex_rate_limit_jsonl(
        codex_home / "restricted" / "not-a-hex-hash" / "sessions" / "x.jsonl",
        timestamp=valid_iso,
        used_5h=5.0,
        reset_5h=reset_5h,
        used_week=5.0,
        reset_week=reset_week,
    )

    # 4. Future-dated JSONL in a real 16-hex bucket dir is rejected.
    real_jsonl = codex_home / "restricted" / "deadbeef12345678" / "sessions" / "future.jsonl"
    _write_codex_rate_limit_jsonl(
        real_jsonl,
        timestamp=future_iso,
        used_5h=5.0,
        reset_5h=reset_5h,
        used_week=5.0,
        reset_week=reset_week,
    )

    runner = CodexRunner(codex_bin="/usr/bin/true", codex_home_root=codex_home, codex_source_dir=codex_src, bus_dir=bus_dir)
    fake_install_root = tmp_path / "fake_install_root"
    w = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=()),
    )
    w.protected = dataclasses.replace(w.protected, install_root=fake_install_root)

    root_fd = w._open_validated_codex_bucket_root_fd(runner)
    assert root_fd is not None
    os.close(root_fd)

    monkeypatch.setenv("GCMCP_CODEX_BUCKET_TELEMETRY", "1")
    w._collect_and_persist_provider_quota(runner, {"available": True}, now_iso=quota.format_utc_iso(now))
    snaps, _, _, _ = db.get_routing_state(bus_dir=bus_dir)
    assert ("codex", "default", "codex") not in snaps

    # 5. Symlink codex_home_root itself is rejected.
    sym_home = tmp_path / "sym_codex_home"
    sym_home.symlink_to(codex_home)
    runner_sym = CodexRunner(codex_bin="/usr/bin/true", codex_home_root=sym_home, codex_source_dir=codex_src, bus_dir=bus_dir)
    assert w._open_validated_codex_bucket_root_fd(runner_sym) is None

    # 6. codex_home_root overlapping allowed_project_roots, host_allowed_roots, or install_root is rejected.
    w_overlap = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=(str(codex_home),)),
    )
    w_overlap.protected = dataclasses.replace(w_overlap.protected, install_root=fake_install_root)
    assert w_overlap._open_validated_codex_bucket_root_fd(runner) is None

    w_host_overlap = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=(), host_allowed_roots=(str(codex_home),)),
    )
    w_host_overlap.protected = dataclasses.replace(w_host_overlap.protected, install_root=fake_install_root)
    assert w_host_overlap._open_validated_codex_bucket_root_fd(runner) is None

    w_install_overlap = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=()),
    )
    w_install_overlap.protected = dataclasses.replace(w_install_overlap.protected, install_root=codex_home.parent)
    assert w_install_overlap._open_validated_codex_bucket_root_fd(runner) is None


# =====================================================================
# P3: Prune & Idle WAL Checkpoint observability + doctor --json storage
# =====================================================================


def _run_single_prune_iteration(w: worker.GCmcpWorker, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run exactly one iteration of `_probe_and_prune_loop` by stopping on the first wait."""
    monkeypatch.setattr(w, "_probe_single_runner", lambda _r: True)
    monkeypatch.setattr(w, "_write_capabilities_atomic", lambda **_kw: None)
    w._last_prune_mono = -1e9

    def _stop_after_one_pass() -> float:
        w._shutdown.set()
        return 0.01

    monkeypatch.setattr(w, "_compute_next_probe_wait_seconds", _stop_after_one_pass)
    w._probe_and_prune_loop()


def test_p3_prune_and_wal_checkpoint_logging_levels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir)

    # Case 1: Nothing deleted & small WAL -> silent (no INFO/WARNING prune or checkpoint logs).
    w1 = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=()),
    )
    monkeypatch.setattr(
        db,
        "prune_tasks",
        lambda **_kw: {"deleted_tasks": 0, "deleted_logs": 0, "deleted_orphan_logs": 0, "freed_bytes": 0},
    )
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="gcmcp.worker"):
        _run_single_prune_iteration(w1, monkeypatch)
    assert not any("Background prune" in r.message or "Idle WAL checkpoint" in r.message for r in caplog.records)

    # Case 2: Deleted tasks/logs -> INFO prune summary + INFO idle WAL checkpoint.
    w2 = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=()),
    )
    monkeypatch.setattr(
        db,
        "prune_tasks",
        lambda **_kw: {"deleted_tasks": 3, "deleted_logs": 2, "deleted_orphan_logs": 1, "freed_bytes": 4096},
    )
    monkeypatch.setattr(
        db,
        "checkpoint_wal",
        lambda **_kw: {"busy": 0, "log": 12, "checkpointed": 12},
    )
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="gcmcp.worker"):
        _run_single_prune_iteration(w2, monkeypatch)
    prune_recs = [r for r in caplog.records if "Background prune completed" in r.message]
    wal_recs = [r for r in caplog.records if "Idle WAL checkpoint completed" in r.message]
    assert len(prune_recs) == 1 and prune_recs[0].levelno == logging.INFO
    assert "deleted_tasks=3" in prune_recs[0].message
    assert "deleted_logs=2" in prune_recs[0].message
    assert "deleted_orphan_logs=1" in prune_recs[0].message
    assert "freed_bytes=4096" in prune_recs[0].message

    assert len(wal_recs) == 1 and wal_recs[0].levelno == logging.INFO
    assert "busy=0" in wal_recs[0].message
    assert "log=12" in wal_recs[0].message
    assert "checkpointed=12" in wal_recs[0].message
    assert "wal_size_before=" in wal_recs[0].message
    assert "deleted_tasks=3" in wal_recs[0].message

    # Case 3: Prune exception -> WARNING log.
    w3 = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=()),
    )

    def _boom(**_kw: Any) -> dict[str, Any]:
        raise RuntimeError("simulated prune failure")

    monkeypatch.setattr(db, "prune_tasks", _boom)
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="gcmcp.worker"):
        _run_single_prune_iteration(w3, monkeypatch)
    err_recs = [r for r in caplog.records if "Background prune error" in r.message]
    assert len(err_recs) == 1 and err_recs[0].levelno == logging.WARNING


def test_p3_doctor_json_includes_readonly_storage_diagnostics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bus_dir = tmp_path / "doctor_bus"
    monkeypatch.setenv("GCMCP_BUS_DIR", str(bus_dir))
    monkeypatch.setenv("GCMCP_PRUNE_KEEP_DAYS", "14")
    monkeypatch.setattr(cli, "build_default_registry", lambda: type("R", (), {"all": lambda self: []})())

    # 1. Missing bus_dir / db / wal / logs -> degrades safely to 0 without creating bus.db.
    cli._cmd_doctor(as_json=True)
    out1 = json.loads(capsys.readouterr().out)
    assert out1["db_ok"] is False
    assert out1["db_bytes"] == 0
    assert out1["wal_bytes"] == 0
    assert out1["log_file_count"] == 0
    assert out1["prune_keep_days"] == 14
    assert not (bus_dir / "bus.db").exists()

    # 2. Populated bus_dir with bus.db, bus.db-wal, regular .log files, non-.log file, and symlink .log.
    bus_dir.mkdir(parents=True, exist_ok=True)
    (bus_dir / "bus.db").write_bytes(b"x" * 1234)
    (bus_dir / "bus.db-wal").write_bytes(b"w" * 567)
    logs_dir = bus_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    (logs_dir / "task_1_aaaaaaaa.log").write_text("hello\n", encoding="utf-8")
    (logs_dir / "worker.log").write_text("worker\n", encoding="utf-8")
    (logs_dir / "notes.txt").write_text("ignore\n", encoding="utf-8")
    (logs_dir / "sym.log").symlink_to(logs_dir / "worker.log")

    cli._cmd_doctor(as_json=True)
    out2 = json.loads(capsys.readouterr().out)
    assert out2["db_ok"] is True
    assert out2["db_bytes"] == 1234
    assert out2["wal_bytes"] == 567
    assert out2["log_file_count"] == 2
    assert out2["prune_keep_days"] == 14


# =====================================================================
# Adversarial Review Round 1 Regression Tests (P1-1..P1-5, P2-1..P2-3, P3)
# =====================================================================


def test_r1_p1_codex_malformed_resets_at_100_degrades_to_unknown_and_lt100_stays_known(tmp_path: Path) -> None:
    now = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    obs = quota.format_utc_iso(now - timedelta(seconds=10))
    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    record = {
        "timestamp": obs,
        "type": "event_msg",
        "payload": {
            "type": "token_count",
            "rate_limits": {
                "limit_id": "codex",
                "primary": {"window_minutes": 300, "used_percent": 0.0, "resets_at": "not-a-timestamp"},
                "secondary": {"window_minutes": 10080, "used_percent": 100.0, "resets_at": "not-a-timestamp"},
            },
        },
    }
    (sessions_dir / "r.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    snaps = quota.collect_codex_quota_snapshots([sessions_dir], now=now)
    bkey = ("codex", "default", "codex")
    w5 = snaps[bkey][quota.WINDOW_5H_SECONDS]
    ww = snaps[bkey][quota.WINDOW_WEEK_SECONDS]
    assert w5.state == "unknown" and w5.remaining_pct is None and w5.reset_at is None
    assert ww.state == "known" and ww.remaining_pct == 0.0 and ww.reset_at is None


def test_r1_p1_2_codex_bucket_cross_window_exhaustion_blocked(tmp_path: Path) -> None:
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir)
    bkey = ("codex", "default", "codex")
    now = datetime.now(timezone.utc)
    t1 = quota.format_utc_iso(now - timedelta(seconds=10))
    r5 = quota.format_utc_iso(now + timedelta(hours=3))
    rw = quota.format_utc_iso(now + timedelta(days=5))

    # Mark ONLY 5h window exhausted via routing outcome (sibling week row absent).
    db.apply_task_routing_outcome(
        bkey,
        failure_class="quota_exhausted",
        exhausted_window_seconds=quota.WINDOW_5H_SECONDS,
        bus_dir=bus_dir,
    )
    # Forged codex_bucket_jsonl attempts to write sibling week window at 100%.
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=100.0,
                    reset_at=r5,
                    observed_at=t1,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_WEEK_SECONDS,
                    remaining_pct=100.0,
                    reset_at=rw,
                    observed_at=t1,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t1,
    )
    snaps, _, _, _ = db.get_routing_state(bus_dir=bus_dir)
    assert snaps[bkey].last_known_exhausted is True
    assert snaps[bkey].window_week() is None


def test_r1_p1_3_codex_source_precedence_and_future_skew_protection(tmp_path: Path) -> None:
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir)
    bkey = ("codex", "default", "codex")
    now = datetime.now(timezone.utc)
    t0 = quota.format_utc_iso(now - timedelta(seconds=60))
    t1 = quota.format_utc_iso(now - timedelta(seconds=10))
    t_skew = quota.format_utc_iso(now + timedelta(seconds=55))
    r5 = quota.format_utc_iso(now + timedelta(hours=3))

    # 1. Trusted codex_session_jsonl at 6% (unexpired) cannot be overwritten by codex_bucket_jsonl at 100%.
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=6.0,
                    reset_at=r5,
                    observed_at=t0,
                    state="known",
                    source="codex_session_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t0,
    )
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=100.0,
                    reset_at=r5,
                    observed_at=t1,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t1,
    )
    snaps, _, _, _ = db.get_routing_state(bus_dir=bus_dir)
    assert snaps[bkey].window_5h() is not None
    assert snaps[bkey].window_5h().remaining_pct == 6.0  # type: ignore[union-attr]
    assert snaps[bkey].window_5h().source == "codex_session_jsonl"  # type: ignore[union-attr]

    # 2. Future-skewed (+55s) codex_bucket_jsonl cannot block genuine codex_session_jsonl at `now`.
    bkey2 = ("codex", "default", "codex_skew")
    db.upsert_quota_snapshots(
        {
            bkey2: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=99.0,
                    reset_at=r5,
                    observed_at=t_skew,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=quota.format_utc_iso(now),
    )
    db.upsert_quota_snapshots(
        {
            bkey2: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=0.0,
                    reset_at=r5,
                    observed_at=quota.format_utc_iso(now),
                    state="known",
                    source="codex_session_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=quota.format_utc_iso(now),
    )
    snaps2, _, _, _ = db.get_routing_state(bus_dir=bus_dir)
    assert snaps2[bkey2].window_5h() is not None
    assert snaps2[bkey2].window_5h().remaining_pct == 0.0  # type: ignore[union-attr]
    assert snaps2[bkey2].window_5h().source == "codex_session_jsonl"  # type: ignore[union-attr]
    assert snaps2[bkey2].last_known_exhausted is True


def test_r1_p1_4_codex_bucket_cannot_reconcile_awaiting_reservation(tmp_path: Path) -> None:
    bus_dir = tmp_path / "bus"
    proj = tmp_path / "proj"
    proj.mkdir()
    db.init_db(bus_dir)
    bkey = ("codex", "default", "codex")
    now = datetime.now(timezone.utc)
    t0 = quota.format_utc_iso(now - timedelta(seconds=60))
    t1 = quota.format_utc_iso(now + timedelta(seconds=5))
    t2 = quota.format_utc_iso(now + timedelta(seconds=10))
    r5 = quota.format_utc_iso(now + timedelta(hours=3))
    rw = quota.format_utc_iso(now + timedelta(days=5))

    # Seed initial bucket snapshot so auto-routing selects codex.
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=80.0,
                    reset_at=r5,
                    observed_at=t0,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_WEEK_SECONDS,
                    remaining_pct=80.0,
                    reset_at=rw,
                    observed_at=t0,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t0,
    )
    caps = {"draining": False, "runners": {"codex": {"available": True, "models": [{"id": "gpt-6.3-astra", "efforts": ["medium", "high"]}]}}}
    task_row, _, _ = db.enqueue_auto_routed_task(
        task_profile="code_review",
        prompt="review",
        cwd=str(proj),
        routing_config=routing.default_routing_config(),
        capabilities=caps,
        now=now,
        bus_dir=bus_dir,
    )
    assert task_row is not None
    claimed = db.claim_next_task(bus_dir=bus_dir)
    assert claimed is not None
    db.complete_task(task_id=str(task_row["id"]), status="done", exit_code=0, summary="ok", bus_dir=bus_dir)

    # Newer codex_bucket_jsonl MUST NOT release awaiting_reconcile reservation.
    reconciled_bucket = db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=78.0,
                    reset_at=r5,
                    observed_at=t1,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_WEEK_SECONDS,
                    remaining_pct=79.0,
                    reset_at=rw,
                    observed_at=t1,
                    state="known",
                    source="codex_bucket_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t1,
    )
    assert reconciled_bucket == 0
    _, res_after_bucket, _, _ = db.get_routing_state(bus_dir=bus_dir)
    assert any(r.task_id == task_row["id"] and r.status == "awaiting_reconcile" for r in res_after_bucket)

    # Trusted codex_session_jsonl DOES release awaiting_reconcile reservation.
    reconciled_trusted = db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=77.0,
                    reset_at=r5,
                    observed_at=t2,
                    state="known",
                    source="codex_session_jsonl",
                ),
                quota.WINDOW_WEEK_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_WEEK_SECONDS,
                    remaining_pct=78.0,
                    reset_at=rw,
                    observed_at=t2,
                    state="known",
                    source="codex_session_jsonl",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t2,
    )
    assert reconciled_trusted == 1


def test_r1_p2_1_codex_bucket_rejects_future_mtime_missing_ts_and_caps_limit_ids(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)
    obs = quota.format_utc_iso(now - timedelta(seconds=10))
    r5 = int((now + timedelta(hours=3)).timestamp())
    rw = int((now + timedelta(days=5)).timestamp())
    codex_home = tmp_path / "codex_home"
    sess = codex_home / "restricted" / "0123456789abcdef" / "sessions"
    sess.mkdir(parents=True)

    # 1. File with future st_mtime (> now + 60s) is skipped.
    future_mtime_file = sess / "future_mtime.jsonl"
    _write_codex_rate_limit_jsonl(
        future_mtime_file,
        timestamp=obs,
        used_5h=10.0,
        reset_5h=r5,
        used_week=10.0,
        reset_week=rw,
        limit_id="future_mtime_bucket",
    )
    future_epoch = (now + timedelta(seconds=300)).timestamp()
    os.utime(future_mtime_file, (future_epoch, future_epoch))

    # 2. Record missing timestamp or malformed timestamp is skipped for codex_bucket_jsonl.
    bad_ts_file = sess / "bad_ts.jsonl"
    bad_lines = [
        json.dumps({
            "type": "event_msg",
            "payload": {"type": "token_count", "rate_limits": {"limit_id": "no_ts", "primary": {"window_minutes": 300, "used_percent": 10.0, "resets_at": r5}}},
        }),
        json.dumps({
            "timestamp": "not-iso",
            "type": "event_msg",
            "payload": {"type": "token_count", "rate_limits": {"limit_id": "bad_ts", "primary": {"window_minutes": 300, "used_percent": 10.0, "resets_at": r5}}},
        }),
        json.dumps({
            "timestamp": obs,
            "type": "event_msg",
            "payload": {"type": "token_count", "rate_limits": {"limit_id": "BAD/INVALID!", "primary": {"window_minutes": 300, "used_percent": 10.0, "resets_at": r5}}},
        }),
    ]
    bad_ts_file.write_text("\n".join(bad_lines) + "\n", encoding="utf-8")

    # 3. More than DEFAULT_CODEX_BUCKET_MAX_LIMIT_IDS distinct limit_ids are capped.
    many_ids_file = sess / "many_ids.jsonl"
    many_lines = [
        json.dumps({
            "timestamp": obs,
            "type": "event_msg",
            "payload": {"type": "token_count", "rate_limits": {"limit_id": f"lid_{i}", "primary": {"window_minutes": 300, "used_percent": 10.0, "resets_at": r5}}},
        })
        for i in range(quota.DEFAULT_CODEX_BUCKET_MAX_LIMIT_IDS + 4)
    ]
    many_ids_file.write_text("\n".join(many_lines) + "\n", encoding="utf-8")

    root_fd, _, _ = config.open_strict_dir_fd(codex_home)
    try:
        snaps = quota.collect_codex_quota_snapshots_from_bucket_root(root_fd, now=now)
    finally:
        os.close(root_fd)

    limit_ids = {k[2] for k in snaps.keys()}
    assert "future_mtime_bucket" not in limit_ids
    assert "no_ts" not in limit_ids
    assert "bad_ts" not in limit_ids
    assert "bad/invalid!" not in limit_ids
    assert len(limit_ids) == quota.DEFAULT_CODEX_BUCKET_MAX_LIMIT_IDS


def test_r1_p2_3_rejected_snapshot_cannot_clear_auth_error(tmp_path: Path) -> None:
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir)
    bkey = ("agy", "default", "gemini")
    now = datetime.now(timezone.utc)
    t_new = quota.format_utc_iso(now - timedelta(seconds=10))
    t_stale = quota.format_utc_iso(now - timedelta(seconds=300))
    r5 = quota.format_utc_iso(now + timedelta(hours=3))

    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=50.0,
                    reset_at=r5,
                    observed_at=t_new,
                    state="known",
                    source="agy_cli",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=t_new,
    )
    db.record_route_cooldown(bkey, reason="auth_error", until_at=None, bus_dir=bus_dir)

    # Stale snapshot (t_stale < t_new) is rejected by monotonic guard and MUST NOT clear auth_error.
    db.upsert_quota_snapshots(
        {
            bkey: {
                quota.WINDOW_5H_SECONDS: quota.QuotaWindow(
                    window_seconds=quota.WINDOW_5H_SECONDS,
                    remaining_pct=90.0,
                    reset_at=r5,
                    observed_at=t_stale,
                    state="known",
                    source="agy_cli",
                ),
            }
        },
        bus_dir=bus_dir,
        now_iso=quota.format_utc_iso(now),
        clear_auth_error_buckets={bkey},
        probe_started_at=quota.format_utc_iso(now + timedelta(seconds=5)),
    )
    _, _, cooldowns, _ = db.get_routing_state(bus_dir=bus_dir)
    assert bkey in cooldowns and cooldowns[bkey].reason == "auth_error"


def test_r1_p3_orphan_only_prune_and_wal_threshold_and_failure_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    bus_dir = tmp_path / "bus"
    db.init_db(bus_dir)

    # 1. Orphan-only prune (deleted_tasks=0, deleted_logs=2) emits INFO prune, NO checkpoint (small WAL).
    w1 = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=()),
    )
    monkeypatch.setattr(
        db,
        "prune_tasks",
        lambda **_kw: {"deleted_tasks": 0, "deleted_logs": 2, "deleted_orphan_logs": 2, "freed_bytes": 512},
    )
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="gcmcp.worker"):
        _run_single_prune_iteration(w1, monkeypatch)
    assert any("Background prune completed" in r.message and r.levelno == logging.INFO for r in caplog.records)
    assert not any("Idle WAL checkpoint" in r.message for r in caplog.records)

    # 2. WAL > 2 MiB with deleted_tasks=0 triggers checkpoint; negative checkpointed logs WARNING.
    w2 = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=()),
    )

    def _prune_and_grow_wal(**_kw: Any) -> dict[str, int]:
        (bus_dir / "bus.db-wal").write_bytes(b"x" * (worker.WAL_CHECKPOINT_THRESHOLD_BYTES + 1024))
        return {"deleted_tasks": 0, "deleted_logs": 0, "deleted_orphan_logs": 0, "freed_bytes": 0}

    monkeypatch.setattr(db, "prune_tasks", _prune_and_grow_wal)
    monkeypatch.setattr(
        db,
        "checkpoint_wal",
        lambda **_kw: {"busy": 1, "log": -1, "checkpointed": -1},
    )
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="gcmcp.worker"):
        _run_single_prune_iteration(w2, monkeypatch)
    assert any("Idle WAL checkpoint failed" in r.message and r.levelno == logging.WARNING for r in caplog.records)


def test_r2_p1_codex_collectors_do_not_block_on_fifo_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Simulated TOCTOU FIFO swap between lstat and open must never block the worker thread."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("os.mkfifo unavailable on this platform")

    now = datetime.now(timezone.utc)
    codex_home = tmp_path / "codex_home"
    sess = codex_home / "restricted" / "0123456789abcdef" / "sessions"
    sess.mkdir(parents=True)

    # Create a real regular file initially so lstat passes, then swap in a FIFO right before os.open.
    target = sess / "race.jsonl"
    target.write_text("{}\n", encoding="utf-8")
    fifo_path = tmp_path / "evil.fifo"
    os.mkfifo(fifo_path)

    real_open = os.open
    swapped = False

    def _swap_to_fifo_on_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        nonlocal swapped
        if not swapped and str(path).endswith("race.jsonl"):
            swapped = True
            os.replace(fifo_path, target)
            # Confirm O_NONBLOCK is set so opening the FIFO cannot hang forever.
            assert flags & getattr(os, "O_NONBLOCK", 0)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", _swap_to_fifo_on_open)

    # 1. Bucket collector (dir_fd-pinned) must not block and must ignore the swapped FIFO.
    root_fd, _, _ = config.open_strict_dir_fd(codex_home)
    try:
        snaps_bucket = quota.collect_codex_quota_snapshots_from_bucket_root(root_fd, now=now)
    finally:
        os.close(root_fd)
    assert swapped is True
    assert snaps_bucket == {}

    # 2. Trusted session collector must also use O_NONBLOCK and never hang on a swapped FIFO.
    sessions_dir = tmp_path / "trusted_sessions"
    sessions_dir.mkdir()
    target2 = sessions_dir / "race2.jsonl"
    target2.write_text("{}\n", encoding="utf-8")
    fifo2 = tmp_path / "evil2.fifo"
    os.mkfifo(fifo2)
    swapped2 = False

    def _swap_to_fifo_on_open_2(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        nonlocal swapped2
        if not swapped2 and str(path).endswith("race2.jsonl"):
            swapped2 = True
            os.replace(fifo2, target2)
            assert flags & getattr(os, "O_NONBLOCK", 0)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", _swap_to_fifo_on_open_2)
    snaps_trusted = quota.collect_codex_quota_snapshots([sessions_dir], now=now)
    assert swapped2 is True
    assert snaps_trusted == {}

