"""Unit tests for P1 (untouched 100% freshness), P2 (opt-in Codex bucket telemetry), and P3 (prune/WAL/doctor observability)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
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

    # 1. Symlink sessions dir inside bucket is rejected.
    outside_sessions = outside / "sessions"
    _write_codex_rate_limit_jsonl(
        outside_sessions / "evil.jsonl",
        timestamp=valid_iso,
        used_5h=5.0,
        reset_5h=reset_5h,
        used_week=5.0,
        reset_week=reset_week,
    )
    symlink_proj = codex_home / "restricted" / "symproj"
    symlink_proj.mkdir(parents=True)
    (symlink_proj / "sessions").symlink_to(outside_sessions)

    # 2. Future-dated JSONL in a real bucket dir is rejected.
    real_jsonl = codex_home / "restricted" / "realproj" / "sessions" / "future.jsonl"
    _write_codex_rate_limit_jsonl(
        real_jsonl,
        timestamp=future_iso,
        used_5h=5.0,
        reset_5h=reset_5h,
        used_week=5.0,
        reset_week=reset_week,
    )

    runner = CodexRunner(codex_bin="/usr/bin/true", codex_home_root=codex_home, codex_source_dir=codex_src, bus_dir=bus_dir)
    w = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=()),
    )

    validated_roots = w._discover_validated_codex_bucket_sessions_roots(runner)
    assert validated_roots == [codex_home.resolve() / "restricted" / "realproj" / "sessions"]

    monkeypatch.setenv("GCMCP_CODEX_BUCKET_TELEMETRY", "1")
    w._collect_and_persist_provider_quota(runner, {"available": True}, now_iso=quota.format_utc_iso(now))
    snaps, _, _, _ = db.get_routing_state(bus_dir=bus_dir)
    assert ("codex", "default", "codex") not in snaps

    # 3. Symlink codex_home_root itself is rejected.
    sym_home = tmp_path / "sym_codex_home"
    sym_home.symlink_to(codex_home)
    runner_sym = CodexRunner(codex_bin="/usr/bin/true", codex_home_root=sym_home, codex_source_dir=codex_src, bus_dir=bus_dir)
    assert w._discover_validated_codex_bucket_sessions_roots(runner_sym) == []

    # 4. codex_home_root overlapping allowed_project_roots is rejected.
    w_overlap = worker.GCmcpWorker(
        worker_config=config.WorkerConfig(bus_dir=bus_dir),
        isolation_config=isolation.IsolationConfig(allowed_project_roots=(str(codex_home),)),
    )
    assert w_overlap._discover_validated_codex_bucket_sessions_roots(runner) == []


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
