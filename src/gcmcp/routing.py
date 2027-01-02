"""Pure-function quota-aware routing engine for GCmcp (dual-window scoring, reservations, fail-closed)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import math
import os
from pathlib import Path
import stat
import tomllib
from typing import Any, Mapping, Sequence

from gcmcp import config as cfg_mod, quota

DEFAULT_FLOOR_5H = 5.0
DEFAULT_FLOOR_WEEK = 2.0
DEFAULT_COST_5H = 3.0
DEFAULT_COST_WEEK = 1.0
DEFAULT_UNKNOWN_MAX_INFLIGHT = 1
DEFAULT_UNTOUCHED_SNAPSHOT_MAX_AGE_SECONDS = 900
MAX_ROUTING_CONFIG_BYTES = 262144


@dataclass(frozen=True)
class RouteCandidate:
    """Single whitelisted candidate inside a routing profile."""

    runner: str
    model: str
    effort: str | None = None
    bucket_provider: str = ""
    bucket_limit_id: str = ""
    account_scope: str = quota.DEFAULT_ACCOUNT_SCOPE

    @property
    def bucket(self) -> quota.QuotaBucket:
        if self.bucket_provider and self.bucket_limit_id:
            return quota.QuotaBucket(
                provider=self.bucket_provider,
                account_scope=self.account_scope,
                limit_id=self.bucket_limit_id,
            )
        resolved = quota.resolve_model_quota_bucket(
            self.runner,
            self.model,
            account_scope=self.account_scope,
        )
        if resolved is not None:
            return resolved
        return quota.QuotaBucket(
            provider=self.runner,
            account_scope=self.account_scope,
            limit_id="unknown",
        )


@dataclass(frozen=True)
class ProfileConfig:
    """Routing profile definition with quality whitelist and gate/scoring parameters."""

    name: str
    candidates: tuple[RouteCandidate, ...]
    floor_5h: float = DEFAULT_FLOOR_5H
    floor_week: float = DEFAULT_FLOOR_WEEK
    cost_5h: float = DEFAULT_COST_5H
    cost_week: float = DEFAULT_COST_WEEK
    allow_unknown_fallback: bool = True
    unknown_max_inflight: int = DEFAULT_UNKNOWN_MAX_INFLIGHT


@dataclass(frozen=True)
class RoutingConfig:
    """Host-trusted routing configuration (never loaded from target repositories)."""

    enabled: bool = True
    profiles: Mapping[str, ProfileConfig] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.enabled),
            "profiles": {
                pname: {
                    "floor_5h": p.floor_5h,
                    "floor_week": p.floor_week,
                    "cost_5h": p.cost_5h,
                    "cost_week": p.cost_week,
                    "allow_unknown_fallback": p.allow_unknown_fallback,
                    "unknown_max_inflight": p.unknown_max_inflight,
                    "candidates": [
                        {
                            "runner": c.runner,
                            "model": c.model,
                            "effort": c.effort,
                            "bucket_provider": c.bucket_provider,
                            "bucket_limit_id": c.bucket_limit_id,
                            "account_scope": c.account_scope,
                        }
                        for c in p.candidates
                    ],
                }
                for pname, p in self.profiles.items()
            },
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> RoutingConfig:
        enabled = bool(raw.get("enabled", True))
        raw_profiles = raw.get("profiles")
        profiles: dict[str, ProfileConfig] = {}
        if isinstance(raw_profiles, Mapping):
            for pname, pdata in raw_profiles.items():
                if not isinstance(pdata, Mapping):
                    continue
                raw_cands = pdata.get("candidates")
                cands: list[RouteCandidate] = []
                if isinstance(raw_cands, list):
                    for item in raw_cands:
                        if not isinstance(item, Mapping):
                            continue
                        r = str(item.get("runner") or "").strip().lower()
                        m = str(item.get("model") or "").strip()
                        if not r or not m:
                            continue
                        eff = item.get("effort")
                        eff_s = str(eff).strip().lower() if isinstance(eff, str) and eff.strip() else None
                        scope = str(item.get("account_scope") or quota.DEFAULT_ACCOUNT_SCOPE).strip() or quota.DEFAULT_ACCOUNT_SCOPE
                        bp = str(item.get("bucket_provider") or "").strip().lower()
                        bl = str(item.get("bucket_limit_id") or "").strip().lower()
                        cands.append(
                            RouteCandidate(
                                runner=r,
                                model=m,
                                effort=eff_s,
                                bucket_provider=bp,
                                bucket_limit_id=bl,
                                account_scope=scope,
                            )
                        )
                if not cands:
                    continue
                profiles[str(pname)] = ProfileConfig(
                    name=str(pname),
                    candidates=tuple(cands),
                    floor_5h=float(pdata.get("floor_5h", DEFAULT_FLOOR_5H)),
                    floor_week=float(pdata.get("floor_week", DEFAULT_FLOOR_WEEK)),
                    cost_5h=float(pdata.get("cost_5h", DEFAULT_COST_5H)),
                    cost_week=float(pdata.get("cost_week", DEFAULT_COST_WEEK)),
                    allow_unknown_fallback=bool(pdata.get("allow_unknown_fallback", True)),
                    unknown_max_inflight=max(0, int(pdata.get("unknown_max_inflight", DEFAULT_UNKNOWN_MAX_INFLIGHT))),
                )
        return cls(enabled=enabled, profiles=profiles)


@dataclass(frozen=True)
class ActiveReservation:
    """Active or awaiting-reconcile quota reservation for a task."""

    task_id: str
    bucket_key: tuple[str, str, str]
    cost_5h: float
    cost_week: float
    status: str  # 'active' | 'awaiting_reconcile'


@dataclass(frozen=True)
class ActiveCooldown:
    """Persistent bucket-level cooldown entry."""

    bucket_key: tuple[str, str, str]
    reason: str  # 'rate_limited' | 'quota_exhausted' | 'auth_error'
    until_at: str | None  # UTC ISO-8601, or None for auth_error until recovered
    consecutive_failures: int = 1


@dataclass(frozen=True)
class CandidateEvaluation:
    """Detailed evaluation outcome for a single candidate."""

    candidate: RouteCandidate
    profile_index: int
    tier: int  # 2 = fresh & known, 1 = unknown fallback, 0 = excluded
    score: float | None
    score_5h: float | None
    score_week: float | None
    inflight_count: int
    effective_5h_pct: float | None
    effective_week_pct: float | None
    reserved_5h_pct: float
    reserved_week_pct: float
    refresh_required: bool
    reasons: tuple[str, ...] = ()
    retry_at: str | None = None
    snapshot_observed_at: str | None = None
    snapshot_version: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "runner": self.candidate.runner,
            "model": self.candidate.model,
            "effort": self.candidate.effort,
            "bucket": self.candidate.bucket.label,
            "tier": self.tier,
            "score": round(self.score, 6) if self.score is not None else None,
            "score_5h": round(self.score_5h, 6) if self.score_5h is not None else None,
            "score_week": round(self.score_week, 6) if self.score_week is not None else None,
            "inflight_count": self.inflight_count,
            "effective_5h_pct": round(self.effective_5h_pct, 4) if self.effective_5h_pct is not None else None,
            "effective_week_pct": round(self.effective_week_pct, 4) if self.effective_week_pct is not None else None,
            "reserved_5h_pct": round(self.reserved_5h_pct, 4),
            "reserved_week_pct": round(self.reserved_week_pct, 4),
            "refresh_required": self.refresh_required,
            "reasons": list(self.reasons),
            "retry_at": self.retry_at,
            "snapshot_observed_at": self.snapshot_observed_at,
        }


@dataclass(frozen=True)
class RouteEvaluation:
    """Complete deterministic output of `evaluate_route`."""

    profile: str
    selected: CandidateEvaluation | None
    candidates: tuple[CandidateEvaluation, ...]
    refresh_required: bool
    retry_at: str | None
    reasons: tuple[str, ...]
    evaluated_at: str

    def to_decision_dict(self) -> dict[str, Any]:
        """Serialize chosen route metadata for `tasks.routing_decision_json` and API responses."""
        if self.selected is None:
            return {
                "enqueued": False,
                "error": "no_eligible_route",
                "profile": self.profile,
                "retry_at": self.retry_at,
                "reasons": list(self.reasons),
                "refresh_required": self.refresh_required,
            }
        sel = self.selected
        return {
            "profile": self.profile,
            "runner": sel.candidate.runner,
            "model": sel.candidate.model,
            "effort": sel.candidate.effort,
            "bucket": sel.candidate.bucket.label,
            "bucket_key": list(sel.candidate.bucket.key),
            "bucket_info": sel.candidate.bucket.to_dict(),
            "tier": sel.tier,
            "score": round(sel.score, 6) if sel.score is not None else None,
            "score_5h": round(sel.score_5h, 6) if sel.score_5h is not None else None,
            "score_week": round(sel.score_week, 6) if sel.score_week is not None else None,
            "effective_5h_pct": round(sel.effective_5h_pct, 4) if sel.effective_5h_pct is not None else None,
            "effective_week_pct": round(sel.effective_week_pct, 4) if sel.effective_week_pct is not None else None,
            "reserved_5h_pct": round(sel.reserved_5h_pct, 4),
            "reserved_week_pct": round(sel.reserved_week_pct, 4),
            "inflight_count": sel.inflight_count,
            "refresh_required": self.refresh_required,
            "snapshot_observed_at": sel.snapshot_observed_at,
            "evaluated_at": self.evaluated_at,
        }

    def to_fail_closed_dict(self) -> dict[str, Any]:
        return {
            "enqueued": False,
            "error": "no_eligible_route",
            "profile": self.profile,
            "retry_at": self.retry_at,
            "reasons": list(self.reasons),
            "refresh_required": self.refresh_required,
        }


DEFAULT_CODE_REVIEW_PROFILE = ProfileConfig(
    name="code_review",
    candidates=(
        RouteCandidate(
            runner="codex",
            model="gpt-6.3-astra",
            effort="medium",
            bucket_provider="codex",
            bucket_limit_id="codex",
        ),
        RouteCandidate(
            runner="agy",
            model="gemini-4-neon-xhigh",
            effort=None,
            bucket_provider="agy",
            bucket_limit_id="gemini",
        ),
        RouteCandidate(
            runner="agy",
            model="claude-opus-5-5-high",
            effort=None,
            bucket_provider="agy",
            bucket_limit_id="claude_gpt",
        ),
    ),
    floor_5h=DEFAULT_FLOOR_5H,
    floor_week=DEFAULT_FLOOR_WEEK,
    cost_5h=DEFAULT_COST_5H,
    cost_week=DEFAULT_COST_WEEK,
    allow_unknown_fallback=True,
    unknown_max_inflight=DEFAULT_UNKNOWN_MAX_INFLIGHT,
)


def default_routing_config(*, enabled: bool = True) -> RoutingConfig:
    return RoutingConfig(
        enabled=enabled,
        profiles={"code_review": DEFAULT_CODE_REVIEW_PROFILE},
    )


def _read_trusted_toml(path_str: str) -> dict[str, Any]:
    """Read a host-trusted TOML config file (absolute, no symlink, owned by current euid, bounded size)."""
    clean = cfg_mod.validate_lexical_path(path_str)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    # Verify no symlink components along the path via strict resolution.
    real_path, _ = cfg_mod.resolve_strict_path_identity(clean, allow_missing_tail=False)
    fd = os.open(str(real_path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"GCMCP_ROUTING_CONFIG must be a regular file: {real_path}")
        if st.st_uid != os.geteuid():
            raise PermissionError(f"GCMCP_ROUTING_CONFIG must be owned by current user: {real_path}")
        if st.st_size > MAX_ROUTING_CONFIG_BYTES:
            raise ValueError(f"GCMCP_ROUTING_CONFIG exceeds max size ({MAX_ROUTING_CONFIG_BYTES} bytes): {real_path}")
        chunks: list[bytes] = []
        remaining = MAX_ROUTING_CONFIG_BYTES
        while remaining > 0:
            chunk = os.read(fd, min(8192, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    data = tomllib.loads(b"".join(chunks).decode("utf-8", errors="strict"))
    if not isinstance(data, dict):
        raise ValueError("GCMCP_ROUTING_CONFIG root must be a TOML table")
    return data


def _parse_bounded_float(val: Any, name: str, *, minimum: float, maximum: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Invalid routing config float {name}={val!r}")
    fval = float(val)
    if not math.isfinite(fval) or fval < minimum or fval > maximum:
        raise ValueError(f"Out-of-range routing config {name}={val!r} (expected [{minimum}, {maximum}])")
    return fval


def _parse_profile_toml(name: str, raw: Mapping[str, Any], base: ProfileConfig | None = None) -> ProfileConfig:
    raw_candidates = raw.get("candidates")
    candidates: tuple[RouteCandidate, ...]
    if raw_candidates is not None:
        if not isinstance(raw_candidates, list) or not raw_candidates:
            raise ValueError(f"Profile {name!r} candidates must be a non-empty list")
        parsed_cands: list[RouteCandidate] = []
        for idx, item in enumerate(raw_candidates):
            if not isinstance(item, Mapping):
                raise ValueError(f"Profile {name!r} candidate[{idx}] must be a table")
            runner = str(item.get("runner") or "").strip().lower()
            model = str(item.get("model") or "").strip()
            if runner not in ("agy", "codex") or not model:
                raise ValueError(f"Profile {name!r} candidate[{idx}] requires valid runner ('agy'|'codex') and model")
            raw_effort = item.get("effort")
            effort = str(raw_effort).strip().lower() if isinstance(raw_effort, str) and raw_effort.strip() else None
            account_scope = str(item.get("account_scope") or quota.DEFAULT_ACCOUNT_SCOPE).strip() or quota.DEFAULT_ACCOUNT_SCOPE
            raw_bucket = str(item.get("bucket") or "").strip()
            b_prov = ""
            b_limit = ""
            if raw_bucket:
                if "/" not in raw_bucket:
                    raise ValueError(f"Profile {name!r} candidate[{idx}] bucket must be 'provider/limit_id'")
                b_prov, b_limit = (part.strip().lower() for part in raw_bucket.split("/", 1))
            parsed_cands.append(
                RouteCandidate(
                    runner=runner,
                    model=model,
                    effort=effort,
                    bucket_provider=b_prov,
                    bucket_limit_id=b_limit,
                    account_scope=account_scope,
                )
            )
        candidates = tuple(parsed_cands)
    elif base is not None:
        candidates = base.candidates
    else:
        raise ValueError(f"Profile {name!r} must define non-empty candidates")

    floor_5h = (
        _parse_bounded_float(raw["floor_5h"], "floor_5h", minimum=0.0, maximum=99.0)
        if "floor_5h" in raw
        else (base.floor_5h if base else DEFAULT_FLOOR_5H)
    )
    floor_week = (
        _parse_bounded_float(raw["floor_week"], "floor_week", minimum=0.0, maximum=99.0)
        if "floor_week" in raw
        else (base.floor_week if base else DEFAULT_FLOOR_WEEK)
    )
    cost_5h = (
        _parse_bounded_float(raw["cost_5h"], "cost_5h", minimum=0.0, maximum=100.0)
        if "cost_5h" in raw
        else (base.cost_5h if base else DEFAULT_COST_5H)
    )
    cost_week = (
        _parse_bounded_float(raw["cost_week"], "cost_week", minimum=0.0, maximum=100.0)
        if "cost_week" in raw
        else (base.cost_week if base else DEFAULT_COST_WEEK)
    )
    if "allow_unknown_fallback" in raw:
        if not isinstance(raw["allow_unknown_fallback"], bool):
            raise ValueError(f"Profile {name!r} allow_unknown_fallback must be a boolean")
        allow_unknown = raw["allow_unknown_fallback"]
    else:
        allow_unknown = base.allow_unknown_fallback if base else True
    if "unknown_max_inflight" in raw:
        um = raw["unknown_max_inflight"]
        if isinstance(um, bool) or not isinstance(um, int) or um < 0 or um > 16:
            raise ValueError(f"Profile {name!r} unknown_max_inflight must be an integer in [0, 16]")
        unknown_max_inflight = um
    else:
        unknown_max_inflight = base.unknown_max_inflight if base else DEFAULT_UNKNOWN_MAX_INFLIGHT

    return ProfileConfig(
        name=name,
        candidates=candidates,
        floor_5h=floor_5h,
        floor_week=floor_week,
        cost_5h=cost_5h,
        cost_week=cost_week,
        allow_unknown_fallback=allow_unknown,
        unknown_max_inflight=unknown_max_inflight,
    )


def load_routing_config(env: Mapping[str, str] | None = None) -> RoutingConfig:
    """Load host-trusted routing configuration from `GCMCP_ROUTING_ENABLED` and `GCMCP_ROUTING_CONFIG`.

    NEVER reads any file from target project repositories (`cwd`).
    """
    src_env = os.environ if env is None else env
    profiles: dict[str, ProfileConfig] = {"code_review": DEFAULT_CODE_REVIEW_PROFILE}
    toml_enabled: bool | None = None

    raw_cfg_path = (src_env.get("GCMCP_ROUTING_CONFIG") or "").strip()
    if raw_cfg_path:
        data = _read_trusted_toml(os.path.expanduser(raw_cfg_path))
        if "enabled" in data:
            if not isinstance(data["enabled"], bool):
                raise ValueError("GCMCP_ROUTING_CONFIG 'enabled' must be a boolean")
            toml_enabled = data["enabled"]
        raw_profiles = data.get("profiles")
        if raw_profiles is not None:
            if not isinstance(raw_profiles, dict):
                raise ValueError("GCMCP_ROUTING_CONFIG '[profiles]' must be a table")
            for pname, pval in raw_profiles.items():
                clean_name = str(pname).strip()
                if not clean_name or not isinstance(pval, dict):
                    raise ValueError(f"Invalid profile definition for {pname!r}")
                profiles[clean_name] = _parse_profile_toml(clean_name, pval, base=profiles.get(clean_name))

    raw_env_enabled = src_env.get("GCMCP_ROUTING_ENABLED")
    if raw_env_enabled is not None and raw_env_enabled.strip():
        cleaned = raw_env_enabled.strip().lower()
        if cleaned in ("1", "true", "yes", "on"):
            enabled = True
        elif cleaned in ("0", "false", "no", "off"):
            enabled = False
        else:
            enabled = toml_enabled if toml_enabled is not None else True
    else:
        enabled = toml_enabled if toml_enabled is not None else True

    return RoutingConfig(enabled=enabled, profiles=profiles)


def _check_capability_support(
    candidate: RouteCandidate,
    capabilities: Mapping[str, Any] | None,
) -> tuple[bool, str | None]:
    if not isinstance(capabilities, Mapping):
        return False, "capabilities_unavailable"
    runners = capabilities.get("runners")
    if not isinstance(runners, Mapping):
        return False, "capabilities_unavailable"
    runner_info = runners.get(candidate.runner)
    if not isinstance(runner_info, Mapping) or not runner_info.get("available"):
        return False, "runner_unavailable"
    models = runner_info.get("models")
    if not isinstance(models, list):
        return False, "model_unsupported"
    matched_model: Mapping[str, Any] | None = None
    for m in models:
        if isinstance(m, Mapping) and str(m.get("id") or "").strip() == candidate.model:
            matched_model = m
            break
    if matched_model is None:
        return False, "model_unsupported"
    if candidate.effort:
        raw_efforts = matched_model.get("efforts")
        if isinstance(raw_efforts, list) and raw_efforts:
            supported = {str(e).strip().lower() for e in raw_efforts}
            if candidate.effort.strip().lower() not in supported:
                return False, "effort_unsupported"
    return True, None


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _compute_window_score(
    *,
    remaining_pct: float,
    reserved_pct: float,
    cost_pct: float,
    floor_pct: float,
    reset_at: str | None,
    window_seconds: int,
    now: datetime,
) -> float:
    denom = max(1e-6, 100.0 - floor_pct)
    h_val = (remaining_pct - reserved_pct - cost_pct - floor_pct) / denom
    window_hours = float(window_seconds) / 3600.0
    if reset_at:
        reset_dt = quota.parse_utc_iso(reset_at)
        if reset_dt is not None:
            hours_until_reset = (reset_dt - now).total_seconds() / 3600.0
            t_val = _clamp(hours_until_reset / window_hours, 0.0, 1.0)
        else:
            t_val = 1.0
    else:
        # Untouched window with no reset timestamp: conservative T = 1.0.
        t_val = 1.0
    return h_val - t_val


def _earliest_iso(timestamps: Sequence[str | None], *, after: datetime | None = None) -> str | None:
    best_dt: datetime | None = None
    best_iso: str | None = None
    for raw in timestamps:
        dt = quota.parse_utc_iso(raw)
        if dt is None:
            continue
        if after is not None and dt <= after:
            continue
        if best_dt is None or dt < best_dt:
            best_dt = dt
            best_iso = quota.format_utc_iso(dt)
    return best_iso


def _evaluate_window_freshness(
    win: quota.QuotaWindow | None,
    *,
    now_utc: datetime,
    untouched_max_age_seconds: float = DEFAULT_UNTOUCHED_SNAPSHOT_MAX_AGE_SECONDS,
) -> tuple[bool, bool, bool]:
    """Return `(is_fresh, is_expired, refresh_required)` for a single quota window.

    An untouched 100% window with `reset_at is None` is treated as fresh when its
    `observed_at` is valid, does not exceed `now_utc + MAX_TELEMETRY_FUTURE_SKEW_SECONDS`,
    and its age is within `untouched_max_age_seconds`.
    """
    if win is None:
        return False, False, False
    if win.reset_at:
        reset_dt = quota.parse_utc_iso(win.reset_at)
        if reset_dt is None:
            return False, False, (win.state == "known")
        if now_utc >= reset_dt:
            return False, True, True
        return (win.state == "known" and win.remaining_pct is not None), False, False
    if win.state != "known" or win.remaining_pct is None:
        return False, False, False
    if win.remaining_pct >= 100.0:
        obs_dt = quota.parse_utc_iso(win.observed_at)
        if (
            obs_dt is not None
            and obs_dt <= now_utc + timedelta(seconds=quota.MAX_TELEMETRY_FUTURE_SKEW_SECONDS)
            and (now_utc - obs_dt).total_seconds() <= untouched_max_age_seconds
        ):
            return True, False, False
    return False, False, True


def evaluate_route(
    *,
    now: datetime,
    task_profile: str,
    routing_config: RoutingConfig,
    capabilities: Mapping[str, Any] | None,
    snapshots: Mapping[tuple[str, str, str], quota.BucketQuotaSnapshot],
    reservations: Sequence[ActiveReservation],
    cooldowns: Mapping[tuple[str, str, str], ActiveCooldown],
    inflight_by_bucket: Mapping[tuple[str, str, str], int] | None = None,
    worker_alive: bool = True,
) -> RouteEvaluation:
    """Pure 5-stage routing engine (deterministic, zero I/O, replayable with explicit `now`)."""
    now_utc = now.astimezone(timezone.utc) if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    now_iso = quota.format_utc_iso(now_utc)

    profile = routing_config.profiles.get(task_profile)
    if profile is None:
        raise ValueError(
            f"Unknown task_profile={task_profile!r}; available profiles: {sorted(routing_config.profiles.keys())}"
        )

    # Pre-aggregate active/awaiting_reconcile reservations by bucket.
    reserved_5h_by_bucket: dict[tuple[str, str, str], float] = {}
    reserved_week_by_bucket: dict[tuple[str, str, str], float] = {}
    for res in reservations:
        if res.status not in ("active", "awaiting_reconcile"):
            continue
        reserved_5h_by_bucket[res.bucket_key] = reserved_5h_by_bucket.get(res.bucket_key, 0.0) + float(res.cost_5h)
        reserved_week_by_bucket[res.bucket_key] = reserved_week_by_bucket.get(res.bucket_key, 0.0) + float(res.cost_week)

    inflight_map = inflight_by_bucket or {}
    draining = bool(isinstance(capabilities, Mapping) and capabilities.get("draining"))

    evaluations: list[CandidateEvaluation] = []
    any_refresh_required = False
    retry_candidates: list[str | None] = []
    all_exclusion_reasons: list[str] = []

    for idx, cand in enumerate(profile.candidates):
        bucket = cand.bucket
        bkey = bucket.key
        inflight = int(inflight_map.get(bkey, 0))
        b_res_5h = reserved_5h_by_bucket.get(bkey, 0.0)
        b_res_week = reserved_week_by_bucket.get(bkey, 0.0)
        snap = snapshots.get(bkey)
        snap_obs = snap.observed_at if snap is not None else None
        snap_ver = snap.observation_version if snap is not None else 0

        reasons: list[str] = []
        cand_retry_at: str | None = None
        cand_refresh_required = False

        # Stage 1: Quality whitelist & capability support.
        cap_ok, cap_reason = _check_capability_support(cand, capabilities)
        if not cap_ok:
            reasons.append(cap_reason or "capability_unavailable")

        # Stage 2: Hard gates (worker liveness, draining, cooldowns, quota floors, disabled, expired).
        if not worker_alive:
            reasons.append("worker_offline")
        if draining:
            reasons.append("worker_draining")

        cd = cooldowns.get(bkey)
        cooldown_active = False
        if cd is not None:
            if cd.until_at is None:
                # Persistent pause (e.g., auth_error until recovered).
                cooldown_active = True
                reasons.append(f"cooldown:{cd.reason}")
            else:
                until_dt = quota.parse_utc_iso(cd.until_at)
                if until_dt is None or now_utc < until_dt:
                    cooldown_active = True
                    reasons.append(f"cooldown:{cd.reason}")
                    if until_dt is not None:
                        cand_retry_at = quota.format_utc_iso(until_dt)

        w5 = snap.window_5h() if snap is not None else None
        ww = snap.window_week() if snap is not None else None

        w5_fresh, w5_expired, w5_refresh = _evaluate_window_freshness(w5, now_utc=now_utc)
        ww_fresh, ww_expired, ww_refresh = _evaluate_window_freshness(ww, now_utc=now_utc)
        cand_refresh_required = w5_refresh or ww_refresh

        # Check disabled on either window.
        if (w5 is not None and w5.state == "disabled") or (ww is not None and ww.state == "disabled"):
            reasons.append("quota_disabled")
            cand_retry_at = cand_retry_at or _earliest_iso(
                [w5.reset_at if w5 else None, ww.reset_at if ww else None],
                after=now_utc,
            )

        # Check known window raw floor gates (even if expired or missing reset_at — NEVER assume 100% recovery!).
        if w5 is not None and w5.state == "known" and w5.remaining_pct is not None:
            if w5.remaining_pct <= profile.floor_5h:
                reasons.append("quota_5h_expired_exhausted" if w5_expired else "quota_5h_at_or_below_floor")
                cand_retry_at = _earliest_iso([cand_retry_at, w5.reset_at], after=now_utc)
        if ww is not None and ww.state == "known" and ww.remaining_pct is not None:
            if ww.remaining_pct <= profile.floor_week:
                reasons.append("quota_week_expired_exhausted" if ww_expired else "quota_week_at_or_below_floor")
                cand_retry_at = _earliest_iso([cand_retry_at, ww.reset_at], after=now_utc)



        if cand_refresh_required:
            any_refresh_required = True

        # Stage 3 (partial/full): Enforce reservation-adjusted admission independently on EVERY known window
        # BEFORE Tier 1 fallback so unknown fallback can NEVER override a known insufficient budget (P1-02).
        eff_5h_known: float | None = (
            (w5.remaining_pct - b_res_5h)
            if (w5 is not None and w5.state == "known" and w5.remaining_pct is not None)
            else None
        )
        eff_week_known: float | None = (
            (ww.remaining_pct - b_res_week)
            if (ww is not None and ww.state == "known" and ww.remaining_pct is not None)
            else None
        )
        if not reasons:
            if eff_5h_known is not None and (eff_5h_known - profile.cost_5h) < profile.floor_5h:
                reasons.append("reservation_budget_exhausted_5h")
                cand_retry_at = _earliest_iso([cand_retry_at, w5.reset_at if w5 else None], after=now_utc)
            if eff_week_known is not None and (eff_week_known - profile.cost_week) < profile.floor_week:
                reasons.append("reservation_budget_exhausted_week")
                cand_retry_at = _earliest_iso([cand_retry_at, ww.reset_at if ww else None], after=now_utc)

        # If any Stage 1/2/3 gate failed -> Tier 0.
        if reasons:
            ev = CandidateEvaluation(
                candidate=cand,
                profile_index=idx,
                tier=0,
                score=None,
                score_5h=None,
                score_week=None,
                inflight_count=inflight,
                effective_5h_pct=eff_5h_known,
                effective_week_pct=eff_week_known,
                reserved_5h_pct=b_res_5h,
                reserved_week_pct=b_res_week,
                refresh_required=cand_refresh_required,
                reasons=tuple(reasons),
                retry_at=cand_retry_at,
                snapshot_observed_at=snap_obs,
                snapshot_version=snap_ver,
            )
            evaluations.append(ev)
            if cand_retry_at:
                retry_candidates.append(cand_retry_at)
            all_exclusion_reasons.append(f"{cand.runner}/{cand.model} ({bucket.label}): {', '.join(reasons)}")
            continue

        # Determine freshness & completeness for Tier 2 vs Tier 1.
        both_fresh = w5_fresh and ww_fresh

        if not both_fresh:
            # Tier 1 fallback path (missing/unknown window or expired/uncertain-reset non-exhausted snapshot).
            if snap is not None and snap.last_known_exhausted:
                reasons.append("previously_exhausted_unknown")
            elif not profile.allow_unknown_fallback:
                reasons.append("unknown_fallback_disabled")
            elif cooldown_active:
                reasons.append("cooldown_active")
            elif inflight >= profile.unknown_max_inflight:
                reasons.append("unknown_inflight_limit")

            if reasons:
                ev = CandidateEvaluation(
                    candidate=cand,
                    profile_index=idx,
                    tier=0,
                    score=None,
                    score_5h=None,
                    score_week=None,
                    inflight_count=inflight,
                    effective_5h_pct=eff_5h_known,
                    effective_week_pct=eff_week_known,
                    reserved_5h_pct=b_res_5h,
                    reserved_week_pct=b_res_week,
                    refresh_required=cand_refresh_required,
                    reasons=tuple(reasons),
                    retry_at=cand_retry_at,
                    snapshot_observed_at=snap_obs,
                    snapshot_version=snap_ver,
                )
                evaluations.append(ev)
                all_exclusion_reasons.append(f"{cand.runner}/{cand.model} ({bucket.label}): {', '.join(reasons)}")
                continue

            tier1_reason = "snapshot_expired_refresh_pending" if cand_refresh_required else "unknown_quota_fallback"
            ev = CandidateEvaluation(
                candidate=cand,
                profile_index=idx,
                tier=1,
                score=None,
                score_5h=None,
                score_week=None,
                inflight_count=inflight,
                effective_5h_pct=eff_5h_known,
                effective_week_pct=eff_week_known,
                reserved_5h_pct=b_res_5h,
                reserved_week_pct=b_res_week,
                refresh_required=cand_refresh_required,
                reasons=(tier1_reason,),
                retry_at=None,
                snapshot_observed_at=snap_obs,
                snapshot_version=snap_ver,
            )
            evaluations.append(ev)
            continue

        # Stage 4: Dual-window scoring (both windows known, fresh, and admitted above).
        assert w5 is not None and w5.remaining_pct is not None and eff_5h_known is not None
        assert ww is not None and ww.remaining_pct is not None and eff_week_known is not None
        eff_5h = eff_5h_known
        eff_week = eff_week_known
        s5 = _compute_window_score(
            remaining_pct=w5.remaining_pct,
            reserved_pct=b_res_5h,
            cost_pct=profile.cost_5h,
            floor_pct=profile.floor_5h,
            reset_at=w5.reset_at,
            window_seconds=quota.WINDOW_5H_SECONDS,
            now=now_utc,
        )
        sw = _compute_window_score(
            remaining_pct=ww.remaining_pct,
            reserved_pct=b_res_week,
            cost_pct=profile.cost_week,
            floor_pct=profile.floor_week,
            reset_at=ww.reset_at,
            window_seconds=quota.WINDOW_WEEK_SECONDS,
            now=now_utc,
        )
        final_score = min(s5, sw)

        evaluations.append(
            CandidateEvaluation(
                candidate=cand,
                profile_index=idx,
                tier=2,
                score=final_score,
                score_5h=s5,
                score_week=sw,
                inflight_count=inflight,
                effective_5h_pct=eff_5h,
                effective_week_pct=eff_week,
                reserved_5h_pct=b_res_5h,
                reserved_week_pct=b_res_week,
                refresh_required=False,
                reasons=(),
                retry_at=None,
                snapshot_observed_at=snap_obs,
                snapshot_version=snap_ver,
            )
        )

    # Stage 5: Tiering & deterministic tie-breaking.
    tier2 = [e for e in evaluations if e.tier == 2]
    tier1 = [e for e in evaluations if e.tier == 1]

    selected: CandidateEvaluation | None = None
    if tier2:
        tier2.sort(
            key=lambda e: (
                -(e.score if e.score is not None else -1e9),
                e.inflight_count,
                e.profile_index,
            )
        )
        selected = tier2[0]
    elif tier1:
        tier1.sort(key=lambda e: (e.inflight_count, e.profile_index))
        selected = tier1[0]

    retry_at = None if selected is not None else _earliest_iso(retry_candidates, after=now_utc)

    return RouteEvaluation(
        profile=profile.name,
        selected=selected,
        candidates=tuple(evaluations),
        refresh_required=any_refresh_required,
        retry_at=retry_at,
        reasons=tuple(all_exclusion_reasons) if selected is None else (),
        evaluated_at=now_iso,
    )


def check_prestart_hard_gate(
    *,
    now: datetime,
    runner: str,
    model: str | None,
    profile_config: ProfileConfig | None,
    snapshots: Mapping[tuple[str, str, str], quota.BucketQuotaSnapshot],
    cooldowns: Mapping[tuple[str, str, str], ActiveCooldown],
    draining: bool = False,
    routing_config: RoutingConfig | None = None,
    profile_name: str | None = None,
    bucket_key: tuple[str, str, str] | None = None,
    effort: str | None = None,
) -> tuple[bool, str | None]:
    """Re-verify hard gates right before launching a queued auto-routed task (v1 never silently switches models)."""
    if draining:
        return False, "worker_draining"

    eff_profile = profile_config
    if routing_config is not None:
        if not routing_config.enabled:
            return False, "routing_disabled"
        if profile_name is not None:
            eff_profile = routing_config.profiles.get(profile_name)
            if eff_profile is None:
                return False, f"profile_not_configured:{profile_name}"
        if eff_profile is not None:
            matched = any(
                c.runner == runner
                and c.model == (model or "")
                and (c.effort or None) == (effort or None)
                and (bucket_key is None or c.bucket.key == bucket_key)
                for c in eff_profile.candidates
            )
            if not matched:
                return False, "candidate_not_in_profile"

    now_utc = now.astimezone(timezone.utc) if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    if bucket_key is not None:
        bkey = bucket_key
    else:
        bucket = quota.resolve_model_quota_bucket(runner, model)
        if bucket is None:
            return True, None
        bkey = bucket.key

    cd = cooldowns.get(bkey)
    if cd is not None:
        if cd.until_at is None:
            return False, f"cooldown:{cd.reason}"
        until_dt = quota.parse_utc_iso(cd.until_at)
        if until_dt is None or now_utc < until_dt:
            return False, f"cooldown:{cd.reason}"

    floor_5h = eff_profile.floor_5h if eff_profile is not None else DEFAULT_FLOOR_5H
    floor_week = eff_profile.floor_week if eff_profile is not None else DEFAULT_FLOOR_WEEK

    snap = snapshots.get(bkey)
    if snap is not None:
        w5 = snap.window_5h()
        ww = snap.window_week()
        if (w5 is not None and w5.state == "disabled") or (ww is not None and ww.state == "disabled"):
            return False, "quota_disabled"
        if w5 is not None and w5.state == "known" and w5.remaining_pct is not None and w5.remaining_pct <= floor_5h:
            return False, "quota_5h_at_or_below_floor"
        if ww is not None and ww.state == "known" and ww.remaining_pct is not None and ww.remaining_pct <= floor_week:
            return False, "quota_week_at_or_below_floor"

        w5_fresh, _, _ = _evaluate_window_freshness(w5, now_utc=now_utc)
        ww_fresh, _, _ = _evaluate_window_freshness(ww, now_utc=now_utc)
        if snap.last_known_exhausted and not (w5_fresh and ww_fresh):
            return False, "previously_exhausted_unknown"

    return True, None
