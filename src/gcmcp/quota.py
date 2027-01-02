"""Unified quota adapter layer for GCmcp (normalized windows, agy usage parser, read-only Codex session telemetry)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any, Literal, Mapping, Sequence

WINDOW_5H_SECONDS = 5 * 3600  # 300 minutes
WINDOW_WEEK_SECONDS = 7 * 86400  # 10080 minutes
DEFAULT_ACCOUNT_SCOPE = "default"

QuotaState = Literal["known", "disabled", "unknown"]

_PERCENT_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*%?\s*$")
_RETRY_AFTER_PREFIX_RE = re.compile(
    r"(?:retry[-_ \t]?after[ \t]*[:=][ \t]*|(?:try[ \t]+again|retry)[ \t]+in[ \t]+)",
    re.IGNORECASE,
)
_RETRY_DURATION_TOKEN_RE = re.compile(r"[ \t]*(\d+(?:\.\d+)?)(?:[ \t]*([a-zA-Z_]+))?")
_RETRY_SEP_NEXT_DIGIT_RE = re.compile(
    r"^(?:[ \t]*,[ \t]*(?:and[ \t]+)?|[ \t]+and[ \t]+|[ \t]*)(?=\d)",
    re.IGNORECASE,
)
_RETRY_UNIT_MULTIPLIERS: dict[str, float] = {
    "": 1.0,
    "s": 1.0,
    "sec": 1.0,
    "secs": 1.0,
    "second": 1.0,
    "seconds": 1.0,
    "m": 60.0,
    "min": 60.0,
    "mins": 60.0,
    "minute": 60.0,
    "minutes": 60.0,
    "h": 3600.0,
    "hr": 3600.0,
    "hrs": 3600.0,
    "hour": 3600.0,
    "hours": 3600.0,
}

# Bounded clock skew for runner-writable telemetry (reject future-dated timestamps beyond 60s).
MAX_TELEMETRY_FUTURE_SKEW_SECONDS = 60.0

# Conservative defaults for read-only Codex session scanning (no auth files, no prompt exposure).
DEFAULT_CODEX_MAX_FILES = 64
DEFAULT_CODEX_MAX_FILE_BYTES = 8 * 1024 * 1024
DEFAULT_CODEX_MAX_SCAN_AGE_DAYS = 14
DEFAULT_CODEX_MAX_LINE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class QuotaBucket:
    """Canonical quota bucket identifier `(provider, account_scope, limit_id)`."""

    provider: str
    account_scope: str = DEFAULT_ACCOUNT_SCOPE
    limit_id: str = "default"

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.provider, self.account_scope, self.limit_id)

    @property
    def label(self) -> str:
        return f"{self.provider}/{self.limit_id}"

    def to_dict(self) -> dict[str, str]:
        return {
            "provider": self.provider,
            "account_scope": self.account_scope,
            "limit_id": self.limit_id,
            "bucket": self.label,
        }


@dataclass(frozen=True)
class QuotaWindow:
    """Normalized quota window observation."""

    window_seconds: int
    remaining_pct: float | None
    reset_at: str | None
    observed_at: str
    state: QuotaState
    source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_seconds": self.window_seconds,
            "remaining_pct": self.remaining_pct,
            "reset_at": self.reset_at,
            "observed_at": self.observed_at,
            "state": self.state,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "QuotaWindow":
        raw_state = str(data.get("state") or "unknown").strip().lower()
        state: QuotaState = raw_state if raw_state in ("known", "disabled", "unknown") else "unknown"  # type: ignore[assignment]
        raw_pct = data.get("remaining_pct")
        pct: float | None = None
        if raw_pct is not None and not isinstance(raw_pct, bool):
            try:
                val = float(raw_pct)
                if math.isfinite(val) and 0.0 <= val <= 100.0:
                    pct = val
            except (ValueError, TypeError):
                pct = None
        return cls(
            window_seconds=int(data["window_seconds"]),
            remaining_pct=pct,
            reset_at=str(data["reset_at"]).strip() if data.get("reset_at") else None,
            observed_at=str(data["observed_at"]),
            state=state,
            source=str(data.get("source") or "unknown"),
        )


@dataclass(frozen=True)
class BucketQuotaSnapshot:
    """Aggregated normalized windows for a single quota bucket."""

    bucket: QuotaBucket
    windows: Mapping[int, QuotaWindow]
    observed_at: str
    observation_version: int = 1
    source: str = "unknown"
    last_known_exhausted: bool = False

    def window_5h(self) -> QuotaWindow | None:
        return self.windows.get(WINDOW_5H_SECONDS)

    def window_week(self) -> QuotaWindow | None:
        return self.windows.get(WINDOW_WEEK_SECONDS)


def parse_utc_iso(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp (requiring explicit timezone / 'Z') into aware UTC datetime."""
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s:
        return None
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def parse_epoch_or_iso_utc(value: Any) -> str | None:
    """Convert Unix epoch seconds (int/float) or timezone-aware ISO-8601 string into canonical UTC ISO-8601."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        fval = float(value)
        if not math.isfinite(fval) or fval <= 0:
            return None
        # Handle millisecond epoch timestamps defensively if > year 3000 in seconds.
        if fval > 32_503_680_000:
            fval = fval / 1000.0
        try:
            dt = datetime.fromtimestamp(fval, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
        return format_utc_iso(dt)
    dt = parse_utc_iso(value)
    if dt is None:
        return None
    return format_utc_iso(dt)


def format_utc_iso(dt: datetime) -> str:
    """Format an aware datetime in canonical UTC ISO-8601 format."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_retry_after_seconds(text: str | None, *, minimum: float = 1.0, maximum: float = 86400.0) -> float | None:
    """Extract a bounded single-line Retry-After duration (including compound durations like '1m30s', '2h 0m 30s', '1 hour, 30 minutes')."""
    if not text or not isinstance(text, str):
        return None
    for prefix_match in _RETRY_AFTER_PREFIX_RE.finditer(text):
        tail = text[prefix_match.end() :].split("\n", 1)[0].split("\r", 1)[0]
        pos = 0
        total = 0.0
        tokens = 0
        saw_bare = False
        valid = True
        while pos < len(tail):
            tok = _RETRY_DURATION_TOKEN_RE.match(tail, pos)
            if not tok:
                break
            try:
                num = float(tok.group(1))
            except (ValueError, TypeError):
                valid = False
                break
            if not math.isfinite(num) or num < 0:
                valid = False
                break
            unit = (tok.group(2) or "").lower()
            mult = _RETRY_UNIT_MULTIPLIERS.get(unit)
            if mult is None:
                valid = False
                break
            if unit == "":
                saw_bare = True
            total += num * mult
            tokens += 1
            pos = tok.end()
            sep = _RETRY_SEP_NEXT_DIGIT_RE.match(tail[pos:])
            if not sep:
                break
            pos += sep.end()
        if valid and tokens > 0 and total > 0.0 and not (tokens > 1 and saw_bare):
            return max(minimum, min(maximum, total))
    return None


def resolve_model_quota_bucket(
    runner: str,
    model: str | None,
    *,
    account_scope: str = DEFAULT_ACCOUNT_SCOPE,
) -> QuotaBucket | None:
    """Explicit, verified model -> QuotaBucket mapping (never guesses unknown providers/models)."""
    clean_runner = (runner or "").strip().lower()
    clean_model = (model or "").strip().lower()

    if clean_runner == "agy":
        if not clean_model:
            return None
        if clean_model.startswith("gemini-") or clean_model == "gemini":
            return QuotaBucket(provider="agy", account_scope=account_scope, limit_id="gemini")
        if (
            clean_model.startswith("claude-")
            or clean_model == "claude"
            or clean_model.startswith("gpt-")
            or clean_model == "gpt"
        ):
            return QuotaBucket(provider="agy", account_scope=account_scope, limit_id="claude_gpt")
        return None

    if clean_runner == "codex":
        # Codex shares the primary `codex` limit bucket across standard Codex models.
        return QuotaBucket(provider="codex", account_scope=account_scope, limit_id="codex")

    return None


def _normalize_text(value: str) -> str:
    return re.sub(r"[\s_-]+", " ", value.strip().lower()).strip()


def _map_agy_group_to_limit_id(group: str) -> str | None:
    norm = _normalize_text(group)
    if norm in ("gemini models", "gemini"):
        return "gemini"
    if norm in (
        "claude and gpt models",
        "claude & gpt models",
        "claude and gpt",
        "claude & gpt",
        "claude / gpt",
        "claude/gpt",
        "claude / gpt models",
        "claude/gpt models",
    ):
        return "claude_gpt"
    return None


def _map_agy_metric_to_window_seconds(metric: str) -> int | None:
    norm = _normalize_text(metric)
    if "five hour" in norm or "5 hour" in norm or "5h" in norm:
        return WINDOW_5H_SECONDS
    if "weekly" in norm or "7 day" in norm or "7d" in norm or "week" in norm:
        return WINDOW_WEEK_SECONDS
    return None


def parse_agy_usage_to_windows(
    usage_rows: Sequence[Mapping[str, Any]] | None,
    *,
    observed_at: str,
    account_scope: str = DEFAULT_ACCOUNT_SCOPE,
    source: str = "agy_cli",
) -> dict[tuple[str, str, str], dict[int, QuotaWindow]]:
    """Parse `agy usage` rows into normalized `(provider, account_scope, limit_id) -> {window_seconds: QuotaWindow}`."""
    result: dict[tuple[str, str, str], dict[int, QuotaWindow]] = {}
    if not usage_rows:
        return result

    for entry in usage_rows:
        if not isinstance(entry, Mapping):
            continue
        group = str(entry.get("group") or "").strip()
        metric = str(entry.get("metric") or "").strip()
        raw_remaining = str(entry.get("remaining") or "").strip()
        raw_reset = entry.get("reset_at")

        limit_id = _map_agy_group_to_limit_id(group)
        window_seconds = _map_agy_metric_to_window_seconds(metric)
        if limit_id is None or window_seconds is None:
            continue

        bucket = QuotaBucket(provider="agy", account_scope=account_scope, limit_id=limit_id)
        parsed_reset: str | None = None
        reset_malformed = False
        if raw_reset is not None and str(raw_reset).strip():
            parsed_reset = parse_epoch_or_iso_utc(raw_reset)
            if parsed_reset is None:
                reset_malformed = True

        low_rem = raw_remaining.lower()
        state: QuotaState
        remaining_pct: float | None = None
        if low_rem == "disabled":
            state = "disabled"
            remaining_pct = None
        else:
            match = _PERCENT_RE.fullmatch(raw_remaining)
            if match:
                val = float(match.group(1))
                if math.isfinite(val) and 0.0 <= val <= 100.0:
                    rounded = round(val, 4)
                    if reset_malformed and rounded >= 100.0:
                        # Never let a malformed reset_at masquerade as an untouched 100% window.
                        state = "unknown"
                        remaining_pct = None
                    else:
                        # Preserve definite remaining_pct < 100% even when reset_at is malformed (P1-12)
                        # so 0%/low-quota hard gates continue blocking; routing marks it refresh_required.
                        state = "known"
                        remaining_pct = rounded
                else:
                    state = "unknown"
                    remaining_pct = None
            else:
                state = "unknown"
                remaining_pct = None

        win = QuotaWindow(
            window_seconds=window_seconds,
            remaining_pct=remaining_pct,
            reset_at=parsed_reset,
            observed_at=observed_at,
            state=state,
            source=source,
        )
        result.setdefault(bucket.key, {})[window_seconds] = win

    return result


def _map_codex_window_minutes(window_minutes: Any) -> int | None:
    if isinstance(window_minutes, bool) or not isinstance(window_minutes, (int, float)):
        return None
    mins = int(round(float(window_minutes)))
    if mins == 300:
        return WINDOW_5H_SECONDS
    if mins == 10080:
        return WINDOW_WEEK_SECONDS
    return None


def _parse_codex_window_obj(
    win_obj: Any,
    *,
    observed_at: str,
    source: str,
) -> QuotaWindow | None:
    if not isinstance(win_obj, Mapping):
        return None
    window_seconds = _map_codex_window_minutes(win_obj.get("window_minutes"))
    if window_seconds is None:
        return None

    raw_used = win_obj.get("used_percent")
    if raw_used is None or isinstance(raw_used, bool):
        return None
    try:
        used_val = float(raw_used)
    except (ValueError, TypeError):
        return None
    if not math.isfinite(used_val) or used_val < 0.0 or used_val > 100.0:
        return None

    raw_reset = win_obj.get("resets_at") if "resets_at" in win_obj else win_obj.get("reset_at")
    parsed_reset: str | None = None
    if raw_reset is not None and str(raw_reset).strip() != "":
        parsed_reset = parse_epoch_or_iso_utc(raw_reset)

    # Preserve definite remaining_pct even if reset_at is missing/malformed (P1-12).
    remaining_pct = round(max(0.0, min(100.0, 100.0 - used_val)), 4)
    return QuotaWindow(
        window_seconds=window_seconds,
        remaining_pct=remaining_pct,
        reset_at=parsed_reset,
        observed_at=observed_at,
        state="known",
        source=source,
    )


def _iter_safe_session_jsonl_files(
    sessions_roots: Sequence[Path],
    *,
    max_files: int,
    max_file_bytes: int,
    cutoff_epoch: float | None,
) -> list[tuple[float, Path]]:
    """Bounded, symlink-safe discovery of `sessions/**/*.jsonl` files (newest first)."""
    candidates: list[tuple[float, Path]] = []
    seen_real: set[tuple[int, int]] = set()

    for root in sessions_roots:
        try:
            root_st = os.lstat(str(root))
        except OSError:
            continue
        if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
            continue

        # Iterative directory walk skipping symlinks at every level.
        stack: list[Path] = [root]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                            elif entry.is_file(follow_symlinks=False) and entry.name.endswith(".jsonl"):
                                st = entry.stat(follow_symlinks=False)
                                if not stat.S_ISREG(st.st_mode):
                                    continue
                                if st.st_size <= 0 or st.st_size > max_file_bytes:
                                    continue
                                if cutoff_epoch is not None and st.st_mtime < cutoff_epoch:
                                    continue
                                dev_ino = (st.st_dev, st.st_ino)
                                if dev_ino in seen_real:
                                    continue
                                seen_real.add(dev_ino)
                                candidates.append((st.st_mtime, Path(entry.path)))
                        except OSError:
                            continue
            except OSError:
                continue

    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[: max(1, int(max_files))]


def discover_codex_sessions_roots(
    *,
    codex_source_dir: Path | None = None,
    codex_home_root: Path | None = None,
) -> list[Path]:
    """Return authorized local `sessions/` directories for read-only Codex rate-limit telemetry."""
    roots: list[Path] = []
    if codex_source_dir is not None:
        cand = codex_source_dir / "sessions"
        if cand.is_dir() and not cand.is_symlink():
            roots.append(cand)
    if codex_home_root is not None and codex_home_root.is_dir() and not codex_home_root.is_symlink():
        # Layout: <codex_home_root>/<policy_domain>/<proj_hash>/sessions
        try:
            for domain_entry in os.scandir(codex_home_root):
                if domain_entry.is_symlink() or not domain_entry.is_dir(follow_symlinks=False):
                    continue
                for proj_entry in os.scandir(domain_entry.path):
                    if proj_entry.is_symlink() or not proj_entry.is_dir(follow_symlinks=False):
                        continue
                    sess_dir = Path(proj_entry.path) / "sessions"
                    if sess_dir.is_dir() and not sess_dir.is_symlink():
                        roots.append(sess_dir)
        except OSError:
            pass
    return roots


def collect_codex_quota_snapshots(
    sessions_roots: Sequence[Path],
    *,
    account_scope: str = DEFAULT_ACCOUNT_SCOPE,
    max_files: int = DEFAULT_CODEX_MAX_FILES,
    max_file_bytes: int = DEFAULT_CODEX_MAX_FILE_BYTES,
    max_scan_age_days: int = DEFAULT_CODEX_MAX_SCAN_AGE_DAYS,
    now: datetime | None = None,
    source: str = "codex_session_jsonl",
) -> dict[tuple[str, str, str], dict[int, QuotaWindow]]:
    """Read-only collection of Codex `token_count` `rate_limits` events from `sessions/**/*.jsonl`.

    Never reads auth.json/config.toml and never exposes session prompt/message text.
    Ignores records where both `primary` and `secondary` are null (e.g., empty `premium` records).
    """
    ref_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    cutoff_epoch: float | None = None
    if max_scan_age_days > 0:
        cutoff_epoch = (ref_now - timedelta(days=max_scan_age_days)).timestamp()

    files = _iter_safe_session_jsonl_files(
        sessions_roots,
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        cutoff_epoch=cutoff_epoch,
    )

    # Track best (observed_dt, file_mtime, line_idx, QuotaWindow) per (bucket_key, window_seconds).
    best: dict[tuple[tuple[str, str, str], int], tuple[datetime, float, int, QuotaWindow]] = {}
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)

    for mtime, path in files:
        fallback_dt = datetime.fromtimestamp(mtime, tz=timezone.utc)
        fallback_iso = format_utc_iso(fallback_dt)
        fd: int | None = None
        try:
            fd = os.open(str(path), open_flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_file_bytes:
                os.close(fd)
                fd = None
                continue
            with os.fdopen(fd, "rb") as fh:
                fd = None
                line_idx = 0
                while True:
                    raw_line = fh.readline(DEFAULT_CODEX_MAX_LINE_BYTES + 1)
                    if not raw_line:
                        break
                    line_idx += 1
                    if len(raw_line) > DEFAULT_CODEX_MAX_LINE_BYTES:
                        # Skip oversized line without allocating unbounded memory.
                        if not raw_line.endswith(b"\n"):
                            while True:
                                chunk = fh.readline(65536)
                                if not chunk or chunk.endswith(b"\n"):
                                    break
                        continue
                    # Fast byte-level prefilter to avoid JSON-parsing prompt/assistant messages.
                    if b'"token_count"' not in raw_line or b'"rate_limits"' not in raw_line:
                        continue
                    try:
                        obj = json.loads(raw_line.decode("utf-8", errors="strict"))
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                        continue
                    if not isinstance(obj, dict) or obj.get("type") != "event_msg":
                        continue
                    payload = obj.get("payload")
                    if not isinstance(payload, dict) or payload.get("type") != "token_count":
                        continue
                    rate_limits = payload.get("rate_limits")
                    if not isinstance(rate_limits, dict):
                        continue

                    primary = rate_limits.get("primary")
                    secondary = rate_limits.get("secondary")
                    # Ignore records where both windows are null (e.g., empty `premium` records).
                    if primary is None and secondary is None:
                        continue

                    raw_limit_id = rate_limits.get("limit_id")
                    if isinstance(raw_limit_id, str) and raw_limit_id.strip():
                        limit_id = raw_limit_id.strip().lower()
                    else:
                        limit_id = "codex"

                    obs_dt = parse_utc_iso(obj.get("timestamp")) or fallback_dt
                    # Reject future-dated telemetry beyond bounded clock skew (R2-P1-08).
                    if obs_dt > ref_now + timedelta(seconds=MAX_TELEMETRY_FUTURE_SKEW_SECONDS):
                        continue
                    obs_iso = format_utc_iso(obs_dt)
                    bucket = QuotaBucket(provider="codex", account_scope=account_scope, limit_id=limit_id)

                    for raw_win in (primary, secondary):
                        win = _parse_codex_window_obj(raw_win, observed_at=obs_iso, source=source)
                        if win is None:
                            continue
                        slot = (bucket.key, win.window_seconds)
                        rank = (obs_dt, mtime, line_idx)
                        prev = best.get(slot)
                        if prev is None or rank > (prev[0], prev[1], prev[2]):
                            best[slot] = (obs_dt, mtime, line_idx, win)
        except OSError:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            continue

    result: dict[tuple[str, str, str], dict[int, QuotaWindow]] = {}
    for (bucket_key, win_sec), (_obs_dt, _mtime, _line_idx, win) in best.items():
        result.setdefault(bucket_key, {})[win_sec] = win
    return result
