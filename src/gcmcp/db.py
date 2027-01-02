"""SQLite WAL task queue, file_tasks state machine, zero-I/O transactions, and crash recovery for GCmcp."""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import threading
import time
from urllib.parse import quote as url_quote
import uuid
from typing import Any, Iterator

from gcmcp import config, quota, routing, wake

MIN_SQLITE_VERSION = (3, 35, 0)
TASK_ID_RE = re.compile(r"^task_\d+_[0-9a-f]{8}$")
VALID_STATUSES = ("pending", "running", "done", "failed", "cancelled")
TERMINAL_STATUSES = ("done", "failed", "cancelled")
VALID_MODES = ("read_only", "workspace", "full")
VALID_APPROVAL_MODES = ("default", "auto")
MAX_LOG_SLICE_BYTES = 65536
PRUNE_DELETE_BATCH_SIZE = 500

FILE_TERMINAL_STATES = frozenset(
    {
        "read_ok",
        "dry_run_ok",
        "noop",
        "applied",
        "applied_durability_unknown",
        "outcome_unknown",
        "failed",
        "cancelled",
    }
)


class SessionBindingConflictError(ValueError):
    """Raised when a session_id conflicts with an existing permanent (runner, project_root, policy_domain) binding."""


class SessionBindingVerificationError(RuntimeError):
    """Raised when a session binding cannot be safely verified or normalized (e.g. path probe failure)."""


class IdempotencyConflictError(ValueError):
    """Raised when a reused client_request_id conflicts on runner or request_digest."""


class _BindingSnapshotStale(Exception):
    """Internal signal to retry precomputed binding validation when DB changed concurrently."""


_INIT_LOCK = threading.Lock()
_INITIALIZED_BUS_DIRS: set[str] = set()

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    runner TEXT NOT NULL,
    group_id TEXT,
    parent_task_id TEXT,
    client_request_id TEXT,
    request_digest TEXT,
    mutex_key TEXT,
    cwd TEXT NOT NULL,
    project_root TEXT NOT NULL,
    prompt TEXT NOT NULL,
    mode TEXT NOT NULL,
    approval_mode TEXT NOT NULL DEFAULT 'default',
    model TEXT,
    effort TEXT,
    session_id TEXT,
    read_only INTEGER NOT NULL DEFAULT 0,
    read_only_downgraded INTEGER NOT NULL DEFAULT 0,
    read_only_reason TEXT,
    write_policy TEXT NOT NULL DEFAULT '',
    effective_write_policy TEXT,
    timeout_seconds INTEGER,
    status TEXT NOT NULL,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    worker_pid INTEGER,
    child_pgid INTEGER,
    exit_code INTEGER,
    summary TEXT,
    git_diff_stat TEXT,
    token_usage_json TEXT,
    denied_actions_json TEXT,
    failure_class TEXT,
    timeout_reason TEXT,
    log_path TEXT NOT NULL,
    live_activity TEXT,
    routing_decision_json TEXT,
    routing_intent_digest TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    updated_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_tasks_status_runner_created
    ON tasks(status, runner, created_at);

CREATE INDEX IF NOT EXISTS idx_tasks_group_created
    ON tasks(group_id, created_at);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_client_request_id
    ON tasks(client_request_id)
    WHERE client_request_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_tasks_session_binding
    ON tasks(session_id, runner, project_root)
    WHERE session_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS session_bindings (
    session_id TEXT PRIMARY KEY,
    runner TEXT NOT NULL,
    project_root TEXT NOT NULL,
    policy_domain TEXT NOT NULL DEFAULT 'restricted',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS file_tasks (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    op TEXT NOT NULL CHECK (op IN ('read', 'patch')),
    target_path TEXT NOT NULL,
    canonical_root TEXT,
    root_dev INTEGER,
    root_ino INTEGER,
    parent_dev INTEGER,
    parent_ino INTEGER,
    rel_dir_path TEXT,
    dry_run INTEGER NOT NULL DEFAULT 0 CHECK (dry_run IN (0, 1)),
    request_json TEXT NOT NULL,
    file_state TEXT NOT NULL CHECK (
        file_state IN (
            'queued', 'ready', 'reading', 'dry_running', 'preparing', 'committing',
            'read_ok', 'dry_run_ok', 'noop', 'applied',
            'applied_durability_unknown', 'outcome_unknown', 'failed', 'cancelled'
        )
    ),
    cleanup_status TEXT NOT NULL DEFAULT 'none' CHECK (
        cleanup_status IN ('none', 'pending', 'cleaned', 'skipped_unverified', 'failed')
    ),
    timeout_requested INTEGER NOT NULL DEFAULT 0 CHECK (timeout_requested IN (0, 1)),
    expected_sha256 TEXT,
    old_sha256 TEXT,
    new_sha256 TEXT,
    tmp_name TEXT,
    tmp_dev INTEGER,
    tmp_ino INTEGER,
    tmp_ctime_ns INTEGER,
    tmp_size INTEGER,
    target_dev INTEGER,
    target_ino INTEGER,
    prepared_result_json TEXT,
    result_json TEXT,
    deadline_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_file_tasks_state_deadline
    ON file_tasks(file_state, deadline_ms)
    WHERE file_state IN ('queued', 'ready', 'reading', 'dry_running', 'preparing', 'committing');

CREATE INDEX IF NOT EXISTS idx_file_tasks_cleanup_pending
    ON file_tasks(cleanup_status)
    WHERE cleanup_status = 'pending';

CREATE TABLE IF NOT EXISTS quota_snapshots (
    provider TEXT NOT NULL,
    account_scope TEXT NOT NULL DEFAULT 'default',
    limit_id TEXT NOT NULL,
    window_seconds INTEGER NOT NULL,
    remaining_pct REAL,
    reset_at TEXT,
    observed_at TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('known', 'disabled', 'unknown')),
    source TEXT NOT NULL,
    observation_version INTEGER NOT NULL DEFAULT 1,
    last_known_exhausted INTEGER NOT NULL DEFAULT 0 CHECK (last_known_exhausted IN (0, 1)),
    exhausted_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (provider, account_scope, limit_id, window_seconds)
);

CREATE TABLE IF NOT EXISTS quota_reservations (
    task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    account_scope TEXT NOT NULL DEFAULT 'default',
    limit_id TEXT NOT NULL,
    cost_5h REAL NOT NULL,
    cost_week REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'awaiting_reconcile', 'released')),
    baseline_observed_at TEXT,
    baseline_version INTEGER NOT NULL DEFAULT 0,
    baseline_version_5h INTEGER NOT NULL DEFAULT 0,
    baseline_version_week INTEGER NOT NULL DEFAULT 0,
    reconciled_5h INTEGER NOT NULL DEFAULT 0,
    reconciled_week INTEGER NOT NULL DEFAULT 0,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    released_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_quota_reservations_bucket_status
    ON quota_reservations(provider, account_scope, limit_id, status)
    WHERE status IN ('active', 'awaiting_reconcile');

CREATE TABLE IF NOT EXISTS route_cooldowns (
    provider TEXT NOT NULL,
    account_scope TEXT NOT NULL DEFAULT 'default',
    limit_id TEXT NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('rate_limited', 'quota_exhausted', 'auth_error')),
    until_at TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 1,
    auth_error_active INTEGER NOT NULL DEFAULT 0 CHECK (auth_error_active IN (0, 1)),
    auth_error_updated_at TEXT,
    timed_reason TEXT CHECK (timed_reason IS NULL OR timed_reason IN ('rate_limited', 'quota_exhausted')),
    timed_until_at TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (provider, account_scope, limit_id)
);
"""


def check_sqlite_version() -> None:
    if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:
        raise RuntimeError(
            f"SQLite >= {'.'.join(map(str, MIN_SQLITE_VERSION))} is required, "
            f"found {sqlite3.sqlite_version}"
        )


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def now_ms() -> int:
    return int(time.time() * 1000)


def generate_task_id() -> str:
    return f"task_{int(time.time())}_{uuid.uuid4().hex[:8]}"


def is_valid_task_id(task_id: str | None) -> bool:
    return bool(isinstance(task_id, str) and TASK_ID_RE.match(task_id))


def get_bus_dir(bus_dir: str | Path | None = None) -> Path:
    return config.get_bus_dir(bus_dir)


def get_db_path(bus_dir: str | Path | None = None) -> Path:
    return get_bus_dir(bus_dir) / "bus.db"


def get_logs_dir(bus_dir: str | Path | None = None) -> Path:
    return get_bus_dir(bus_dir) / "logs"


def get_capabilities_path(bus_dir: str | Path | None = None) -> Path:
    return get_bus_dir(bus_dir) / "capabilities.json"


def _sanitize_utf8_text(val: str | None) -> str | None:
    """Replace lone UTF-16 surrogates so SQLite UTF-8 binding never raises UnicodeEncodeError."""
    if val is None:
        return None
    return val.encode("utf-8", errors="replace").decode("utf-8")


def resolve_project_root(cwd: str | Path) -> str:
    """Resolve canonical project root using shared pure-Python `.git` upward scan (no git subprocess)."""
    return str(config.find_git_project_root(cwd))


def resolve_mutex_key(cwd: str | Path, project_root: str | Path | None = None) -> str:
    """Per-project mutual exclusion key (case-normalized according to volume case sensitivity)."""
    if project_root:
        return config.path_comparison_key(project_root)
    return config.path_comparison_key(resolve_project_root(cwd))


def compute_request_digest(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_default_file_result(
    *,
    op: str,
    path: str,
    dry_run: bool,
    file_state: str,
    cleanup_status: str = "none",
    error_detail: str | None = None,
    ok: bool | None = None,
    applied: bool | None = None,
) -> dict[str, Any]:
    """Build a schema-complete `file_result` payload with fixed keys for read or patch."""
    base: dict[str, Any] = {
        "op": op,
        "ok": ok,
        "applied": applied,
        "file_state": file_state,
        "path": path,
        "dry_run": bool(dry_run),
        "cleanup_status": cleanup_status,
        "error_detail": error_detail,
    }
    if op == "read":
        base.update(
            {
                "content": None,
                "start_line": None,
                "end_line": None,
                "bytes_returned": None,
                "line_truncated": None,
                "eof": None,
                "next_cursor": None,
                "sha256": None,
                "file_size": None,
            }
        )
    else:
        base.update(
            {
                "old_sha256": None,
                "new_sha256": None,
                "replacements_count": None,
                "bytes_before": None,
                "bytes_after": None,
                "diff_preview": None,
                "diff_truncated": None,
            }
        )
    return base


@contextmanager
def _db_conn(
    bus_dir: str | Path | None = None,
    *,
    timeout: float = 15.0,
    busy_timeout_ms: int = 15000,
) -> Iterator[sqlite3.Connection]:
    resolved_bus = get_bus_dir(bus_dir)
    resolved_bus.mkdir(parents=True, exist_ok=True)
    db_path = resolved_bus / "bus.db"
    eff_timeout = max(0.05, min(float(timeout), max(0.05, float(busy_timeout_ms) / 1000.0 + 1.0)))
    conn = sqlite3.connect(str(db_path), timeout=eff_timeout, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(f"PRAGMA busy_timeout={max(1, int(busy_timeout_ms))};")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        yield conn
    finally:
        conn.close()


@contextmanager
def _db_conn_readonly(
    bus_dir: str | Path | None = None,
    *,
    timeout: float = 5.0,
    busy_timeout_ms: int = 5000,
) -> Iterator[sqlite3.Connection]:
    """Open an existing bus.db strictly read-only via SQLite URI mode=ro (no mkdir, no write PRAGMAs, never immutable=1)."""
    resolved_bus = get_bus_dir(bus_dir)
    db_path = resolved_bus / "bus.db"
    uri = f"file:{url_quote(str(db_path), safe='/')}?mode=ro"
    eff_timeout = max(0.05, min(float(timeout), max(0.05, float(busy_timeout_ms) / 1000.0 + 1.0)))
    conn = sqlite3.connect(uri, uri=True, timeout=eff_timeout, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute(f"PRAGMA busy_timeout={max(1, int(busy_timeout_ms))};")
        conn.execute("PRAGMA query_only=ON;")
        yield conn
    finally:
        conn.close()


def open_wal_keepalive_conn(bus_dir: str | Path | None = None) -> sqlite3.Connection:
    """Open a long-lived read-only connection to keep WAL/SHM files present while Worker is idle."""
    resolved_bus = get_bus_dir(bus_dir)
    db_path = resolved_bus / "bus.db"
    conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
    try:
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA query_only=ON;")
        conn.execute("SELECT 1 FROM sqlite_master LIMIT 1;").fetchone()
    except Exception:
        conn.close()
        raise
    return conn


_VALID_WAL_CHECKPOINT_MODES = frozenset({"PASSIVE", "FULL", "RESTART", "TRUNCATE"})


def checkpoint_wal(
    *,
    bus_dir: str | Path | None = None,
    mode: str = "TRUNCATE",
    busy_timeout_ms: int = 1000,
) -> dict[str, int]:
    """Run `PRAGMA wal_checkpoint(<mode>)` safely; degrades once to PASSIVE if TRUNCATE is busy."""
    if not isinstance(mode, str):
        raise ValueError(f"Invalid WAL checkpoint mode: {mode!r}")
    mode_upper = mode.strip().upper()
    if mode_upper not in _VALID_WAL_CHECKPOINT_MODES:
        raise ValueError(f"Invalid WAL checkpoint mode: {mode!r}")
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return {"busy": 0, "log": 0, "checkpointed": 0}
    try:
        with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
            row = conn.execute(f"PRAGMA wal_checkpoint({mode_upper});").fetchone()
            busy, log, checkpointed = (int(row[0]), int(row[1]), int(row[2])) if row is not None else (0, 0, 0)
            if busy != 0 and mode_upper == "TRUNCATE":
                fb_row = conn.execute("PRAGMA wal_checkpoint(PASSIVE);").fetchone()
                if fb_row is not None:
                    busy, log, checkpointed = int(fb_row[0]), int(fb_row[1]), int(fb_row[2])
            return {"busy": busy, "log": log, "checkpointed": checkpointed}
    except sqlite3.Error:
        return {"busy": 1, "log": -1, "checkpointed": -1}


def _infer_legacy_policy_domain(
    b_runner: str,
    b_proj_key: str,
    task_rows: list[tuple[str, str, str | None]],
) -> str:
    if not task_rows:
        return "unknown"
    domains: set[str] = set()
    for tr_runner, tr_proj_root, eff_raw in task_rows:
        try:
            tr_proj_key = config.path_comparison_key(tr_proj_root)
        except (OSError, RuntimeError):
            return "unknown"
        if tr_runner != b_runner or tr_proj_key != b_proj_key:
            return "unknown"
        eff = (eff_raw or "").strip().lower()
        if eff == "host":
            domains.add("host")
        elif eff in ("readonly", "workspace"):
            domains.add("restricted")
        else:
            domains.add("unknown")
    if len(domains) == 1 and "unknown" not in domains:
        return next(iter(domains))
    return "unknown"


def init_db(bus_dir: str | Path | None = None, *, enforce_local_fs: bool = False) -> Path:
    """Concurrency-safe 3-stage schema initialization and zero-I/O-in-tx backfill convergence."""
    check_sqlite_version()
    resolved_bus = get_bus_dir(bus_dir)
    if enforce_local_fs:
        is_net, fstype = config.is_network_filesystem(resolved_bus)
        if is_net:
            raise RuntimeError(
                f"Refusing SQLite WAL bus_dir on network filesystem ({fstype}): {resolved_bus}. "
                "Use a local filesystem directory or set GCMCP_ALLOW_NETWORK_FS=1 to override."
            )
    resolved_bus.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(resolved_bus, 0o700)
    except OSError:
        pass
    get_logs_dir(resolved_bus).mkdir(parents=True, exist_ok=True)

    # Stage 1: WAL + idempotent table creation (retry on concurrent init_db lock contention).
    with _db_conn(resolved_bus) as conn:
        for attempt in range(20):
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.executescript(SCHEMA_SQL)
                break
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if attempt < 19 and ("locked" in msg or "busy" in msg):
                    time.sleep(0.05)
                    continue
                raise

        # Stage 2: Under BEGIN IMMEDIATE, inspect PRAGMA table_info and add any missing columns.
        conn.execute("BEGIN IMMEDIATE;")
        try:
            sb_info = conn.execute("PRAGMA table_info(session_bindings);").fetchall()
            sb_cols = {str(r["name"]): r for r in sb_info}
            if "policy_domain" not in sb_cols:
                # Pre-Phase-2 legacy DB: add nullable transition column to distinguish
                # unbackfilled rows (IS NULL) from already fail-closed rows (= 'unknown').
                conn.execute("ALTER TABLE session_bindings ADD COLUMN policy_domain TEXT;")

            task_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(tasks);").fetchall()}
            if "request_digest" not in task_cols:
                conn.execute("ALTER TABLE tasks ADD COLUMN request_digest TEXT;")
            if "mutex_key" not in task_cols:
                conn.execute("ALTER TABLE tasks ADD COLUMN mutex_key TEXT;")
            if "timeout_reason" not in task_cols:
                conn.execute("ALTER TABLE tasks ADD COLUMN timeout_reason TEXT;")
            if "routing_decision_json" not in task_cols:
                conn.execute("ALTER TABLE tasks ADD COLUMN routing_decision_json TEXT;")
            if "routing_intent_digest" not in task_cols:
                conn.execute("ALTER TABLE tasks ADD COLUMN routing_intent_digest TEXT;")

            res_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(quota_reservations);").fetchall()}
            if res_cols:
                if "baseline_version_5h" not in res_cols:
                    conn.execute("ALTER TABLE quota_reservations ADD COLUMN baseline_version_5h INTEGER NOT NULL DEFAULT 0;")
                if "baseline_version_week" not in res_cols:
                    conn.execute("ALTER TABLE quota_reservations ADD COLUMN baseline_version_week INTEGER NOT NULL DEFAULT 0;")
                if "reconciled_5h" not in res_cols:
                    conn.execute("ALTER TABLE quota_reservations ADD COLUMN reconciled_5h INTEGER NOT NULL DEFAULT 0;")
                if "reconciled_week" not in res_cols:
                    conn.execute("ALTER TABLE quota_reservations ADD COLUMN reconciled_week INTEGER NOT NULL DEFAULT 0;")
                if "completed_at" not in res_cols:
                    conn.execute("ALTER TABLE quota_reservations ADD COLUMN completed_at TEXT;")

            snap_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(quota_snapshots);").fetchall()}
            if snap_cols:
                if "exhausted_at" not in snap_cols:
                    conn.execute("ALTER TABLE quota_snapshots ADD COLUMN exhausted_at TEXT;")
                conn.execute(
                    "UPDATE quota_snapshots SET exhausted_at = COALESCE(exhausted_at, updated_at, observed_at) WHERE last_known_exhausted = 1 AND exhausted_at IS NULL;"
                )
                now_init_dt = datetime.now(timezone.utc)
                init_future_cutoff = now_init_dt + timedelta(seconds=quota.MAX_TELEMETRY_FUTURE_SKEW_SECONDS)
                q_rows = conn.execute(
                    """
                    SELECT provider, account_scope, limit_id, window_seconds,
                           observed_at, updated_at, last_known_exhausted, exhausted_at
                    FROM quota_snapshots
                    WHERE source != 'quarantined_future_telemetry';
                    """
                ).fetchall()
                for qr in q_rows:
                    obs_dt = quota.parse_utc_iso(qr["observed_at"])
                    upd_dt = quota.parse_utc_iso(qr["updated_at"])
                    is_future = False
                    if obs_dt is not None:
                        if obs_dt > init_future_cutoff:
                            is_future = True
                        elif upd_dt is not None and obs_dt > upd_dt + timedelta(seconds=quota.MAX_TELEMETRY_FUTURE_SKEW_SECONDS):
                            is_future = True
                    if is_future:
                        safe_obs = (
                            str(qr["updated_at"])
                            if (upd_dt is not None and upd_dt <= init_future_cutoff)
                            else quota.format_utc_iso(now_init_dt)
                        )
                        new_exh_at = qr["exhausted_at"]
                        if int(qr["last_known_exhausted"] or 0) == 1:
                            exh_dt = quota.parse_utc_iso(qr["exhausted_at"]) if qr["exhausted_at"] else None
                            if (
                                exh_dt is None
                                or exh_dt > init_future_cutoff
                                or (upd_dt is not None and exh_dt > upd_dt + timedelta(seconds=quota.MAX_TELEMETRY_FUTURE_SKEW_SECONDS))
                            ):
                                new_exh_at = safe_obs
                        conn.execute(
                            """
                            UPDATE quota_snapshots
                            SET state = 'unknown',
                                remaining_pct = NULL,
                                reset_at = NULL,
                                source = 'quarantined_future_telemetry',
                                observed_at = ?,
                                exhausted_at = ?,
                                updated_at = ?
                            WHERE provider = ? AND account_scope = ? AND limit_id = ? AND window_seconds = ?;
                            """,
                            (
                                safe_obs,
                                new_exh_at,
                                safe_obs,
                                qr["provider"],
                                qr["account_scope"],
                                qr["limit_id"],
                                qr["window_seconds"],
                            ),
                        )

            cd_cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(route_cooldowns);").fetchall()}
            if cd_cols:
                if "auth_error_active" not in cd_cols:
                    conn.execute("ALTER TABLE route_cooldowns ADD COLUMN auth_error_active INTEGER NOT NULL DEFAULT 0;")
                if "auth_error_updated_at" not in cd_cols:
                    conn.execute("ALTER TABLE route_cooldowns ADD COLUMN auth_error_updated_at TEXT;")
                if "timed_reason" not in cd_cols:
                    conn.execute("ALTER TABLE route_cooldowns ADD COLUMN timed_reason TEXT;")
                if "timed_until_at" not in cd_cols:
                    conn.execute("ALTER TABLE route_cooldowns ADD COLUMN timed_until_at TEXT;")
                conn.execute(
                    "UPDATE route_cooldowns SET auth_error_active = 1, auth_error_updated_at = COALESCE(auth_error_updated_at, updated_at) WHERE reason = 'auth_error' AND auth_error_active = 0;"
                )
                conn.execute(
                    "UPDATE route_cooldowns SET timed_reason = reason, timed_until_at = until_at WHERE reason IN ('rate_limited', 'quota_exhausted') AND timed_reason IS NULL;"
                )

            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    # Stage 3: Outside write transactions, snapshot and compute backfills, then conditionally write back.
    with _db_conn(resolved_bus) as conn:
        meta_row = conn.execute("SELECT value FROM schema_meta WHERE key = 'backfill_v3_done';").fetchone()
        backfill_done = bool(meta_row and str(meta_row["value"]) == "1")
        sb_info = conn.execute("PRAGMA table_info(session_bindings);").fetchall()
        pd_col = next((r for r in sb_info if str(r["name"]) == "policy_domain"), None)
        pd_is_nullable = bool(pd_col is not None and int(pd_col["notnull"]) == 0)

        if not backfill_done or pd_is_nullable:
            # Snapshot 1: session_bindings WHERE policy_domain IS NULL (never re-evaluate 'unknown').
            null_bindings = conn.execute(
                "SELECT session_id, runner, project_root FROM session_bindings WHERE policy_domain IS NULL;"
            ).fetchall()
            sb_updates: list[tuple[str, str]] = []
            for b in null_bindings:
                sid = str(b["session_id"])
                b_runner = str(b["runner"])
                try:
                    b_proj_key = config.path_comparison_key(str(b["project_root"]))
                except (OSError, RuntimeError):
                    sb_updates.append(("unknown", sid))
                    continue
                t_rows = conn.execute(
                    """
                    SELECT runner, project_root, effective_write_policy
                    FROM tasks
                    WHERE session_id = ?
                      AND started_at IS NOT NULL
                      AND status IN ('done', 'failed', 'cancelled')
                      AND COALESCE(failure_class, '') NOT IN (
                          'protocol_error', 'crash_recovery', 'io_error', 'runtime_error', 'policy_denied', 'validation_error'
                      );
                    """,
                    (sid,),
                ).fetchall()
                inferred = _infer_legacy_policy_domain(
                    b_runner,
                    b_proj_key,
                    [(str(r["runner"]), str(r["project_root"]), r["effective_write_policy"]) for r in t_rows],
                )
                sb_updates.append((inferred, sid))

            # Snapshot 2: non-queued tasks WHERE mutex_key IS NULL (exclude runner='file' AND file_state='queued').
            null_mutex_rows = conn.execute(
                """
                SELECT t.id, t.project_root, t.status
                FROM tasks t
                LEFT JOIN file_tasks f ON f.task_id = t.id
                WHERE t.mutex_key IS NULL
                  AND NOT (t.runner = 'file' AND COALESCE(f.file_state, 'queued') = 'queued');
                """
            ).fetchall()
            mutex_updates: list[tuple[str, str]] = []
            for r in null_mutex_rows:
                tid = str(r["id"])
                proot = str(r["project_root"] or "")
                if not proot:
                    continue
                try:
                    mkey = config.path_comparison_key(proot)
                    mutex_updates.append((mkey, tid))
                except (OSError, RuntimeError):
                    if str(r["status"]) in TERMINAL_STATUSES:
                        mutex_updates.append((proot.rstrip("/").lower() or "/", tid))

            # Conditional write-back + table rebuild convergence under BEGIN IMMEDIATE.
            conn.execute("BEGIN IMMEDIATE;")
            try:
                for inferred, sid in sb_updates:
                    conn.execute(
                        "UPDATE session_bindings SET policy_domain = ? WHERE session_id = ? AND policy_domain IS NULL;",
                        (inferred, sid),
                    )
                for mkey, tid in mutex_updates:
                    conn.execute(
                        "UPDATE tasks SET mutex_key = ? WHERE id = ? AND mutex_key IS NULL;",
                        (mkey, tid),
                    )

                rem_null_sb = int(
                    conn.execute("SELECT COUNT(*) FROM session_bindings WHERE policy_domain IS NULL;").fetchone()[0]
                )
                sb_info_now = conn.execute("PRAGMA table_info(session_bindings);").fetchall()
                pd_col_now = next((r for r in sb_info_now if str(r["name"]) == "policy_domain"), None)
                if rem_null_sb == 0 and pd_col_now is not None and int(pd_col_now["notnull"]) == 0:
                    conn.execute(
                        """
                        CREATE TABLE session_bindings__new (
                            session_id TEXT PRIMARY KEY,
                            runner TEXT NOT NULL,
                            project_root TEXT NOT NULL,
                            policy_domain TEXT NOT NULL DEFAULT 'restricted',
                            created_at TEXT NOT NULL
                        );
                        """
                    )
                    conn.execute(
                        """
                        INSERT INTO session_bindings__new (session_id, runner, project_root, policy_domain, created_at)
                        SELECT session_id, runner, project_root, policy_domain, created_at
                        FROM session_bindings;
                        """
                    )
                    conn.execute("DROP TABLE session_bindings;")
                    conn.execute("ALTER TABLE session_bindings__new RENAME TO session_bindings;")

                rem_null_tasks = int(
                    conn.execute(
                        """
                        SELECT COUNT(*)
                        FROM tasks t
                        LEFT JOIN file_tasks f ON f.task_id = t.id
                        WHERE t.mutex_key IS NULL
                          AND NOT (t.runner = 'file' AND COALESCE(f.file_state, 'queued') = 'queued');
                        """
                    ).fetchone()[0]
                )
                if rem_null_sb == 0 and rem_null_tasks == 0:
                    conn.execute(
                        "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('backfill_v3_done', '1');"
                    )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    with _INIT_LOCK:
        _INITIALIZED_BUS_DIRS.add(str(resolved_bus))
    return resolved_bus / "bus.db"


def _ensure_db_initialized(resolved_bus: Path) -> None:
    key = str(resolved_bus)
    db_file = resolved_bus / "bus.db"
    with _INIT_LOCK:
        if key in _INITIALIZED_BUS_DIRS and db_file.is_file():
            return
    init_db(resolved_bus)


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    d["read_only"] = bool(d.get("read_only"))
    d["read_only_downgraded"] = bool(d.get("read_only_downgraded"))
    d["cancel_requested"] = bool(d.get("cancel_requested"))
    for src_key, dst_key in (
        ("token_usage_json", "token_usage"),
        ("denied_actions_json", "denied_actions"),
        ("routing_decision_json", "routing_decision"),
    ):
        raw = d.pop(src_key, None)
        if raw:
            try:
                d[dst_key] = json.loads(raw)
            except json.JSONDecodeError:
                d[dst_key] = None
        else:
            d[dst_key] = None
    return d


def derive_policy_domain(
    mode: str | None = None,
    write_policy: str | None = None,
    effective_write_policy: str | None = None,
) -> str:
    """Map task mode / write policy to its session isolation domain ('restricted' | 'host')."""
    eff = (effective_write_policy or "").strip().lower()
    if eff == "host":
        return "host"
    if eff in ("readonly", "workspace"):
        return "restricted"
    wp = (write_policy or "").strip().lower()
    if wp == "host" or (mode or "").strip().lower() == "full":
        return "host"
    return "restricted"


# --- Zero-I/O-in-TX BindingPrecomputation ---

@dataclass(frozen=True)
class ExistingBindingSnapshot:
    runner: str
    raw_project_root: str
    canonical_root: str
    comparison_key: str
    policy_domain: str | None


@dataclass(frozen=True)
class LegacyBindingSnapshot:
    task_count: int
    ambiguous: bool
    runner: str | None
    canonical_root: str | None
    comparison_key: str | None
    policy_domain: str | None


@dataclass(frozen=True)
class BindingPrecomputation:
    session_id: str
    requested_canonical_root: str
    requested_key: str
    existing: ExistingBindingSnapshot | None
    legacy: LegacyBindingSnapshot | None


def _precompute_binding(
    resolved_bus: Path,
    session_id: str,
    project_root: str,
    *,
    busy_timeout_ms: int = 15000,
) -> BindingPrecomputation:
    """Compute all filesystem path canonicalization & keys OUTSIDE any write transaction."""
    try:
        req_canon = str(config.canonicalize_path(project_root))
        req_key = config.path_comparison_key(req_canon)
    except (RuntimeError, OSError) as exc:
        raise SessionBindingVerificationError(
            f"Unable to verify project_root for session {session_id!r}: {exc}"
        ) from exc

    existing_snap: ExistingBindingSnapshot | None = None
    legacy_snap: LegacyBindingSnapshot | None = None

    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        row = conn.execute(
            "SELECT runner, project_root, policy_domain FROM session_bindings WHERE session_id = ? LIMIT 1;",
            (session_id,),
        ).fetchone()
        need_legacy = row is None or row["policy_domain"] is None
        legacy_rows: list[sqlite3.Row] = []
        if need_legacy:
            legacy_rows = conn.execute(
                """
                SELECT runner, project_root, effective_write_policy
                FROM tasks
                WHERE session_id = ?
                  AND started_at IS NOT NULL
                  AND status IN ('done', 'failed', 'cancelled')
                  AND COALESCE(failure_class, '') NOT IN (
                      'protocol_error', 'crash_recovery', 'io_error', 'runtime_error', 'policy_denied', 'validation_error'
                  );
                """,
                (session_id,),
            ).fetchall()

    if row is not None:
        raw_prev_root = str(row["project_root"])
        try:
            prev_canon = str(config.canonicalize_path(raw_prev_root))
            prev_key = config.path_comparison_key(prev_canon)
        except (RuntimeError, OSError) as exc:
            raise SessionBindingVerificationError(
                f"Unable to verify existing binding project_root for session {session_id!r}: {exc}"
            ) from exc
        existing_snap = ExistingBindingSnapshot(
            runner=str(row["runner"]),
            raw_project_root=raw_prev_root,
            canonical_root=prev_canon,
            comparison_key=prev_key,
            policy_domain=None if row["policy_domain"] is None else str(row["policy_domain"]),
        )

    if need_legacy:
        if not legacy_rows:
            legacy_snap = LegacyBindingSnapshot(
                task_count=0,
                ambiguous=False,
                runner=None,
                canonical_root=None,
                comparison_key=None,
                policy_domain=None,
            )
        else:
            triples: set[tuple[str, str, str]] = set()
            rep_root = ""
            rep_key = ""
            for tr in legacy_rows:
                eff = (tr["effective_write_policy"] or "").strip().lower()
                dom = "host" if eff == "host" else ("restricted" if eff in ("readonly", "workspace") else "unknown")
                r_canon = str(config.canonicalize_path(str(tr["project_root"])))
                r_key = config.path_comparison_key(r_canon)
                rep_root = r_canon
                rep_key = r_key
                triples.add((str(tr["runner"]), r_key, dom))
            if len(triples) == 1:
                t_runner, t_key, t_dom = next(iter(triples))
                legacy_snap = LegacyBindingSnapshot(
                    task_count=len(legacy_rows),
                    ambiguous=False,
                    runner=t_runner,
                    canonical_root=rep_root,
                    comparison_key=t_key,
                    policy_domain=t_dom,
                )
            else:
                legacy_snap = LegacyBindingSnapshot(
                    task_count=len(legacy_rows),
                    ambiguous=True,
                    runner=None,
                    canonical_root=None,
                    comparison_key=None,
                    policy_domain="unknown",
                )

    return BindingPrecomputation(
        session_id=session_id,
        requested_canonical_root=req_canon,
        requested_key=req_key,
        existing=existing_snap,
        legacy=legacy_snap,
    )


def _record_session_binding_conn(
    conn: sqlite3.Connection,
    pre: BindingPrecomputation,
    runner: str,
    policy_domain: str = "restricted",
) -> None:
    """Pure in-memory session binding write using precomputed keys (ZERO filesystem I/O inside TX)."""
    clean_domain = "host" if policy_domain == "host" else "restricted"
    existing = conn.execute(
        "SELECT runner, project_root, policy_domain FROM session_bindings WHERE session_id = ? LIMIT 1;",
        (pre.session_id,),
    ).fetchone()
    if existing is not None:
        if pre.existing is None:
            raise _BindingSnapshotStale()
        if (
            str(existing["runner"]) != pre.existing.runner
            or str(existing["project_root"]) != pre.existing.raw_project_root
            or existing["policy_domain"] != pre.existing.policy_domain
        ):
            raise _BindingSnapshotStale()
        prev_domain = pre.existing.policy_domain or "unknown"
        if (
            pre.existing.runner != runner
            or pre.existing.comparison_key != pre.requested_key
            or prev_domain != clean_domain
        ):
            raise SessionBindingConflictError(
                f"Session binding conflict for {pre.session_id!r}: "
                f"existing=({pre.existing.runner}, {pre.existing.canonical_root}, {prev_domain}), "
                f"attempted=({runner}, {pre.requested_canonical_root}, {clean_domain})"
            )
        return
    if pre.existing is not None:
        raise _BindingSnapshotStale()
    conn.execute(
        """
        INSERT INTO session_bindings (session_id, runner, project_root, policy_domain, created_at)
        VALUES (?, ?, ?, ?, ?);
        """,
        (pre.session_id, runner, pre.requested_canonical_root, clean_domain, utc_now_iso()),
    )


def _validate_session_binding_conn(
    conn: sqlite3.Connection,
    pre: BindingPrecomputation,
    runner: str,
    policy_domain: str | None = None,
    *,
    allow_write_backfill: bool = True,
) -> None:
    """Pure in-memory session binding validation inside TX (ZERO filesystem I/O)."""
    binding = conn.execute(
        "SELECT runner, project_root, policy_domain FROM session_bindings WHERE session_id = ? LIMIT 1;",
        (pre.session_id,),
    ).fetchone()

    if binding is None:
        if pre.existing is not None:
            raise _BindingSnapshotStale()
        if pre.legacy is None or pre.legacy.task_count == 0:
            raise ValueError(
                f"Unknown or unbound session_id {pre.session_id!r}; resuming external or unregistered sessions is refused (fail-closed)."
            )
        if pre.legacy.ambiguous:
            raise ValueError(
                f"Legacy session {pre.session_id!r} has ambiguous historical bindings; re-binding required (fail-closed)."
            )
        if pre.legacy.policy_domain not in ("restricted", "host"):
            raise ValueError(
                f"Legacy session {pre.session_id!r} has unknown/ambiguous policy_domain='unknown'; "
                "re-binding required (fail-closed)."
            )
        assert pre.legacy.runner is not None and pre.legacy.canonical_root is not None and pre.legacy.comparison_key is not None
        if allow_write_backfill:
            conn.execute(
                """
                INSERT OR IGNORE INTO session_bindings (session_id, runner, project_root, policy_domain, created_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                (pre.session_id, pre.legacy.runner, pre.legacy.canonical_root, pre.legacy.policy_domain, utc_now_iso()),
            )
        prev_runner = pre.legacy.runner
        prev_root = pre.legacy.canonical_root
        prev_key = pre.legacy.comparison_key
        prev_domain = pre.legacy.policy_domain
    else:
        if pre.existing is None:
            raise _BindingSnapshotStale()
        if (
            str(binding["runner"]) != pre.existing.runner
            or str(binding["project_root"]) != pre.existing.raw_project_root
            or binding["policy_domain"] != pre.existing.policy_domain
        ):
            raise _BindingSnapshotStale()
        prev_runner = pre.existing.runner
        prev_root = pre.existing.canonical_root
        prev_key = pre.existing.comparison_key
        if pre.existing.policy_domain is None:
            # Transition window for pre-Phase-2 nullable policy_domain: infer temporarily from precomputed legacy snapshot.
            if (
                pre.legacy is not None
                and not pre.legacy.ambiguous
                and pre.legacy.task_count > 0
                and pre.legacy.runner == prev_runner
                and pre.legacy.comparison_key == prev_key
                and pre.legacy.policy_domain in ("restricted", "host")
            ):
                prev_domain = pre.legacy.policy_domain
            else:
                prev_domain = "unknown"
        else:
            prev_domain = pre.existing.policy_domain

    if prev_runner != runner:
        raise ValueError(
            f"Session {pre.session_id!r} belongs to runner={prev_runner!r}, cannot resume with runner={runner!r}"
        )
    if prev_key != pre.requested_key:
        raise ValueError(
            f"Cross-project session resume refused: session {pre.session_id!r} is bound to "
            f"{prev_root}, not {pre.requested_canonical_root}"
        )
    if prev_domain not in ("restricted", "host"):
        raise ValueError(
            f"Legacy session {pre.session_id!r} has unknown/ambiguous policy_domain={prev_domain!r}; "
            "re-binding required (fail-closed)."
        )
    if policy_domain is not None and prev_domain != policy_domain:
        raise ValueError(
            f"Cross-policy-domain session resume refused: session {pre.session_id!r} is bound to "
            f"policy_domain={prev_domain!r}, cannot resume under {policy_domain!r}"
        )


def register_session_binding(
    session_id: str,
    runner: str,
    project_root: str,
    *,
    policy_domain: str = "restricted",
    bus_dir: str | Path | None = None,
) -> None:
    """Explicitly register a session_id -> (runner, project_root, policy_domain) binding (zero I/O in TX)."""
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    for _ in range(3):
        pre = _precompute_binding(resolved_bus, session_id, project_root)
        with _db_conn(resolved_bus) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                _record_session_binding_conn(conn, pre, runner, policy_domain=policy_domain)
                conn.execute("COMMIT;")
                return
            except _BindingSnapshotStale:
                conn.execute("ROLLBACK;")
                continue
            except Exception:
                conn.execute("ROLLBACK;")
                raise
    raise RuntimeError(f"Concurrent conflict while registering session binding {session_id!r}")


def validate_session_binding(
    session_id: str,
    runner: str,
    project_root: str,
    *,
    policy_domain: str | None = None,
    bus_dir: str | Path | None = None,
) -> None:
    """Enforce that session_id is permanently bound to (runner, project_root, policy_domain) — fail-closed, zero I/O in TX."""
    if not session_id:
        return
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    for _ in range(3):
        pre = _precompute_binding(resolved_bus, session_id, project_root)
        with _db_conn(resolved_bus) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                _validate_session_binding_conn(conn, pre, runner, policy_domain=policy_domain)
                conn.execute("COMMIT;")
                return
            except _BindingSnapshotStale:
                conn.execute("ROLLBACK;")
                continue
            except Exception:
                conn.execute("ROLLBACK;")
                raise
    raise RuntimeError(f"Concurrent conflict while validating session binding {session_id!r}")


def _check_non_file_idempotency(existing: sqlite3.Row, runner: str) -> None:
    prev_runner = str(existing["runner"])
    if prev_runner == "file" or prev_runner != runner:
        raise IdempotencyConflictError(
            f"client_request_id already used by runner={prev_runner!r}, cannot reuse for runner={runner!r}"
        )
    if existing["routing_intent_digest"] is not None:
        raise IdempotencyConflictError(
            "client_request_id already used by an auto-routed task, cannot reuse for an explicit runner request"
        )


def enqueue_task(
    *,
    runner: str,
    prompt: str,
    cwd: str,
    mode: str = "workspace",
    approval_mode: str = "default",
    model: str | None = None,
    effort: str | None = None,
    session_id: str | None = None,
    group_id: str | None = None,
    parent_task_id: str | None = None,
    client_request_id: str | None = None,
    read_only: bool = False,
    read_only_downgraded: bool = False,
    read_only_reason: str | None = None,
    write_policy: str = "",
    timeout_seconds: int | None = None,
    bus_dir: str | Path | None = None,
) -> tuple[dict[str, Any], bool]:
    """Insert a new pending non-file task (zero filesystem I/O inside BEGIN IMMEDIATE)."""
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    canonical_cwd = str(config.canonicalize_path(cwd))
    project_root = resolve_project_root(canonical_cwd)
    mutex_key = config.path_comparison_key(project_root)

    req_id = client_request_id.strip() if isinstance(client_request_id, str) and client_request_id.strip() else None
    clean_sid = session_id.strip() if isinstance(session_id, str) and session_id.strip() else None
    task_id = generate_task_id()
    log_path = str(get_logs_dir(resolved_bus) / f"{task_id}.log")
    now = utc_now_iso()

    created_row: dict[str, Any] | None = None
    for _ in range(3):
        pre = _precompute_binding(resolved_bus, clean_sid, project_root) if clean_sid is not None else None
        with _db_conn(resolved_bus) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                if req_id is not None:
                    existing = conn.execute(
                        "SELECT * FROM tasks WHERE client_request_id = ? LIMIT 1;",
                        (req_id,),
                    ).fetchone()
                    if existing is not None:
                        _check_non_file_idempotency(existing, runner)
                        conn.execute("COMMIT;")
                        d = _row_to_dict(existing)
                        assert d is not None
                        return d, True

                if pre is not None:
                    req_domain = derive_policy_domain(mode=mode, write_policy=write_policy)
                    _validate_session_binding_conn(conn, pre, runner, policy_domain=req_domain)

                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, runner, group_id, parent_task_id, client_request_id,
                        request_digest, mutex_key,
                        cwd, project_root, prompt, mode, approval_mode,
                        model, effort, session_id,
                        read_only, read_only_downgraded, read_only_reason,
                        write_policy, timeout_seconds, status, log_path,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?);
                    """,
                    (
                        task_id,
                        runner,
                        group_id,
                        parent_task_id,
                        req_id,
                        mutex_key,
                        canonical_cwd,
                        project_root,
                        prompt,
                        mode,
                        approval_mode,
                        model,
                        effort,
                        clean_sid,
                        1 if read_only else 0,
                        1 if read_only_downgraded else 0,
                        read_only_reason,
                        write_policy or "",
                        timeout_seconds,
                        log_path,
                        now,
                        now,
                    ),
                )
                row = conn.execute("SELECT * FROM tasks WHERE id = ?;", (task_id,)).fetchone()
                conn.execute("COMMIT;")
                created_row = _row_to_dict(row)
                break
            except _BindingSnapshotStale:
                conn.execute("ROLLBACK;")
                continue
            except sqlite3.IntegrityError:
                conn.execute("ROLLBACK;")
                if req_id is not None:
                    existing = conn.execute(
                        "SELECT * FROM tasks WHERE client_request_id = ? LIMIT 1;",
                        (req_id,),
                    ).fetchone()
                    if existing is not None:
                        _check_non_file_idempotency(existing, runner)
                        d = _row_to_dict(existing)
                        assert d is not None
                        return d, True
                raise
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    if created_row is None:
        raise RuntimeError("Concurrent session binding conflict during enqueue_task")

    wake.signal_wake(resolved_bus)
    return created_row, False


def enqueue_file_task(
    *,
    op: str,
    target_path: str,
    request_payload: dict[str, Any],
    dry_run: bool = False,
    expected_sha256: str | None = None,
    timeout_seconds: int = 30,
    client_request_id: str | None = None,
    bus_dir: str | Path | None = None,
) -> tuple[dict[str, Any], bool]:
    """Insert a controlled file task (`tasks` + `file_tasks`) with strict `request_digest` idempotency."""
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)

    req_id = client_request_id.strip() if isinstance(client_request_id, str) and client_request_id.strip() else None
    request_digest = compute_request_digest(request_payload)
    request_json = json.dumps(request_payload, sort_keys=True, ensure_ascii=False)
    is_ro = op == "read" or bool(dry_run)
    mode = "read_only" if is_ro else "workspace"
    write_policy = "readonly" if is_ro else "workspace"
    basename = Path(target_path).name or target_path
    prompt_summary = f"{'read_file_slice' if op == 'read' else 'patch_file_atomic'}:{basename}"

    task_id = generate_task_id()
    now_iso = utc_now_iso()
    cur_ms = now_ms()
    deadline_ms = cur_ms + max(1, int(timeout_seconds)) * 1000

    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            if req_id is not None:
                existing = conn.execute(
                    "SELECT id, runner, request_digest FROM tasks WHERE client_request_id = ? LIMIT 1;",
                    (req_id,),
                ).fetchone()
                if existing is not None:
                    if str(existing["runner"]) != "file" or existing["request_digest"] != request_digest:
                        raise IdempotencyConflictError(
                            f"client_request_id {req_id!r} conflicts with existing task parameters"
                        )
                    existing_id = str(existing["id"])
                    conn.execute("COMMIT;")
                    snap = get_task_with_file_result(existing_id, bus_dir=resolved_bus)
                    assert snap is not None
                    return snap, True

            conn.execute(
                """
                INSERT INTO tasks (
                    id, runner, group_id, parent_task_id, client_request_id,
                    request_digest, mutex_key,
                    cwd, project_root, prompt, mode, approval_mode,
                    model, effort, session_id,
                    read_only, read_only_downgraded, read_only_reason,
                    write_policy, timeout_seconds, status, log_path,
                    created_at, updated_at
                ) VALUES (?, 'file', NULL, NULL, ?, ?, NULL, '', '', ?, ?, 'default', NULL, NULL, NULL, ?, 0, NULL, ?, ?, 'pending', '', ?, ?);
                """,
                (
                    task_id,
                    req_id,
                    request_digest,
                    prompt_summary,
                    mode,
                    1 if is_ro else 0,
                    write_policy,
                    int(timeout_seconds),
                    now_iso,
                    now_iso,
                ),
            )
            conn.execute(
                """
                INSERT INTO file_tasks (
                    task_id, op, target_path, dry_run, request_json,
                    file_state, cleanup_status, timeout_requested,
                    expected_sha256, deadline_ms, updated_at_ms
                ) VALUES (?, ?, ?, ?, ?, 'queued', 'none', 0, ?, ?, ?);
                """,
                (
                    task_id,
                    op,
                    target_path,
                    1 if dry_run else 0,
                    request_json,
                    expected_sha256,
                    deadline_ms,
                    cur_ms,
                ),
            )
            conn.execute("COMMIT;")
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK;")
            if req_id is not None:
                existing = conn.execute(
                    "SELECT id, runner, request_digest FROM tasks WHERE client_request_id = ? LIMIT 1;",
                    (req_id,),
                ).fetchone()
                if existing is not None:
                    if str(existing["runner"]) != "file" or existing["request_digest"] != request_digest:
                        raise IdempotencyConflictError(
                            f"client_request_id {req_id!r} conflicts with existing task parameters"
                        )
                    snap = get_task_with_file_result(str(existing["id"]), bus_dir=resolved_bus)
                    assert snap is not None
                    return snap, True
            raise
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise

    wake.signal_wake(resolved_bus)
    snap = get_task_with_file_result(task_id, bus_dir=resolved_bus)
    assert snap is not None
    return snap, False


def is_read_only_task(task: dict[str, Any] | sqlite3.Row) -> bool:
    """Return True iff the task qualifies for shared read-lock execution on its project."""
    runner = task["runner"]
    if runner == "file":
        return bool(task["read_only"])
    if runner == "shell":
        return bool(task["read_only"]) and not bool(task["read_only_downgraded"])
    wp = (task["write_policy"] or "").strip().lower()
    return task["mode"] == "read_only" and wp in ("", "readonly")


def _build_timeout_file_result_json(op: str, target_path: str, dry_run: bool, detail: str) -> str:
    res = build_default_file_result(
        op=op,
        path=target_path,
        dry_run=dry_run,
        file_state="failed",
        cleanup_status="none",
        error_detail=detail,
        ok=False,
        applied=False,
    )
    return json.dumps(res, ensure_ascii=False)


def claim_next_task(
    *,
    busy_cwds: set[str] | None = None,
    busy_read_cwds: set[str] | None = None,
    busy_write_cwds: set[str] | None = None,
    busy_sessions: set[tuple[str, str]] | None = None,
    allowed_runners: list[str] | None = None,
    worker_pid: int | None = None,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 15000,
) -> dict[str, Any] | None:
    """Zero-filesystem-probe atomic claim with in-place file timeout, FIFO watermark barrier, and dual-table CAS."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return None

    runners = list(allowed_runners) if allowed_runners is not None else []
    if allowed_runners is not None and not runners:
        return None

    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        # 1. Lock-free pre-check.
        if runners:
            placeholders = ",".join("?" for _ in runners)
            cur = conn.execute(
                f"SELECT EXISTS(SELECT 1 FROM tasks WHERE status = 'pending' AND runner IN ({placeholders}));",
                runners,
            )
        else:
            cur = conn.execute("SELECT EXISTS(SELECT 1 FROM tasks WHERE status = 'pending');")
        exists_row = cur.fetchone()
        cur.close()
        if not exists_row or not exists_row[0]:
            return None

        # 2. Atomic claim with ZERO filesystem I/O.
        conn.execute("BEGIN IMMEDIATE;")
        try:
            read_busy: list[str] = [str(k) for k in (busy_read_cwds or ()) if k]
            write_busy: list[str] = [str(k) for k in (busy_write_cwds or ()) if k]
            write_busy.extend(str(k) for k in (busy_cwds or ()) if k)
            active_sessions: set[tuple[str, str]] = set(busy_sessions or ())
            global_write_barrier = False

            running_rows = conn.execute(
                """
                SELECT runner, mutex_key, mode, write_policy, read_only, read_only_downgraded, session_id
                FROM tasks
                WHERE status = 'running';
                """
            ).fetchall()
            for r in running_rows:
                mkey = r["mutex_key"]
                if not mkey:
                    global_write_barrier = True
                elif is_read_only_task(r):
                    read_busy.append(str(mkey))
                else:
                    write_busy.append(str(mkey))
                sid = r["session_id"]
                if sid:
                    active_sessions.add((str(r["runner"]), str(sid)))

            allowed_set = set(runners) if runners else None
            pending_rows = conn.execute(
                """
                SELECT t.*,
                       f.op AS ft_op,
                       f.target_path AS ft_target_path,
                       f.dry_run AS ft_dry_run,
                       f.file_state AS ft_file_state,
                       f.deadline_ms AS ft_deadline_ms
                FROM tasks t
                LEFT JOIN file_tasks f ON f.task_id = t.id
                WHERE t.status = 'pending'
                ORDER BY t.created_at ASC, t.rowid ASC;
                """
            ).fetchall()

            cur_ms = now_ms()
            now_iso = utc_now_iso()
            chosen: sqlite3.Row | None = None
            chosen_proj_key: str | None = None
            barrier_watermark = False
            writer_waiting_keys: list[str] = []

            for cand in pending_rows:
                cand_runner = str(cand["runner"])
                is_file = cand_runner == "file"

                if is_file:
                    ft_state = cand["ft_file_state"]
                    ft_deadline = cand["ft_deadline_ms"]
                    if ft_state in ("queued", "ready") and ft_deadline is not None and cur_ms >= int(ft_deadline):
                        # In-place timeout: do NOT erect barrier_watermark or writer_waiting_keys.
                        res_json = _build_timeout_file_result_json(
                            str(cand["ft_op"] or "read"),
                            str(cand["ft_target_path"] or ""),
                            bool(cand["ft_dry_run"]),
                            "File task timed out in queue before execution.",
                        )
                        conn.execute(
                            """
                            UPDATE tasks
                            SET status = 'failed', exit_code = 124, failure_class = 'timeout',
                                timeout_reason = 'execution_budget',
                                summary = 'File task timed out before execution.',
                                updated_at = ?, finished_at = ?
                            WHERE id = ? AND status = 'pending';
                            """,
                            (now_iso, now_iso, cand["id"]),
                        )
                        conn.execute(
                            """
                            UPDATE file_tasks
                            SET file_state = 'failed', result_json = ?, updated_at_ms = ?
                            WHERE task_id = ? AND file_state IN ('queued', 'ready');
                            """,
                            (res_json, cur_ms, cand["id"]),
                        )
                        continue
                    if ft_state == "queued":
                        if not is_read_only_task(cand):
                            barrier_watermark = True
                        continue
                    if ft_state != "ready":
                        continue

                proj_key = cand["mutex_key"]
                if not proj_key:
                    # Conservative barrier for unbackfilled legacy rows (mutex_key IS NULL).
                    global_write_barrier = True
                    continue
                proj_key_s = str(proj_key)

                if global_write_barrier or barrier_watermark:
                    if not is_read_only_task(cand):
                        writer_waiting_keys.append(proj_key_s)
                    continue

                runner_allowed = allowed_set is None or cand_runner in allowed_set
                cand_sid = cand["session_id"]
                sess_key = (cand_runner, str(cand_sid)) if cand_sid else None
                sess_blocked = sess_key is not None and sess_key in active_sessions

                overlaps_write = any(config.paths_overlap_keys(proj_key_s, wk) for wk in write_busy)
                overlaps_waiting_writer = any(
                    config.paths_overlap_keys(proj_key_s, wk) for wk in writer_waiting_keys
                )

                if is_read_only_task(cand):
                    if not runner_allowed or sess_blocked:
                        continue
                    if not overlaps_write and not overlaps_waiting_writer:
                        chosen = cand
                        chosen_proj_key = proj_key_s
                        break
                else:
                    overlaps_read = any(config.paths_overlap_keys(proj_key_s, rk) for rk in read_busy)
                    if (
                        runner_allowed
                        and not sess_blocked
                        and not overlaps_write
                        and not overlaps_read
                        and not overlaps_waiting_writer
                    ):
                        chosen = cand
                        chosen_proj_key = proj_key_s
                        break
                    writer_waiting_keys.append(proj_key_s)

            if chosen is None:
                conn.execute("COMMIT;")
                return None

            cur_t = conn.execute(
                """
                UPDATE tasks
                SET status = 'running', started_at = ?, updated_at = ?, worker_pid = ?
                WHERE id = ? AND status = 'pending';
                """,
                (now_iso, now_iso, worker_pid or os.getpid(), chosen["id"]),
            )
            if cur_t.rowcount != 1:
                conn.execute("ROLLBACK;")
                return None

            if str(chosen["runner"]) == "file":
                ft_op = str(chosen["ft_op"] or "read")
                ft_dry = bool(chosen["ft_dry_run"])
                next_state = "reading" if ft_op == "read" else ("dry_running" if ft_dry else "preparing")
                cur_f = conn.execute(
                    """
                    UPDATE file_tasks
                    SET file_state = ?, updated_at_ms = ?
                    WHERE task_id = ? AND file_state = 'ready';
                    """,
                    (next_state, cur_ms, chosen["id"]),
                )
                if cur_f.rowcount != 1:
                    conn.execute("ROLLBACK;")
                    return None

            claimed_row = conn.execute("SELECT * FROM tasks WHERE id = ?;", (chosen["id"],)).fetchone()
            conn.execute("COMMIT;")
            claimed_dict = _row_to_dict(claimed_row)
            if claimed_dict is not None and chosen_proj_key is not None:
                claimed_dict["_mutex_key"] = chosen_proj_key
            return claimed_dict
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def set_task_runtime_meta(
    task_id: str,
    *,
    child_pgid: int | None = None,
    effective_write_policy: str | None = None,
    live_activity: str | None = None,
    session_id: str | None = None,
    runner: str | None = None,
    project_root: str | None = None,
    policy_domain: str | None = None,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 15000,
) -> None:
    """Update live observability metadata for a running task."""
    del runner, project_root, policy_domain
    sets: list[str] = ["updated_at = ?"]
    params: list[Any] = [utc_now_iso()]
    if child_pgid is not None:
        sets.append("child_pgid = ?")
        params.append(int(child_pgid))
    if effective_write_policy is not None:
        sets.append("effective_write_policy = ?")
        params.append(_sanitize_utf8_text(effective_write_policy))
    if live_activity is not None:
        sets.append("live_activity = ?")
        params.append(_sanitize_utf8_text(live_activity[:300]))
    if session_id is not None:
        sets.append("session_id = ?")
        params.append(_sanitize_utf8_text(session_id))
    params.append(task_id)
    with _db_conn(bus_dir, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute(f"UPDATE tasks SET {', '.join(sets)} WHERE id = ? AND status = 'running';", params)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def complete_task(
    *,
    task_id: str,
    status: str,
    exit_code: int | None,
    summary: str,
    session_id: str | None = None,
    clear_session_id: bool = False,
    record_session_binding: bool = True,
    git_diff_stat: str | None = None,
    token_usage: dict[str, int] | None = None,
    denied_actions: list[str] | None = None,
    failure_class: str | None = None,
    timeout_reason: str | None = None,
    effective_write_policy: str | None = None,
    policy_domain: str | None = None,
    routing_outcome: dict[str, Any] | None = None,
    release_reservation_immediately: bool = False,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 15000,
) -> bool:
    """Conditionally transition a running task to its terminal state (zero filesystem I/O inside TX)."""
    resolved_bus = get_bus_dir(bus_dir)
    now = utc_now_iso()
    clean_summary = _sanitize_utf8_text(summary) or ""
    clean_diff = _sanitize_utf8_text(git_diff_stat)
    clean_fc = _sanitize_utf8_text(failure_class)
    clean_timeout_reason = _sanitize_utf8_text(timeout_reason)
    clean_sid = None if clear_session_id else _sanitize_utf8_text(session_id)
    clean_usage: str | None = None
    if token_usage:
        try:
            clean_usage = _sanitize_utf8_text(json.dumps(token_usage, ensure_ascii=False))
        except (TypeError, ValueError):
            clean_usage = None
    clean_denied = _sanitize_utf8_text(json.dumps(denied_actions, ensure_ascii=False)) if denied_actions else None
    session_sql = "session_id = NULL" if clear_session_id else "session_id = COALESCE(?, session_id)"

    need_binding = bool(record_session_binding and clean_sid and not clear_session_id and clean_fc != "protocol_error")
    for _ in range(3):
        pre: BindingPrecomputation | None = None
        if need_binding and clean_sid:
            with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as rconn:
                trow = rconn.execute("SELECT project_root FROM tasks WHERE id = ? LIMIT 1;", (task_id,)).fetchone()
            if trow is not None:
                pre = _precompute_binding(
                    resolved_bus,
                    clean_sid,
                    str(trow["project_root"]),
                    busy_timeout_ms=busy_timeout_ms,
                )

        with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sql_params: list[Any] = [status, exit_code, clean_summary]
                if not clear_session_id:
                    sql_params.append(clean_sid)
                sql_params.extend(
                    [
                        clean_diff,
                        clean_usage,
                        clean_denied,
                        clean_fc,
                        clean_timeout_reason,
                        effective_write_policy,
                        now,
                        now,
                        task_id,
                    ]
                )
                cur = conn.execute(
                    f"""
                    UPDATE tasks
                    SET status = ?,
                        exit_code = ?,
                        summary = ?,
                        {session_sql},
                        git_diff_stat = ?,
                        token_usage_json = ?,
                        denied_actions_json = ?,
                        failure_class = ?,
                        timeout_reason = ?,
                        effective_write_policy = COALESCE(?, effective_write_policy),
                        updated_at = ?,
                        finished_at = ?
                    WHERE id = ? AND status = 'running';
                    """,
                    sql_params,
                )
                updated = cur.rowcount > 0
                if updated:
                    res_row = conn.execute(
                        "SELECT provider, account_scope, limit_id FROM quota_reservations WHERE task_id = ? AND status = 'active' LIMIT 1;",
                        (task_id,),
                    ).fetchone()
                    if res_row is not None:
                        if clean_fc == "prestart_gate_blocked" or release_reservation_immediately:
                            conn.execute(
                                """
                                UPDATE quota_reservations
                                SET status = 'released',
                                    reconciled_5h = 1,
                                    reconciled_week = 1,
                                    released_at = ?,
                                    updated_at = ?
                                WHERE task_id = ? AND status = 'active';
                                """,
                                (now, now, task_id),
                            )
                        else:
                            ver_rows = conn.execute(
                                """
                                SELECT window_seconds, observation_version
                                FROM quota_snapshots
                                WHERE provider = ? AND account_scope = ? AND limit_id = ?;
                                """,
                                (res_row["provider"], res_row["account_scope"], res_row["limit_id"]),
                            ).fetchall()
                            ver_by_win = {int(vr["window_seconds"]): int(vr["observation_version"] or 0) for vr in ver_rows}
                            v5 = ver_by_win.get(quota.WINDOW_5H_SECONDS, 0)
                            vw = ver_by_win.get(quota.WINDOW_WEEK_SECONDS, 0)
                            cur_ver = max(v5, vw)
                            conn.execute(
                                """
                                UPDATE quota_reservations
                                SET status = 'awaiting_reconcile',
                                    baseline_version = MAX(baseline_version, ?),
                                    baseline_version_5h = MAX(baseline_version_5h, ?),
                                    baseline_version_week = MAX(baseline_version_week, ?),
                                    completed_at = ?,
                                    updated_at = ?
                                WHERE task_id = ? AND status = 'active';
                                """,
                                (cur_ver, v5, vw, now, now, task_id),
                            )
                    if routing_outcome is not None and isinstance(routing_outcome, dict):
                        ro_bkey = routing_outcome.get("bucket_key")
                        if isinstance(ro_bkey, (list, tuple)) and len(ro_bkey) == 3:
                            _apply_task_routing_outcome_conn(
                                conn,
                                bucket_key=(str(ro_bkey[0]), str(ro_bkey[1]), str(ro_bkey[2])),
                                failure_class=str(routing_outcome.get("failure_class") or clean_fc or ("ok" if status == "done" else "runtime_error")),
                                retry_after_seconds=routing_outcome.get("retry_after_seconds"),
                                task_started_at=routing_outcome.get("task_started_at"),
                                exhausted_window_seconds=routing_outcome.get("exhausted_window_seconds"),
                            )
                    if need_binding and pre is not None:
                        row = conn.execute(
                            "SELECT runner, project_root, mode, write_policy, effective_write_policy FROM tasks WHERE id = ? LIMIT 1;",
                            (task_id,),
                        ).fetchone()
                        if row is not None:
                            dom = policy_domain or derive_policy_domain(
                                mode=row["mode"],
                                write_policy=row["write_policy"],
                                effective_write_policy=effective_write_policy or row["effective_write_policy"],
                            )
                            _record_session_binding_conn(conn, pre, str(row["runner"]), policy_domain=dom)
                conn.execute("COMMIT;")
                return updated
            except _BindingSnapshotStale:
                conn.execute("ROLLBACK;")
                continue
            except Exception:
                conn.execute("ROLLBACK;")
                raise
    raise RuntimeError(f"Concurrent binding conflict during complete_task({task_id})")


# --- File Task State Transitions & Recovery Queries ---

def get_file_task_row(
    task_id: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 15000,
) -> dict[str, Any] | None:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return None
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        row = conn.execute("SELECT * FROM file_tasks WHERE task_id = ? LIMIT 1;", (task_id,)).fetchone()
        return dict(row) if row is not None else None


def get_task_with_file_result(
    task_id: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 15000,
) -> dict[str, Any] | None:
    """Single LEFT JOIN snapshot projecting `file_tasks.cleanup_status` as the sole authority."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return None
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        row = conn.execute(
            """
            SELECT t.*,
                   f.op AS ft_op,
                   f.target_path AS ft_target_path,
                   f.dry_run AS ft_dry_run,
                   f.file_state AS ft_file_state,
                   f.cleanup_status AS ft_cleanup_status,
                   f.result_json AS ft_result_json
            FROM tasks t
            LEFT JOIN file_tasks f ON f.task_id = t.id
            WHERE t.id = ?
            LIMIT 1;
            """,
            (task_id,),
        ).fetchone()
    if row is None:
        return None
    d = _row_to_dict(row)
    assert d is not None
    ft_op = d.pop("ft_op", None)
    ft_target_path = d.pop("ft_target_path", None)
    ft_dry_run = d.pop("ft_dry_run", None)
    ft_file_state = d.pop("ft_file_state", None)
    ft_cleanup_status = d.pop("ft_cleanup_status", None)
    ft_result_json = d.pop("ft_result_json", None)

    if d.get("runner") == "file":
        d["log_path"] = None
        op_s = str(ft_op or "read")
        path_s = str(ft_target_path or "")
        dry_b = bool(ft_dry_run)
        state_s = str(ft_file_state or "queued")
        cleanup_s = str(ft_cleanup_status or "none")
        file_res = build_default_file_result(
            op=op_s,
            path=path_s,
            dry_run=dry_b,
            file_state=state_s,
            cleanup_status=cleanup_s,
        )
        if ft_result_json:
            try:
                parsed = json.loads(ft_result_json)
                if isinstance(parsed, dict):
                    file_res.update(parsed)
            except json.JSONDecodeError:
                pass
        # Single source of truth projection: cleanup_status ALWAYS comes from file_tasks.cleanup_status.
        file_res["cleanup_status"] = cleanup_s
        file_res["file_state"] = state_s
        file_res["op"] = op_s
        file_res["path"] = path_s
        file_res["dry_run"] = dry_b
        d["file_result"] = file_res
    return d


def has_queued_file_tasks(*, bus_dir: str | Path | None = None, busy_timeout_ms: int = 1000) -> bool:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return False
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        row = conn.execute(
            """
            SELECT EXISTS(
                SELECT 1
                FROM file_tasks f
                JOIN tasks t ON t.id = f.task_id
                WHERE t.status = 'pending' AND f.file_state = 'queued'
            );
            """
        ).fetchone()
        return bool(row and row[0])


def list_queued_file_tasks(
    *,
    limit: int = 8,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> list[dict[str, Any]]:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return []
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        rows = conn.execute(
            """
            SELECT f.*, t.created_at
            FROM file_tasks f
            JOIN tasks t ON t.id = f.task_id
            WHERE t.status = 'pending' AND f.file_state = 'queued'
            ORDER BY t.created_at ASC, t.rowid ASC
            LIMIT ?;
            """,
            (max(1, int(limit)),),
        ).fetchall()
    return [dict(r) for r in rows]


def mark_file_task_ready(
    task_id: str,
    *,
    canonical_root: str,
    mutex_key: str,
    root_dev: int | None = None,
    root_ino: int | None = None,
    parent_dev: int | None = None,
    parent_ino: int | None = None,
    rel_dir_path: str | None = None,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> bool:
    """Dual-table CAS promoting a `queued` file task to `ready` with frozen `mutex_key`."""
    now_iso = utc_now_iso()
    cur_ms = now_ms()
    with _db_conn(bus_dir, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cur_f = conn.execute(
                """
                UPDATE file_tasks
                SET file_state = 'ready',
                    canonical_root = ?,
                    root_dev = ?,
                    root_ino = ?,
                    parent_dev = ?,
                    parent_ino = ?,
                    rel_dir_path = ?,
                    updated_at_ms = ?
                WHERE task_id = ? AND file_state = 'queued'
                  AND EXISTS (SELECT 1 FROM tasks WHERE id = ? AND status = 'pending');
                """,
                (
                    canonical_root,
                    root_dev,
                    root_ino,
                    parent_dev,
                    parent_ino,
                    rel_dir_path,
                    cur_ms,
                    task_id,
                    task_id,
                ),
            )
            if cur_f.rowcount != 1:
                conn.execute("ROLLBACK;")
                return False
            conn.execute(
                """
                UPDATE tasks
                SET cwd = ?, project_root = ?, mutex_key = ?, updated_at = ?
                WHERE id = ? AND status = 'pending';
                """,
                (canonical_root, canonical_root, mutex_key, now_iso, task_id),
            )
            conn.execute("COMMIT;")
            return True
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def fail_queued_file_task(
    task_id: str,
    *,
    failure_class: str,
    error_detail: str,
    exit_code: int = 1,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> bool:
    """Dual-table CAS failing a `queued` file task during background presolve."""
    now_iso = utc_now_iso()
    cur_ms = now_ms()
    clean_detail = _sanitize_utf8_text(error_detail) or failure_class
    with _db_conn(bus_dir, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            frow = conn.execute(
                "SELECT op, target_path, dry_run, file_state FROM file_tasks WHERE task_id = ? LIMIT 1;",
                (task_id,),
            ).fetchone()
            if frow is None or str(frow["file_state"]) != "queued":
                conn.execute("ROLLBACK;")
                return False
            res = build_default_file_result(
                op=str(frow["op"]),
                path=str(frow["target_path"]),
                dry_run=bool(frow["dry_run"]),
                file_state="failed",
                cleanup_status="none",
                error_detail=clean_detail,
                ok=False,
                applied=False,
            )
            cur_t = conn.execute(
                """
                UPDATE tasks
                SET status = 'failed', exit_code = ?, failure_class = ?, summary = ?,
                    updated_at = ?, finished_at = ?
                WHERE id = ? AND status = 'pending';
                """,
                (int(exit_code), failure_class, clean_detail[:4000], now_iso, now_iso, task_id),
            )
            if cur_t.rowcount != 1:
                conn.execute("ROLLBACK;")
                return False
            conn.execute(
                """
                UPDATE file_tasks
                SET file_state = 'failed', result_json = ?, updated_at_ms = ?
                WHERE task_id = ? AND file_state = 'queued';
                """,
                (json.dumps(res, ensure_ascii=False), cur_ms, task_id),
            )
            conn.execute("COMMIT;")
            return True
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def update_file_task_preparing(
    task_id: str,
    *,
    canonical_root: str | None = None,
    root_dev: int | None = None,
    root_ino: int | None = None,
    parent_dev: int | None = None,
    parent_ino: int | None = None,
    rel_dir_path: str | None = None,
    tmp_name: str | None = None,
    tmp_dev: int | None = None,
    tmp_ino: int | None = None,
    tmp_ctime_ns: int | None = None,
    tmp_size: int | None = None,
    old_sha256: str | None = None,
    new_sha256: str | None = None,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> bool:
    sets: list[str] = ["updated_at_ms = ?"]
    params: list[Any] = [now_ms()]
    for col, val in (
        ("canonical_root", canonical_root),
        ("root_dev", root_dev),
        ("root_ino", root_ino),
        ("parent_dev", parent_dev),
        ("parent_ino", parent_ino),
        ("rel_dir_path", rel_dir_path),
        ("tmp_name", tmp_name),
        ("tmp_dev", tmp_dev),
        ("tmp_ino", tmp_ino),
        ("tmp_ctime_ns", tmp_ctime_ns),
        ("tmp_size", tmp_size),
        ("old_sha256", old_sha256),
        ("new_sha256", new_sha256),
    ):
        if val is not None:
            sets.append(f"{col} = ?")
            params.append(val)
    params.append(task_id)
    with _db_conn(bus_dir, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cur = conn.execute(
                f"UPDATE file_tasks SET {', '.join(sets)} WHERE task_id = ? AND file_state = 'preparing';",
                params,
            )
            conn.execute("COMMIT;")
            return cur.rowcount == 1
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def transition_file_to_committing(
    task_id: str,
    *,
    target_dev: int,
    target_ino: int,
    old_sha256: str,
    new_sha256: str,
    prepared_result_json: str,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> tuple[bool, str]:
    """Atomic dual-table CAS linearization point from `preparing` to `committing`."""
    with _db_conn(bus_dir, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cur_ms = now_ms()
            row = conn.execute(
                """
                SELECT t.status, t.cancel_requested, f.file_state, f.timeout_requested, f.deadline_ms
                FROM tasks t
                JOIN file_tasks f ON f.task_id = t.id
                WHERE t.id = ?
                LIMIT 1;
                """,
                (task_id,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK;")
                return False, "not_found"
            if str(row["status"]) != "running" or str(row["file_state"]) != "preparing":
                conn.execute("ROLLBACK;")
                return False, "state_mismatch"
            if int(row["cancel_requested"]) != 0:
                conn.execute("ROLLBACK;")
                return False, "cancelled"
            if int(row["timeout_requested"]) != 0 or cur_ms >= int(row["deadline_ms"]):
                conn.execute("ROLLBACK;")
                return False, "timeout"

            cur = conn.execute(
                """
                UPDATE file_tasks
                SET file_state = 'committing',
                    target_dev = ?,
                    target_ino = ?,
                    old_sha256 = ?,
                    new_sha256 = ?,
                    prepared_result_json = ?,
                    updated_at_ms = ?
                WHERE task_id = ? AND file_state = 'preparing';
                """,
                (target_dev, target_ino, old_sha256, new_sha256, prepared_result_json, cur_ms, task_id),
            )
            if cur.rowcount != 1:
                conn.execute("ROLLBACK;")
                return False, "state_mismatch"
            conn.execute("COMMIT;")
            return True, "ok"
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def complete_file_task(
    task_id: str,
    *,
    status: str,
    file_state: str,
    exit_code: int,
    failure_class: str,
    summary: str,
    result_dict: dict[str, Any],
    timeout_reason: str | None = None,
    cleanup_status: str | None = None,
    effective_write_policy: str | None = None,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> bool:
    """Atomically finalize `tasks` and `file_tasks` (two-step cleanup sets `cleanup_status='pending'` first)."""
    now_iso = utc_now_iso()
    cur_ms = now_ms()
    clean_summary = _sanitize_utf8_text(summary) or ""
    clean_timeout_reason = _sanitize_utf8_text(timeout_reason) or ("execution_budget" if failure_class == "timeout" else None)
    res_copy = dict(result_dict)
    res_copy["file_state"] = file_state
    if cleanup_status is not None:
        res_copy["cleanup_status"] = cleanup_status
    res_json = _sanitize_utf8_text(json.dumps(res_copy, ensure_ascii=False)) or "{}"

    with _db_conn(bus_dir, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cur_t = conn.execute(
                """
                UPDATE tasks
                SET status = ?,
                    exit_code = ?,
                    failure_class = ?,
                    timeout_reason = ?,
                    summary = ?,
                    effective_write_policy = COALESCE(?, effective_write_policy),
                    updated_at = ?,
                    finished_at = ?
                WHERE id = ? AND status IN ('pending', 'running');
                """,
                (status, int(exit_code), failure_class, clean_timeout_reason, clean_summary[:4000], effective_write_policy, now_iso, now_iso, task_id),
            )
            if cur_t.rowcount != 1:
                conn.execute("ROLLBACK;")
                return False
            if cleanup_status is not None:
                conn.execute(
                    """
                    UPDATE file_tasks
                    SET file_state = ?, cleanup_status = ?, result_json = ?, updated_at_ms = ?
                    WHERE task_id = ?;
                    """,
                    (file_state, cleanup_status, res_json, cur_ms, task_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE file_tasks
                    SET file_state = ?, result_json = ?, updated_at_ms = ?
                    WHERE task_id = ?;
                    """,
                    (file_state, res_json, cur_ms, task_id),
                )
            conn.execute("COMMIT;")
            return True
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def update_file_task_cleanup_status(
    task_id: str,
    cleanup_status: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> bool:
    """Update `file_tasks.cleanup_status` (the sole authoritative source for cleanup state)."""
    cur_ms = now_ms()
    with _db_conn(bus_dir, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cur = conn.execute(
                "UPDATE file_tasks SET cleanup_status = ?, updated_at_ms = ? WHERE task_id = ?;",
                (cleanup_status, cur_ms, task_id),
            )
            conn.execute("COMMIT;")
            return cur.rowcount == 1
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def is_file_timeout_requested(
    task_id: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> bool:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return False
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        row = conn.execute(
            "SELECT timeout_requested, deadline_ms FROM file_tasks WHERE task_id = ? LIMIT 1;",
            (task_id,),
        ).fetchone()
        if row is None:
            return False
        return bool(int(row["timeout_requested"]) != 0 or now_ms() >= int(row["deadline_ms"]))


def sweep_expired_file_tasks(
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> int:
    """Periodic 15s sweep: timeout queued/ready in-place; flag reading/dry_running/preparing; exclude committing."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return 0
    cur_ms = now_ms()
    now_iso = utc_now_iso()
    affected = 0
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            pending_expired = conn.execute(
                """
                SELECT f.task_id, f.op, f.target_path, f.dry_run
                FROM file_tasks f
                JOIN tasks t ON t.id = f.task_id
                WHERE t.status = 'pending'
                  AND f.file_state IN ('queued', 'ready')
                  AND f.deadline_ms <= ?;
                """,
                (cur_ms,),
            ).fetchall()
            for r in pending_expired:
                tid = str(r["task_id"])
                res_json = _build_timeout_file_result_json(
                    str(r["op"]),
                    str(r["target_path"]),
                    bool(r["dry_run"]),
                    "File task timed out before execution.",
                )
                cur_t = conn.execute(
                    """
                    UPDATE tasks
                    SET status = 'failed', exit_code = 124, failure_class = 'timeout',
                        timeout_reason = 'execution_budget',
                        summary = 'File task timed out before execution.',
                        updated_at = ?, finished_at = ?
                    WHERE id = ? AND status = 'pending';
                    """,
                    (now_iso, now_iso, tid),
                )
                if cur_t.rowcount == 1:
                    conn.execute(
                        """
                        UPDATE file_tasks
                        SET file_state = 'failed', result_json = ?, updated_at_ms = ?
                        WHERE task_id = ? AND file_state IN ('queued', 'ready');
                        """,
                        (res_json, cur_ms, tid),
                    )
                    affected += 1

            cur_run = conn.execute(
                """
                UPDATE file_tasks
                SET timeout_requested = 1, updated_at_ms = ?
                WHERE file_state IN ('reading', 'dry_running', 'preparing')
                  AND timeout_requested = 0
                  AND deadline_ms <= ?;
                """,
                (cur_ms, cur_ms),
            )
            affected += max(0, cur_run.rowcount)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
    return affected


def revert_ready_file_tasks_to_queued(
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 5000,
) -> int:
    """On Worker startup, revert stale `ready` file tasks to `queued` so authorization is re-evaluated."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return 0
    now_iso = utc_now_iso()
    cur_ms = now_ms()
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            rows = conn.execute(
                """
                SELECT f.task_id
                FROM file_tasks f
                JOIN tasks t ON t.id = f.task_id
                WHERE t.status = 'pending' AND f.file_state = 'ready';
                """
            ).fetchall()
            count = 0
            for r in rows:
                tid = str(r["task_id"])
                conn.execute(
                    """
                    UPDATE file_tasks
                    SET file_state = 'queued',
                        canonical_root = NULL,
                        root_dev = NULL,
                        root_ino = NULL,
                        parent_dev = NULL,
                        parent_ino = NULL,
                        rel_dir_path = NULL,
                        updated_at_ms = ?
                    WHERE task_id = ? AND file_state = 'ready';
                    """,
                    (cur_ms, tid),
                )
                conn.execute(
                    """
                    UPDATE tasks
                    SET cwd = '', project_root = '', mutex_key = NULL, updated_at = ?
                    WHERE id = ? AND status = 'pending';
                    """,
                    (now_iso, tid),
                )
                count += 1
            conn.execute("COMMIT;")
            return count
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def list_file_tasks_for_recovery(
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 5000,
) -> list[dict[str, Any]]:
    """List all file tasks needing startup crash recovery or pending tmp cleanup."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return []
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        rows = conn.execute(
            """
            SELECT f.*, t.status AS task_status
            FROM file_tasks f
            JOIN tasks t ON t.id = f.task_id
            WHERE f.file_state IN ('reading', 'dry_running', 'preparing', 'committing')
               OR f.cleanup_status = 'pending'
            ORDER BY f.updated_at_ms ASC;
            """
        ).fetchall()
    return [dict(r) for r in rows]


def abort_dispatched_task(
    task_id: str,
    *,
    reason: str,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> bool:
    """Fail a just-claimed task when executor/Thread.start() fails before worker thread runs."""
    now_iso = utc_now_iso()
    cur_ms = now_ms()
    clean_reason = _sanitize_utf8_text(reason) or "dispatch_aborted"
    with _db_conn(bus_dir, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            row = conn.execute("SELECT runner FROM tasks WHERE id = ? AND status = 'running';", (task_id,)).fetchone()
            if row is None:
                conn.execute("ROLLBACK;")
                return False
            conn.execute(
                """
                UPDATE tasks
                SET status = 'failed', exit_code = 1, failure_class = 'runtime_error',
                    summary = ?, updated_at = ?, finished_at = ?
                WHERE id = ? AND status = 'running';
                """,
                (clean_reason[:4000], now_iso, now_iso, task_id),
            )
            if str(row["runner"]) == "file":
                frow = conn.execute(
                    "SELECT op, target_path, dry_run FROM file_tasks WHERE task_id = ? LIMIT 1;",
                    (task_id,),
                ).fetchone()
                if frow is not None:
                    res = build_default_file_result(
                        op=str(frow["op"]),
                        path=str(frow["target_path"]),
                        dry_run=bool(frow["dry_run"]),
                        file_state="failed",
                        cleanup_status="none",
                        error_detail=clean_reason,
                        ok=False,
                        applied=False,
                    )
                    conn.execute(
                        """
                        UPDATE file_tasks
                        SET file_state = 'failed', result_json = ?, updated_at_ms = ?
                        WHERE task_id = ?;
                        """,
                        (json.dumps(res, ensure_ascii=False), cur_ms, task_id),
                    )
            conn.execute(
                """
                UPDATE quota_reservations
                SET status = 'released', released_at = ?, updated_at = ?
                WHERE task_id = ? AND status IN ('active', 'awaiting_reconcile');
                """,
                (now_iso, now_iso, task_id),
            )
            conn.execute("COMMIT;")
            return True
        except Exception:
            conn.execute("ROLLBACK;")
            raise


# --- Cancellation & Orphan Recovery ---

def cancel_task(task_id: str, *, bus_dir: str | Path | None = None) -> dict[str, Any]:
    """Cancel a pending task immediately or request fast cancellation of a running task (dual-table CAS)."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return {"found": False, "cancelled": False, "message": f"Task not found: {task_id}"}
    now = utc_now_iso()
    cur_ms = now_ms()
    wake_needed = False

    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            row = conn.execute("SELECT status, runner FROM tasks WHERE id = ?;", (task_id,)).fetchone()
            if row is None:
                conn.execute("COMMIT;")
                return {"found": False, "cancelled": False, "message": f"Task not found: {task_id}"}
            cur_status = str(row["status"])
            runner = str(row["runner"])

            if cur_status == "pending":
                conn.execute(
                    """
                    UPDATE tasks
                    SET status = 'cancelled', cancel_requested = 1, exit_code = -15,
                        failure_class = 'cancelled',
                        summary = 'Cancelled while pending.', updated_at = ?, finished_at = ?
                    WHERE id = ? AND status = 'pending';
                    """,
                    (now, now, task_id),
                )
                if runner == "file":
                    frow = conn.execute(
                        "SELECT op, target_path, dry_run FROM file_tasks WHERE task_id = ? LIMIT 1;",
                        (task_id,),
                    ).fetchone()
                    if frow is not None:
                        res = build_default_file_result(
                            op=str(frow["op"]),
                            path=str(frow["target_path"]),
                            dry_run=bool(frow["dry_run"]),
                            file_state="cancelled",
                            cleanup_status="none",
                            error_detail="Cancelled while pending.",
                            ok=False,
                            applied=False,
                        )
                        conn.execute(
                            """
                            UPDATE file_tasks
                            SET file_state = 'cancelled', result_json = ?, updated_at_ms = ?
                            WHERE task_id = ? AND file_state IN ('queued', 'ready');
                            """,
                            (json.dumps(res, ensure_ascii=False), cur_ms, task_id),
                        )
                conn.execute(
                    """
                    UPDATE quota_reservations
                    SET status = 'released', released_at = ?, updated_at = ?
                    WHERE task_id = ? AND status IN ('active', 'awaiting_reconcile');
                    """,
                    (now, now, task_id),
                )
                conn.execute("COMMIT;")
                return {"found": True, "cancelled": True, "was_running": False, "status": "cancelled"}

            if cur_status == "running":
                if runner == "file":
                    frow = conn.execute(
                        "SELECT file_state FROM file_tasks WHERE task_id = ? LIMIT 1;",
                        (task_id,),
                    ).fetchone()
                    if frow is not None and str(frow["file_state"]) == "committing":
                        conn.execute("COMMIT;")
                        return {
                            "found": True,
                            "cancelled": False,
                            "was_running": True,
                            "status": "running",
                            "message": "Cannot cancel file task while committing atomic replace.",
                        }
                conn.execute(
                    "UPDATE tasks SET cancel_requested = 1, updated_at = ? WHERE id = ? AND status = 'running';",
                    (now, task_id),
                )
                conn.execute("COMMIT;")
                wake_needed = True
            else:
                conn.execute("COMMIT;")
                return {
                    "found": True,
                    "cancelled": False,
                    "was_running": False,
                    "status": cur_status,
                    "message": f"Task already in terminal state: {cur_status}",
                }
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    if wake_needed:
        wake.signal_wake(resolved_bus)
    return {"found": True, "cancelled": True, "was_running": True, "status": "cancelling"}


def is_cancel_requested(
    task_id: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> bool:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return False
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        row = conn.execute("SELECT cancel_requested FROM tasks WHERE id = ?;", (task_id,)).fetchone()
        return bool(row and row["cancel_requested"])


def list_cancel_requested_running_ids(
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> list[str]:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return []
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        rows = conn.execute(
            "SELECT id FROM tasks WHERE status = 'running' AND cancel_requested = 1;"
        ).fetchall()
        return [str(r["id"]) for r in rows]


def list_running_tasks(*, bus_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """List running non-file tasks (excludes runner='file'; file recovery is exclusively in recover_file_tasks)."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return []
    with _db_conn(resolved_bus) as conn:
        rows = conn.execute("SELECT * FROM tasks WHERE status = 'running' AND runner != 'file';").fetchall()
    return [d for d in (_row_to_dict(r) for r in rows) if d is not None]


def recover_orphaned_tasks(*, bus_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Mark stale `running` non-file tasks left by a crashed Worker as `failed` (excludes runner='file')."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return []
    now = utc_now_iso()
    recovered: list[dict[str, Any]] = []
    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            rows = conn.execute("SELECT * FROM tasks WHERE status = 'running' AND runner != 'file';").fetchall()
            for r in rows:
                d = _row_to_dict(r)
                if d is not None:
                    recovered.append(d)
            if recovered:
                conn.execute(
                    """
                    UPDATE tasks
                    SET status = 'failed',
                        exit_code = -9,
                        failure_class = 'crash_recovery',
                        session_id = CASE
                            WHEN session_id IS NOT NULL
                             AND EXISTS(SELECT 1 FROM session_bindings sb WHERE sb.session_id = tasks.session_id)
                            THEN session_id
                            ELSE NULL
                        END,
                        summary = '[crash_recovery] Worker terminated unexpectedly while task was running.',
                        updated_at = ?,
                        finished_at = ?
                    WHERE status = 'running' AND runner != 'file';
                    """,
                    (now, now),
                )
                recovered_ids = [str(item["id"]) for item in recovered]
                placeholders = ",".join("?" for _ in recovered_ids)
                conn.execute(
                    f"""
                    UPDATE quota_reservations
                    SET status = 'released', released_at = ?, updated_at = ?
                    WHERE task_id IN ({placeholders}) AND status IN ('active', 'awaiting_reconcile');
                    """,
                    [now, now, *recovered_ids],
                )
            conn.execute(
                """
                UPDATE quota_reservations
                SET status = 'released', released_at = ?, updated_at = ?
                WHERE status = 'active'
                  AND EXISTS (
                      SELECT 1 FROM tasks t
                      WHERE t.id = quota_reservations.task_id
                        AND t.status IN ('done', 'failed', 'cancelled')
                  );
                """,
                (now, now),
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
    return recovered


# --- schema_meta helpers ---

def get_schema_meta(
    key: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> str | None:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return None
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        try:
            row = conn.execute("SELECT value FROM schema_meta WHERE key = ? LIMIT 1;", (key,)).fetchone()
            return str(row["value"]) if row is not None else None
        except sqlite3.OperationalError:
            return None


def set_schema_meta(
    key: str,
    value: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> None:
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute("INSERT OR REPLACE INTO schema_meta (key, value) VALUES (?, ?);", (key, value))
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def delete_schema_meta(
    key: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> None:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            conn.execute("DELETE FROM schema_meta WHERE key = ?;", (key,))
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise


# --- Task Queries ---

def get_task(task_id: str, *, bus_dir: str | Path | None = None) -> dict[str, Any] | None:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return None
    with _db_conn(resolved_bus) as conn:
        row = conn.execute("SELECT * FROM tasks WHERE id = ?;", (task_id,)).fetchone()
        return _row_to_dict(row)


def list_tasks(
    *,
    limit: int = 20,
    status: str | None = None,
    runner: str | None = None,
    group_id: str | None = None,
    bus_dir: str | Path | None = None,
    read_only_conn: bool = False,
) -> list[dict[str, Any]]:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return []
    clauses: list[str] = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status)
    if runner:
        clauses.append("runner = ?")
        params.append(runner)
    if group_id:
        clauses.append("group_id = ?")
        params.append(group_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    safe_limit = max(1, min(int(limit), 200))
    params.append(safe_limit)
    conn_ctx = _db_conn_readonly(resolved_bus) if read_only_conn else _db_conn(resolved_bus)
    with conn_ctx as conn:
        rows = conn.execute(
            f"SELECT * FROM tasks {where} ORDER BY created_at DESC LIMIT ?;",
            params,
        ).fetchall()
    return [d for d in (_row_to_dict(r) for r in rows) if d is not None]


def inspect_pending_task_block_details(
    task_id: str,
    *,
    bus_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Inspect why a pending task is currently blocked in the FIFO queue.

    Returns {'blocked_reason', 'blocking_task_id', 'blocked_snapshot_at'}.
    Runs in a single read-only SQLite snapshot transaction mirroring claim_next_task
    (including expired file-task skipping), then checks per-pool capacity saturation
    only when no lock/barrier reason applies.
    """
    empty: dict[str, Any] = {
        "blocked_reason": None,
        "blocking_task_id": None,
        "blocked_snapshot_at": None,
    }
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return empty
    try:
        with _db_conn_readonly(resolved_bus) as conn:
            conn.execute("BEGIN;")
            try:
                target_pos = conn.execute(
                    "SELECT created_at, rowid FROM tasks WHERE id = ? AND status = 'pending' LIMIT 1;",
                    (task_id,),
                ).fetchone()
                if target_pos is None:
                    return empty
                target_created = target_pos["created_at"]
                target_rowid = int(target_pos["rowid"])
                running_rows = conn.execute(
                    """
                    SELECT id, runner, mutex_key, mode, write_policy, read_only, read_only_downgraded, session_id
                    FROM tasks
                    WHERE status = 'running'
                    ORDER BY created_at ASC, rowid ASC;
                    """
                ).fetchall()
                pending_rows = conn.execute(
                    """
                    SELECT t.id, t.runner, t.mutex_key, t.mode, t.write_policy, t.read_only,
                           t.read_only_downgraded, t.session_id,
                           f.file_state AS ft_file_state, f.deadline_ms AS ft_deadline_ms
                    FROM tasks t
                    LEFT JOIN file_tasks f ON f.task_id = t.id
                    WHERE t.status = 'pending'
                      AND (t.created_at < ? OR (t.created_at = ? AND t.rowid <= ?))
                    ORDER BY t.created_at ASC, t.rowid ASC;
                    """,
                    (target_created, target_created, target_rowid),
                ).fetchall()
                snapshot_now = utc_now_iso()
            finally:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
    except sqlite3.Error:
        return empty

    cur_ms = now_ms()
    read_busy: list[tuple[str, str]] = []
    write_busy: list[tuple[str, str]] = []
    active_sessions: dict[tuple[str, str], str] = {}
    global_barrier_id: str | None = None
    running_by_pool = {"agent": 0, "shell": 0, "file": 0}

    for r in running_rows:
        rid = str(r["id"])
        r_runner = str(r["runner"])
        if r_runner == "file":
            running_by_pool["file"] += 1
        elif r_runner == "shell":
            running_by_pool["shell"] += 1
        else:
            running_by_pool["agent"] += 1
        mkey = r["mutex_key"]
        if not mkey:
            if global_barrier_id is None:
                global_barrier_id = rid
        elif is_read_only_task(r):
            read_busy.append((str(mkey), rid))
        else:
            write_busy.append((str(mkey), rid))
        sid = r["session_id"]
        if sid:
            active_sessions.setdefault((r_runner, str(sid)), rid)

    barrier_watermark_id: str | None = None
    writer_waiting: list[tuple[str, str]] = []

    def _ret(reason: str | None, blocker: str | None = None, snap_at: str | None = None) -> dict[str, Any]:
        return {
            "blocked_reason": reason,
            "blocking_task_id": blocker,
            "blocked_snapshot_at": snap_at,
        }

    for cand in pending_rows:
        cid = str(cand["id"])
        cand_runner = str(cand["runner"])
        is_file = cand_runner == "file"
        ft_state = cand["ft_file_state"]
        ft_deadline = cand["ft_deadline_ms"]
        is_expired_file = (
            is_file
            and ft_state in ("queued", "ready")
            and ft_deadline is not None
            and cur_ms >= int(ft_deadline)
        )

        if cid == task_id:
            if is_expired_file:
                return empty
            if is_file and ft_state == "queued":
                return _ret("file_presolve")
            proj_key = cand["mutex_key"]
            if not proj_key:
                return _ret("legacy_mutex_barrier")
            proj_key_s = str(proj_key)
            if global_barrier_id is not None:
                return _ret("global_write_barrier", global_barrier_id)
            if barrier_watermark_id is not None:
                return _ret("file_presolve_barrier", barrier_watermark_id)
            cand_sid = cand["session_id"]
            if cand_sid:
                blocker = active_sessions.get((cand_runner, str(cand_sid)))
                if blocker is not None:
                    return _ret("session_lock", blocker)
            for wk, wid in write_busy:
                if config.paths_overlap_keys(proj_key_s, wk):
                    return _ret("project_write_lock", wid)
            for wk, wid in writer_waiting:
                if config.paths_overlap_keys(proj_key_s, wk):
                    return _ret("writer_waiting", wid)
            if not is_read_only_task(cand):
                for rk, rid in read_busy:
                    if config.paths_overlap_keys(proj_key_s, rk):
                        return _ret("project_read_lock", rid)

            pool = "file" if is_file else ("shell" if cand_runner == "shell" else "agent")
            default_cfg = config.WorkerConfig(bus_dir=resolved_bus)
            default_limits = {
                "agent": default_cfg.max_agent_workers,
                "shell": default_cfg.max_shell_workers,
                "file": default_cfg.max_file_workers,
            }
            caps = read_capabilities(bus_dir=resolved_bus)
            fresh_caps: dict[str, Any] | None = None
            fresh_hb_raw: str | None = None
            if isinstance(caps, dict):
                hb_raw = caps.get("heartbeat_at")
                if isinstance(hb_raw, str):
                    try:
                        hb_dt = datetime.fromisoformat(hb_raw.replace("Z", "+00:00"))
                        if hb_dt.tzinfo is None:
                            hb_dt = hb_dt.replace(tzinfo=timezone.utc)
                        if abs((datetime.now(timezone.utc) - hb_dt).total_seconds()) <= 60.0:
                            fresh_caps = caps
                            fresh_hb_raw = hb_raw
                    except ValueError:
                        pass
            raw_limit = fresh_caps.get(f"max_{pool}_workers") if fresh_caps is not None else None
            max_workers = (
                raw_limit
                if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) and raw_limit > 0
                else default_limits[pool]
            )
            if running_by_pool[pool] >= max_workers:
                return _ret("pool_capacity_exhausted", None, snapshot_now)
            if fresh_caps is not None and fresh_hb_raw is not None:
                active_cap = fresh_caps.get(f"active_{pool}_workers")
                if isinstance(active_cap, int) and not isinstance(active_cap, bool) and active_cap >= max_workers:
                    return _ret("pool_capacity_exhausted", None, fresh_hb_raw)
            return empty

        if is_file:
            if is_expired_file:
                continue
            if ft_state == "queued":
                if not is_read_only_task(cand) and barrier_watermark_id is None:
                    barrier_watermark_id = cid
                continue
            if ft_state != "ready":
                continue

        ekey = cand["mutex_key"]
        if not ekey:
            if global_barrier_id is None:
                global_barrier_id = cid
            continue
        if not is_read_only_task(cand):
            writer_waiting.append((str(ekey), cid))

    return empty


def inspect_pending_task_block(
    task_id: str,
    *,
    bus_dir: str | Path | None = None,
) -> tuple[str | None, str | None]:
    """Return (blocked_reason, blocking_task_id) for backward compatibility."""
    details = inspect_pending_task_block_details(task_id, bus_dir=bus_dir)
    return details["blocked_reason"], details["blocking_task_id"]


# --- Trusted log file I/O (A5 symlink/path-escape hardening) ---

def open_trusted_logs_dir_fd(bus_dir: str | Path | None = None, *, create: bool = False) -> int:
    bus_real = Path(os.path.realpath(str(get_bus_dir(bus_dir))))
    logs_dir = bus_real / "logs"
    if create:
        bus_real.mkdir(parents=True, exist_ok=True)
        if logs_dir.is_symlink():
            raise PermissionError(f"Refusing symlink logs directory: {logs_dir}")
        logs_dir.mkdir(exist_ok=True)
    elif logs_dir.is_symlink():
        raise PermissionError(f"Refusing symlink logs directory: {logs_dir}")

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    dir_fd = os.open(str(logs_dir), flags)
    try:
        st = os.fstat(dir_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"logs path is not a directory: {logs_dir}")
    except Exception:
        os.close(dir_fd)
        raise
    return dir_fd


def open_trusted_log_for_write(task_id: str, *, bus_dir: str | Path | None = None) -> tuple[Any, Path]:
    if not is_valid_task_id(task_id):
        raise PermissionError(f"Invalid task_id for log write: {task_id!r}")
    resolved_bus = get_bus_dir(bus_dir)
    dir_fd = open_trusted_logs_dir_fd(resolved_bus, create=True)
    filename = f"{task_id}.log"
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(filename, flags, 0o600, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise PermissionError(f"Refusing non-regular task log: {filename}")
        fh = os.fdopen(fd, "w", encoding="utf-8", errors="replace")
        return fh, get_logs_dir(resolved_bus) / filename
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def open_trusted_log_for_read(task_id: str, *, bus_dir: str | Path | None = None) -> tuple[Any, Path]:
    if not is_valid_task_id(task_id):
        raise PermissionError(f"Invalid task_id for log read: {task_id!r}")
    resolved_bus = get_bus_dir(bus_dir)
    dir_fd = open_trusted_logs_dir_fd(resolved_bus, create=False)
    filename = f"{task_id}.log"
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(filename, flags, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise PermissionError(f"Refusing non-regular task log: {filename}")
        fh = os.fdopen(fd, "r", encoding="utf-8", errors="replace")
        return fh, get_logs_dir(resolved_bus) / filename
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def read_trusted_log_slice(
    task_id: str,
    *,
    start_line: int | None = None,
    limit_lines: int = 80,
    tail_lines: int = 80,
    max_bytes: int = MAX_LOG_SLICE_BYTES,
    bus_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Read either a 1-based line range [start_line, start_line+limit_lines) or trailing lines (byte-capped)."""
    fh, _path = open_trusted_log_for_read(task_id, bus_dir=bus_dir)
    safe_max_bytes = max(1024, int(max_bytes))
    with fh:
        if start_line is not None:
            safe_start = max(1, int(start_line))
            safe_limit = max(1, min(int(limit_lines), 500))
            collected: list[str] = []
            collected_bytes = 0
            truncated_bytes = False
            total_lines = 0
            for idx, line in enumerate(fh, start=1):
                total_lines = idx
                if safe_start <= idx < safe_start + safe_limit:
                    line_b = len(line.encode("utf-8", errors="replace"))
                    if collected_bytes + line_b > safe_max_bytes:
                        if not collected:
                            collected.append(line[: max(1, safe_max_bytes // 4)] + "\n...[line truncated]...\n")
                        truncated_bytes = True
                    elif not truncated_bytes:
                        collected.append(line)
                        collected_bytes += line_b
            end_line = safe_start + len(collected) - 1 if collected else 0
            return {
                "start_line": safe_start,
                "end_line": end_line,
                "total_lines": total_lines,
                "has_more": (end_line < total_lines) or truncated_bytes if collected else False,
                "truncated": truncated_bytes,
                "content": "".join(collected),
            }
        safe_tail = max(1, min(int(tail_lines), 500))
        buf: deque[str] = deque(maxlen=safe_tail)
        total_lines = 0
        for idx, line in enumerate(fh, start=1):
            total_lines = idx
            buf.append(line)
        content = "".join(buf)
        truncated_bytes = False
        encoded = content.encode("utf-8", errors="replace")
        if len(encoded) > safe_max_bytes:
            content = "...[tail truncated to max bytes]...\n" + encoded[-safe_max_bytes:].decode("utf-8", errors="ignore")
            truncated_bytes = True
        return {
            "total_lines": total_lines,
            "truncated": truncated_bytes,
            "content": content,
        }


def verify_trusted_service_log_target(
    filename: str,
    *,
    bus_dir: str | Path | None = None,
    create_dir: bool = True,
) -> Path:
    if "/" in filename or "\\" in filename or filename in ("", ".", ".."):
        raise PermissionError(f"Invalid service log filename: {filename!r}")
    resolved_bus = get_bus_dir(bus_dir)
    dir_fd = open_trusted_logs_dir_fd(resolved_bus, create=create_dir)
    os.close(dir_fd)
    target = get_logs_dir(resolved_bus) / filename
    if target.is_symlink():
        raise PermissionError(f"Refusing symlink service log: {target}")
    return target


# --- Capabilities atomic read/write ---

def write_capabilities(payload: dict[str, Any], *, bus_dir: str | Path | None = None) -> None:
    resolved_bus = get_bus_dir(bus_dir)
    resolved_bus.mkdir(parents=True, exist_ok=True)
    target = get_capabilities_path(resolved_bus)
    if target.is_symlink():
        raise PermissionError(f"Refusing symlink capabilities.json: {target}")
    tmp_path = resolved_bus / f".capabilities.{os.getpid()}.{threading.get_ident()}.tmp"
    raw_bytes = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    fd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        view = memoryview(raw_bytes)
        written = 0
        while written < len(raw_bytes):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write (0 bytes) while writing capabilities.json")
            written += n
        os.fsync(fd)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    try:
        os.replace(str(tmp_path), str(target))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def read_capabilities(*, bus_dir: str | Path | None = None) -> dict[str, Any] | None:
    target = get_capabilities_path(bus_dir)
    if not target.is_file() or target.is_symlink():
        return None
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return None


# --- Pruning (SQL-level protection for non-terminal & cleanup_status='pending') ---

def _scan_orphan_task_logs(
    dir_fd: int,
    *,
    live_task_ids: set[str],
    skip_filenames: set[str],
    cutoff_epoch: float,
    dry_run: bool,
) -> tuple[int, int]:
    """Scan trusted `logs/` dir_fd for expired regular non-symlink `task_*.log` absent from `tasks`."""
    orphan_logs = 0
    orphan_bytes = 0
    try:
        entries = os.listdir(dir_fd)
    except OSError:
        return 0, 0
    for fname in entries:
        if fname in skip_filenames or not fname.endswith(".log"):
            continue
        tid = fname[:-4]
        if not is_valid_task_id(tid) or tid in live_task_ids:
            continue
        try:
            st = os.lstat(fname, dir_fd=dir_fd)
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_mtime >= cutoff_epoch:
                continue
            if not dry_run:
                os.unlink(fname, dir_fd=dir_fd)
            orphan_logs += 1
            orphan_bytes += st.st_size
        except OSError:
            continue
    return orphan_logs, orphan_bytes


def prune_tasks(
    *,
    keep_days: int = config.DEFAULT_PRUNE_KEEP_DAYS,
    keep_min: int = config.DEFAULT_PRUNE_KEEP_MIN,
    max_tasks: int = config.DEFAULT_PRUNE_MAX_TASKS,
    dry_run: bool = False,
    bus_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Prune old terminal tasks, their logs, and expired orphan `task_*.log` files."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return {
            "deleted_tasks": 0,
            "deleted_logs": 0,
            "deleted_orphan_logs": 0,
            "freed_bytes": 0,
            "keep_days": keep_days,
            "keep_min": keep_min,
            "max_tasks": max_tasks,
        }
    now_dt = datetime.now(timezone.utc)
    cutoff = (now_dt - timedelta(days=max(0, keep_days))).isoformat(timespec="milliseconds")
    cutoff_epoch = now_dt.timestamp() - max(0, keep_days) * 86400.0
    with _db_conn(resolved_bus) as conn:
        all_rows = conn.execute(
            """
            SELECT t.id, t.status, t.created_at, COALESCE(f.cleanup_status, 'none') AS cleanup_status
            FROM tasks t
            LEFT JOIN file_tasks f ON f.task_id = t.id
            ORDER BY t.created_at DESC;
            """
        ).fetchall()

    all_task_ids = {str(r["id"]) for r in all_rows}
    protected_ids = {r["id"] for r in all_rows[: max(0, keep_min)]}
    candidates: list[str] = []
    for idx, r in enumerate(all_rows):
        if r["status"] not in TERMINAL_STATUSES:
            continue
        if r["cleanup_status"] == "pending":
            continue
        if r["id"] in protected_ids:
            continue
        over_max = max_tasks > 0 and idx >= max_tasks
        too_old = keep_days > 0 and str(r["created_at"]) < cutoff
        if over_max or too_old:
            candidates.append(str(r["id"]))

    deleted_tasks = len(candidates)
    deleted_logs = 0
    deleted_orphan_logs = 0
    freed_bytes = 0

    if dry_run:
        dir_fd: int | None = None
        try:
            dir_fd = open_trusted_logs_dir_fd(resolved_bus, create=False)
        except (OSError, PermissionError):
            dir_fd = None
        try:
            if dir_fd is not None:
                handled: set[str] = set()
                for tid in candidates:
                    if is_valid_task_id(tid):
                        fname = f"{tid}.log"
                        handled.add(fname)
                        try:
                            st = os.lstat(fname, dir_fd=dir_fd)
                            if stat.S_ISREG(st.st_mode):
                                deleted_logs += 1
                                freed_bytes += st.st_size
                        except OSError:
                            pass
                if keep_days > 0:
                    orph_cnt, orph_bytes = _scan_orphan_task_logs(
                        dir_fd,
                        live_task_ids=all_task_ids,
                        skip_filenames=handled,
                        cutoff_epoch=cutoff_epoch,
                        dry_run=True,
                    )
                    deleted_orphan_logs += orph_cnt
                    deleted_logs += orph_cnt
                    freed_bytes += orph_bytes
        finally:
            if dir_fd is not None:
                os.close(dir_fd)
        return {
            "deleted_tasks": deleted_tasks,
            "deleted_logs": deleted_logs,
            "deleted_orphan_logs": deleted_orphan_logs,
            "freed_bytes": freed_bytes,
            "keep_days": keep_days,
            "keep_min": keep_min,
            "max_tasks": max_tasks,
        }

    actually_deleted = 0
    remaining_task_ids: set[str] = set(all_task_ids)
    with _db_conn(resolved_bus) as conn:
        if candidates:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                for i in range(0, len(candidates), PRUNE_DELETE_BATCH_SIZE):
                    batch = candidates[i : i + PRUNE_DELETE_BATCH_SIZE]
                    placeholders = ",".join("?" for _ in batch)
                    cur = conn.execute(
                        f"""
                        DELETE FROM tasks
                        WHERE id IN ({placeholders})
                          AND status IN ('done', 'failed', 'cancelled')
                          AND NOT EXISTS (
                              SELECT 1 FROM file_tasks ft
                              WHERE ft.task_id = tasks.id AND ft.cleanup_status = 'pending'
                          );
                        """,
                        batch,
                    )
                    actually_deleted += max(0, cur.rowcount)
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise
        remaining_task_ids = {str(r[0]) for r in conn.execute("SELECT id FROM tasks;").fetchall()}

    dir_fd = None
    try:
        dir_fd = open_trusted_logs_dir_fd(resolved_bus, create=False)
    except (OSError, PermissionError):
        dir_fd = None
    try:
        if dir_fd is not None:
            handled = set()
            for tid in candidates:
                if is_valid_task_id(tid) and tid not in remaining_task_ids:
                    fname = f"{tid}.log"
                    handled.add(fname)
                    try:
                        st = os.lstat(fname, dir_fd=dir_fd)
                        if stat.S_ISREG(st.st_mode):
                            os.unlink(fname, dir_fd=dir_fd)
                            deleted_logs += 1
                            freed_bytes += st.st_size
                    except OSError:
                        pass
            if keep_days > 0:
                orph_cnt, orph_bytes = _scan_orphan_task_logs(
                    dir_fd,
                    live_task_ids=remaining_task_ids,
                    skip_filenames=handled,
                    cutoff_epoch=cutoff_epoch,
                    dry_run=False,
                )
                deleted_orphan_logs += orph_cnt
                deleted_logs += orph_cnt
                freed_bytes += orph_bytes
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    return {
        "deleted_tasks": actually_deleted,
        "deleted_logs": deleted_logs,
        "deleted_orphan_logs": deleted_orphan_logs,
        "freed_bytes": freed_bytes,
        "keep_days": keep_days,
        "keep_min": keep_min,
        "max_tasks": max_tasks,
    }


# --- Quota Snapshots, Reservations, Cooldowns & Atomic Auto-Routing ---


def _bump_quota_refresh_request_conn(
    conn: sqlite3.Connection,
    providers: list[str],
) -> None:
    clean_provs = sorted({str(p).strip().lower() for p in providers if str(p).strip()})
    if not clean_provs:
        return
    gen_row = conn.execute(
        "SELECT value FROM schema_meta WHERE key = 'quota_refresh_request_gen' LIMIT 1;"
    ).fetchone()
    cur_gen = int(gen_row["value"]) if gen_row is not None and str(gen_row["value"]).isdigit() else 0
    prev_row = conn.execute(
        "SELECT value FROM schema_meta WHERE key = 'quota_refresh_request_providers' LIMIT 1;"
    ).fetchone()
    prev_provs: set[str] = set()
    if prev_row is not None:
        try:
            loaded = json.loads(str(prev_row["value"]))
            if isinstance(loaded, list):
                prev_provs = {str(x).strip().lower() for x in loaded if str(x).strip()}
        except json.JSONDecodeError:
            pass
    merged = sorted(prev_provs | set(clean_provs))
    conn.execute(
        "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('quota_refresh_request_gen', ?);",
        (str(cur_gen + 1),),
    )
    conn.execute(
        "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('quota_refresh_request_providers', ?);",
        (json.dumps(merged),),
    )


def request_quota_refresh(
    providers: list[str] | tuple[str, ...],
    *,
    bus_dir: str | Path | None = None,
) -> None:
    """Signal the background Worker to coalesce-refresh quota snapshots without invoking CLIs in MCP."""
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            _bump_quota_refresh_request_conn(conn, list(providers))
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
    wake.signal_wake(resolved_bus)


def read_quota_refresh_request(
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> tuple[int, list[str]]:
    """Read the latest MCP-to-Worker quota refresh request generation and requested providers."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return 0, []
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        gen_row = conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'quota_refresh_request_gen' LIMIT 1;"
        ).fetchone()
        prov_row = conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'quota_refresh_request_providers' LIMIT 1;"
        ).fetchone()
    gen = int(gen_row["value"]) if gen_row is not None and str(gen_row["value"]).isdigit() else 0
    provs: list[str] = []
    if prov_row is not None:
        try:
            loaded = json.loads(str(prov_row["value"]))
            if isinstance(loaded, list):
                provs = [str(x).strip().lower() for x in loaded if str(x).strip()]
        except json.JSONDecodeError:
            provs = []
    return gen, provs


def _load_routing_state_conn(
    conn: sqlite3.Connection,
    *,
    now_dt: datetime | None = None,
) -> tuple[
    dict[tuple[str, str, str], quota.BucketQuotaSnapshot],
    list[routing.ActiveReservation],
    dict[tuple[str, str, str], routing.ActiveCooldown],
    dict[tuple[str, str, str], int],
]:
    """Read snapshots, reservations, cooldowns, and inflight counts within an active SQLite connection."""
    ref_now = now_dt.astimezone(timezone.utc) if now_dt is not None else datetime.now(timezone.utc)
    future_cutoff = ref_now + timedelta(seconds=quota.MAX_TELEMETRY_FUTURE_SKEW_SECONDS)
    snap_rows = conn.execute(
        """
        SELECT provider, account_scope, limit_id, window_seconds,
               remaining_pct, reset_at, observed_at, state, source,
               observation_version, last_known_exhausted, updated_at
        FROM quota_snapshots;
        """
    ).fetchall()

    grouped_windows: dict[tuple[str, str, str], dict[int, quota.QuotaWindow]] = {}
    grouped_meta: dict[tuple[str, str, str], tuple[str, int, str, bool, bool]] = {}
    for r in snap_rows:
        bkey = (str(r["provider"]), str(r["account_scope"]), str(r["limit_id"]))
        obs = str(r["observed_at"])
        upd = str(r["updated_at"]) if r["updated_at"] else ""
        src = str(r["source"])
        obs_dt = quota.parse_utc_iso(obs)
        upd_dt = quota.parse_utc_iso(upd) if upd else None
        is_future_quarantined = (
            src == "quarantined_future_telemetry"
            or (obs_dt is not None and obs_dt > future_cutoff)
            or (
                obs_dt is not None
                and upd_dt is not None
                and obs_dt > upd_dt + timedelta(seconds=quota.MAX_TELEMETRY_FUTURE_SKEW_SECONDS)
            )
        )
        win_state = "unknown" if is_future_quarantined else str(r["state"])
        win_remaining = None if is_future_quarantined else (float(r["remaining_pct"]) if r["remaining_pct"] is not None else None)
        win_reset = None if is_future_quarantined else (str(r["reset_at"]) if r["reset_at"] else None)
        safe_obs = (upd if (upd_dt is not None and upd_dt <= future_cutoff) else "") if is_future_quarantined else obs
        win = quota.QuotaWindow(
            window_seconds=int(r["window_seconds"]),
            remaining_pct=win_remaining,
            reset_at=win_reset,
            observed_at=safe_obs,
            state=win_state,  # type: ignore[arg-type]
            source="quarantined_future_telemetry" if is_future_quarantined else src,
        )
        grouped_windows.setdefault(bkey, {})[win.window_seconds] = win
        prev = grouped_meta.get(bkey)
        ver = int(r["observation_version"] or 1)
        exh = bool(r["last_known_exhausted"])
        if prev is None:
            grouped_meta[bkey] = (safe_obs, ver, win.source, exh, not is_future_quarantined)
        else:
            prev_obs, prev_ver, prev_src, prev_exh, prev_trusted = prev
            if not is_future_quarantined:
                if not prev_trusted or obs > prev_obs:
                    best_obs = obs
                    best_src = src
                else:
                    best_obs = prev_obs
                    best_src = prev_src
                grouped_meta[bkey] = (best_obs, max(ver, prev_ver), best_src, prev_exh or exh, True)
            else:
                grouped_meta[bkey] = (prev_obs, max(ver, prev_ver), prev_src, prev_exh or exh, prev_trusted)

    snapshots: dict[tuple[str, str, str], quota.BucketQuotaSnapshot] = {}
    for bkey, wins in grouped_windows.items():
        obs, ver, src, exh, _trusted = grouped_meta[bkey]
        snapshots[bkey] = quota.BucketQuotaSnapshot(
            bucket=quota.QuotaBucket(provider=bkey[0], account_scope=bkey[1], limit_id=bkey[2]),
            windows=wins,
            observed_at=obs,
            observation_version=ver,
            source=src,
            last_known_exhausted=exh,
        )

    res_rows = conn.execute(
        """
        SELECT task_id, provider, account_scope, limit_id, cost_5h, cost_week, status,
               reconciled_5h, reconciled_week
        FROM quota_reservations
        WHERE status IN ('active', 'awaiting_reconcile');
        """
    ).fetchall()
    reservations: list[routing.ActiveReservation] = []
    reserved_bucket_by_task: dict[str, tuple[str, str, str]] = {}
    for r in res_rows:
        bkey = (str(r["provider"]), str(r["account_scope"]), str(r["limit_id"]))
        st = str(r["status"])
        c5 = 0.0 if (st == "awaiting_reconcile" and int(r["reconciled_5h"] or 0)) else float(r["cost_5h"])
        cw = 0.0 if (st == "awaiting_reconcile" and int(r["reconciled_week"] or 0)) else float(r["cost_week"])
        res = routing.ActiveReservation(
            task_id=str(r["task_id"]),
            bucket_key=bkey,
            cost_5h=c5,
            cost_week=cw,
            status=st,
        )
        reservations.append(res)
        if res.status == "active":
            reserved_bucket_by_task[res.task_id] = bkey

    cd_rows = conn.execute(
        """
        SELECT provider, account_scope, limit_id, reason, until_at, consecutive_failures
        FROM route_cooldowns;
        """
    ).fetchall()
    cooldowns: dict[tuple[str, str, str], routing.ActiveCooldown] = {}
    for r in cd_rows:
        bkey = (str(r["provider"]), str(r["account_scope"]), str(r["limit_id"]))
        cooldowns[bkey] = routing.ActiveCooldown(
            bucket_key=bkey,
            reason=str(r["reason"]),
            until_at=str(r["until_at"]) if r["until_at"] else None,
            consecutive_failures=int(r["consecutive_failures"] or 1),
        )

    inflight_by_bucket: dict[tuple[str, str, str], int] = {}
    inflight_rows = conn.execute(
        """
        SELECT id, runner, model
        FROM tasks
        WHERE status IN ('pending', 'running') AND runner IN ('agy', 'codex');
        """
    ).fetchall()
    for r in inflight_rows:
        tid = str(r["id"])
        bkey = reserved_bucket_by_task.get(tid)
        if bkey is None:
            resolved = quota.resolve_model_quota_bucket(str(r["runner"]), r["model"])
            if resolved is not None:
                bkey = resolved.key
        if bkey is not None:
            inflight_by_bucket[bkey] = inflight_by_bucket.get(bkey, 0) + 1

    return snapshots, reservations, cooldowns, inflight_by_bucket


def get_reservation_bucket_key(
    task_id: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 5000,
) -> tuple[str, str, str] | None:
    """Look up the persisted quota bucket key for an auto-routed task from quota_reservations."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return None
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        row = conn.execute(
            "SELECT provider, account_scope, limit_id FROM quota_reservations WHERE task_id = ? LIMIT 1;",
            (task_id,),
        ).fetchone()
    if row is None:
        return None
    return (str(row["provider"]), str(row["account_scope"]), str(row["limit_id"]))


def get_prestart_gate_snapshot(
    task_id: str,
    *,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 5000,
) -> tuple[
    tuple[str, str, str] | None,
    str | None,
    bool,
    dict[tuple[str, str, str], quota.BucketQuotaSnapshot],
    list[routing.ActiveReservation],
    dict[tuple[str, str, str], routing.ActiveCooldown],
    dict[tuple[str, str, str], int],
]:
    """Atomically read reservation status/bucket, task cancel_requested, and routing state in one snapshot."""
    resolved_bus = get_bus_dir(bus_dir)
    db_file = resolved_bus / "bus.db"
    if not db_file.is_file():
        raise FileNotFoundError(f"Missing Worker routing database: {db_file}")
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN;")
        try:
            res_row = conn.execute(
                "SELECT provider, account_scope, limit_id, status FROM quota_reservations WHERE task_id = ? LIMIT 1;",
                (task_id,),
            ).fetchone()
            res_bkey = (
                (str(res_row["provider"]), str(res_row["account_scope"]), str(res_row["limit_id"]))
                if res_row is not None
                else None
            )
            res_status = str(res_row["status"]) if res_row is not None else None
            t_row = conn.execute(
                "SELECT cancel_requested FROM tasks WHERE id = ? LIMIT 1;",
                (task_id,),
            ).fetchone()
            cancel_req = bool(t_row is not None and int(t_row["cancel_requested"] or 0) != 0)
            snapshots, reservations, cooldowns, inflight_by_bucket = _load_routing_state_conn(conn)
            return res_bkey, res_status, cancel_req, snapshots, reservations, cooldowns, inflight_by_bucket
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")


def get_routing_state(
    *,
    bus_dir: str | Path | None = None,
    read_only_conn: bool = False,
    busy_timeout_ms: int | None = None,
) -> tuple[
    dict[tuple[str, str, str], quota.BucketQuotaSnapshot],
    list[routing.ActiveReservation],
    dict[tuple[str, str, str], routing.ActiveCooldown],
    dict[tuple[str, str, str], int],
]:
    """Read a consistent routing state snapshot (snapshots, reservations, cooldowns, inflight counts)."""
    resolved_bus = get_bus_dir(bus_dir)
    db_file = resolved_bus / "bus.db"
    if not db_file.is_file():
        if read_only_conn:
            return {}, [], {}, {}
        raise FileNotFoundError(f"Missing Worker routing database: {db_file}")
    eff_busy = (5000 if read_only_conn else 15000) if busy_timeout_ms is None else int(busy_timeout_ms)
    conn_ctx = (
        _db_conn_readonly(resolved_bus, busy_timeout_ms=eff_busy)
        if read_only_conn
        else _db_conn(resolved_bus, busy_timeout_ms=eff_busy)
    )
    try:
        with conn_ctx as conn:
            conn.execute("BEGIN;")
            try:
                return _load_routing_state_conn(conn)
            finally:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
    except sqlite3.OperationalError as exc:
        # Handle pre-migration DB ONLY in explicit read-only mode when routing tables don't exist yet (P1-09).
        if read_only_conn and "no such table" in str(exc).lower():
            return {}, [], {}, {}
        raise


def _clear_auth_error_preserving_timed_conn(
    conn: sqlite3.Connection,
    provider: str,
    account_scope: str,
    limit_id: str,
    now_utc: datetime,
    ts: str,
) -> int:
    """Clear auth_error on a bucket, restoring any still-active layered timed cooldown or deleting the row."""
    row = conn.execute(
        """
        SELECT timed_reason, timed_until_at
        FROM route_cooldowns
        WHERE provider = ? AND account_scope = ? AND limit_id = ?
          AND (auth_error_active = 1 OR reason = 'auth_error')
        LIMIT 1;
        """,
        (provider, account_scope, limit_id),
    ).fetchone()
    if row is None:
        return 0
    t_reason = row["timed_reason"]
    t_until = row["timed_until_at"]
    t_dt = quota.parse_utc_iso(t_until) if t_until else None
    if t_reason in ("rate_limited", "quota_exhausted") and t_dt is not None and t_dt > now_utc:
        cur = conn.execute(
            """
            UPDATE route_cooldowns
            SET reason = ?,
                until_at = ?,
                auth_error_active = 0,
                auth_error_updated_at = NULL,
                updated_at = ?
            WHERE provider = ? AND account_scope = ? AND limit_id = ?;
            """,
            (str(t_reason), str(t_until), ts, provider, account_scope, limit_id),
        )
    else:
        cur = conn.execute(
            """
            DELETE FROM route_cooldowns
            WHERE provider = ? AND account_scope = ? AND limit_id = ?;
            """,
            (provider, account_scope, limit_id),
        )
    return max(0, cur.rowcount)


def upsert_quota_snapshots(
    snapshots_by_bucket: dict[tuple[str, str, str], dict[int, quota.QuotaWindow]],
    *,
    bus_dir: str | Path | None = None,
    now_iso: str | None = None,
    clear_auth_error_buckets: set[tuple[str, str, str]] | None = None,
    probe_started_at: str | None = None,
) -> int:
    """Persist normalized quota windows, maintain monotonic versions, reconcile awaiting reservations, and conditionally clear auth_error."""
    if not snapshots_by_bucket:
        return 0
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    ts = now_iso or utc_now_iso()
    now_dt = quota.parse_utc_iso(ts) or datetime.now(timezone.utc)
    future_cutoff = now_dt + timedelta(seconds=quota.MAX_TELEMETRY_FUTURE_SKEW_SECONDS)
    probe_start_dt = quota.parse_utc_iso(probe_started_at) if probe_started_at else None
    reconciled_total = 0

    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            for (provider, account_scope, limit_id), win_map in snapshots_by_bucket.items():
                if not win_map:
                    continue
                trusted_updates_by_window: dict[int, tuple[int, str]] = {}
                accepted_non_bucket_trusted = False

                # Bucket-level exhaustion check for opt-in runner-writable telemetry (R3-P1-04):
                # block cross-window writes whenever ANY window or active cooldown marks the bucket exhausted.
                bucket_has_exhausted = False
                if any(w.source == "codex_bucket_jsonl" for w in win_map.values()):
                    exh_row = conn.execute(
                        """
                        SELECT 1 FROM quota_snapshots
                        WHERE provider = ? AND account_scope = ? AND limit_id = ?
                          AND last_known_exhausted = 1
                        LIMIT 1;
                        """,
                        (provider, account_scope, limit_id),
                    ).fetchone()
                    if exh_row is not None:
                        bucket_has_exhausted = True
                    else:
                        cd_exh = conn.execute(
                            """
                            SELECT reason, until_at, timed_reason, timed_until_at
                            FROM route_cooldowns
                            WHERE provider = ? AND account_scope = ? AND limit_id = ?
                            LIMIT 1;
                            """,
                            (provider, account_scope, limit_id),
                        ).fetchone()
                        if cd_exh is not None:
                            for r_col, u_col in (("reason", "until_at"), ("timed_reason", "timed_until_at")):
                                if cd_exh[r_col] == "quota_exhausted":
                                    u_dt = quota.parse_utc_iso(cd_exh[u_col]) if cd_exh[u_col] else None
                                    if u_dt is None or u_dt > now_dt:
                                        bucket_has_exhausted = True
                                        break

                for window_seconds, win in win_map.items():
                    new_obs_dt = quota.parse_utc_iso(win.observed_at)
                    # Reject future-dated telemetry beyond bounded clock skew across all sources (R2-P1-08 / R4-P1-03).
                    if new_obs_dt is not None and new_obs_dt > future_cutoff:
                        continue
                    if win.source == "codex_bucket_jsonl" and new_obs_dt is None:
                        continue

                    existing = conn.execute(
                        """
                        SELECT remaining_pct, reset_at, observed_at, state, source,
                               observation_version, last_known_exhausted, exhausted_at, updated_at
                        FROM quota_snapshots
                        WHERE provider = ? AND account_scope = ? AND limit_id = ? AND window_seconds = ?
                        LIMIT 1;
                        """,
                        (provider, account_scope, limit_id, int(window_seconds)),
                    ).fetchone()

                    existing_src = str(existing["source"]) if existing is not None else ""
                    old_obs_dt = quota.parse_utc_iso(existing["observed_at"]) if existing is not None else None
                    old_upd_dt = (
                        quota.parse_utc_iso(existing["updated_at"])
                        if (existing is not None and existing["updated_at"])
                        else None
                    )
                    old_is_implausible_future = bool(
                        existing is not None
                        and (
                            existing_src == "quarantined_future_telemetry"
                            or (old_obs_dt is not None and old_obs_dt > future_cutoff)
                            or (
                                old_obs_dt is not None
                                and old_upd_dt is not None
                                and old_obs_dt > old_upd_dt + timedelta(seconds=quota.MAX_TELEMETRY_FUTURE_SKEW_SECONDS)
                            )
                        )
                    )

                    # Do not let untrusted bucket telemetry overwrite quarantined future telemetry.
                    if win.source == "codex_bucket_jsonl" and existing is not None and old_is_implausible_future:
                        continue

                    # Source precedence (R3-P1-04):
                    # 1. Untrusted `codex_bucket_jsonl` cannot overwrite a still-valid trusted `codex_session_jsonl` row.
                    if win.source == "codex_bucket_jsonl" and existing is not None and existing_src == "codex_session_jsonl":
                        old_reset_dt = quota.parse_utc_iso(existing["reset_at"]) if existing["reset_at"] else None
                        trusted_still_valid = False
                        if str(existing["state"]) in ("known", "disabled"):
                            if old_reset_dt is not None and old_reset_dt > now_dt:
                                trusted_still_valid = True
                            elif (
                                old_reset_dt is None
                                and old_obs_dt is not None
                                and old_obs_dt <= future_cutoff
                                and (now_dt - old_obs_dt).total_seconds()
                                <= routing.DEFAULT_UNTOUCHED_SNAPSHOT_MAX_AGE_SECONDS
                            ):
                                trusted_still_valid = True
                        if trusted_still_valid:
                            continue

                    # 2. Trusted `codex_session_jsonl` supersedes `codex_bucket_jsonl` on equal or future-skewed timestamps.
                    allow_trusted_supersede_bucket = bool(
                        existing is not None
                        and existing_src == "codex_bucket_jsonl"
                        and win.source == "codex_session_jsonl"
                        and (
                            (new_obs_dt is not None and old_obs_dt is not None and new_obs_dt >= old_obs_dt)
                            or (old_obs_dt is not None and old_obs_dt > now_dt)
                        )
                    )

                    # Reject stale observations consistently across providers (ignoring quarantined future timestamps) (R2-P1-06/08).
                    if (
                        existing is not None
                        and not old_is_implausible_future
                        and not allow_trusted_supersede_bucket
                        and new_obs_dt is not None
                        and old_obs_dt is not None
                        and (
                            new_obs_dt < old_obs_dt
                            or (win.source in ("codex_session_jsonl", "codex_bucket_jsonl") and new_obs_dt == old_obs_dt)
                        )
                    ):
                        continue

                    floor = (
                        routing.DEFAULT_FLOOR_5H
                        if int(window_seconds) == quota.WINDOW_5H_SECONDS
                        else routing.DEFAULT_FLOOR_WEEK
                    )
                    prev_exh_flag = int(existing["last_known_exhausted"] or 0) if existing is not None else 0
                    # Privilege downgrade for opt-in runner-writable bucket telemetry (R3-P1-04):
                    # never write to a bucket/window with any active exhaustion; require trusted source or explicit recovery.
                    if win.source == "codex_bucket_jsonl" and (bucket_has_exhausted or prev_exh_flag == 1):
                        continue
                    prev_exh_at = (
                        str(existing["exhausted_at"] or existing["updated_at"] or existing["observed_at"])
                        if (existing is not None and prev_exh_flag == 1)
                        else None
                    )
                    prev_exh_dt = quota.parse_utc_iso(prev_exh_at) if prev_exh_at else None
                    # Normalize implausible future exhausted_at so quarantined rows can recover on genuine observations (R5-P2-03).
                    if prev_exh_dt is not None and (
                        prev_exh_dt > future_cutoff
                        or (old_upd_dt is not None and prev_exh_dt > old_upd_dt + timedelta(seconds=quota.MAX_TELEMETRY_FUTURE_SKEW_SECONDS))
                    ):
                        prev_exh_dt = old_upd_dt if (old_upd_dt is not None and old_upd_dt <= future_cutoff) else None
                        prev_exh_at = quota.format_utc_iso(prev_exh_dt) if prev_exh_dt is not None else None
                    # Causal guard (R3-P1-03 / R4-P1-02 / R6-P1-01): skip overwriting an exhausted/invalidated
                    # window with any known observation predating (or equal to) recorded exhaustion, even if
                    # remaining_pct is below the default floor (which a custom lower-floor profile could admit).
                    if (
                        win.state == "known"
                        and prev_exh_flag == 1
                        and prev_exh_dt is not None
                        and (new_obs_dt is None or new_obs_dt <= prev_exh_dt)
                    ):
                        continue

                    if win.state == "disabled" or (win.state == "known" and win.remaining_pct is not None and win.remaining_pct <= floor):
                        last_known_exhausted = 1
                        cand_exh_at = win.observed_at or ts
                        cand_exh_dt = quota.parse_utc_iso(cand_exh_at)
                        if prev_exh_dt is not None and (cand_exh_dt is None or prev_exh_dt > cand_exh_dt):
                            exhausted_at = prev_exh_at
                        else:
                            exhausted_at = cand_exh_at
                    elif win.state == "known" and win.remaining_pct is not None:
                        last_known_exhausted = 0
                        exhausted_at = None
                    else:
                        last_known_exhausted = prev_exh_flag
                        exhausted_at = prev_exh_at

                    if existing is None:
                        new_version = 1
                        is_newer_trusted = win.state in ("known", "disabled")
                    else:
                        old_ver = int(existing["observation_version"] or 1)
                        obs_advanced = (
                            old_is_implausible_future
                            or allow_trusted_supersede_bucket
                            or (
                                new_obs_dt is not None
                                and (old_obs_dt is None or new_obs_dt > old_obs_dt)
                            )
                        )
                        val_changed = (
                            win.remaining_pct != existing["remaining_pct"]
                            or win.reset_at != existing["reset_at"]
                            or win.state != existing["state"]
                        )
                        if win.state in ("known", "disabled") and (obs_advanced or val_changed):
                            new_version = old_ver + 1
                            is_newer_trusted = True
                        else:
                            new_version = old_ver
                            is_newer_trusted = False

                    # Runner-writable bucket telemetry must NEVER self-reconcile awaiting_reconcile reservations (R3-P1-04).
                    if win.source == "codex_bucket_jsonl":
                        is_newer_trusted = False

                    conn.execute(
                        """
                        INSERT INTO quota_snapshots (
                            provider, account_scope, limit_id, window_seconds,
                            remaining_pct, reset_at, observed_at, state, source,
                            observation_version, last_known_exhausted, exhausted_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(provider, account_scope, limit_id, window_seconds) DO UPDATE SET
                            remaining_pct = excluded.remaining_pct,
                            reset_at = excluded.reset_at,
                            observed_at = excluded.observed_at,
                            state = excluded.state,
                            source = excluded.source,
                            observation_version = excluded.observation_version,
                            last_known_exhausted = excluded.last_known_exhausted,
                            exhausted_at = excluded.exhausted_at,
                            updated_at = excluded.updated_at;
                        """,
                        (
                            provider,
                            account_scope,
                            limit_id,
                            int(window_seconds),
                            win.remaining_pct,
                            win.reset_at,
                            win.observed_at,
                            win.state,
                            win.source,
                            new_version,
                            last_known_exhausted,
                            exhausted_at,
                            ts,
                        ),
                    )
                    if win.source != "codex_bucket_jsonl" and win.state in ("known", "disabled"):
                        accepted_non_bucket_trusted = True
                    if is_newer_trusted:
                        trusted_updates_by_window[int(window_seconds)] = (new_version, win.observed_at)

                # Conditional auth_error recovery inside the SAME transaction (R2-P1-06 / R3-P1-02):
                # requires at least one ACCEPTED non-bucket trusted (known/disabled) window AND causal probe_started_at > auth_error_updated_at;
                # restores any still-active layered timed cooldown instead of deleting it.
                bkey = (provider, account_scope, limit_id)
                if (
                    clear_auth_error_buckets is not None
                    and bkey in clear_auth_error_buckets
                    and accepted_non_bucket_trusted
                ):
                    cd_row = conn.execute(
                        """
                        SELECT reason, auth_error_active, auth_error_updated_at, timed_reason, timed_until_at, updated_at
                        FROM route_cooldowns
                        WHERE provider = ? AND account_scope = ? AND limit_id = ?
                          AND (auth_error_active = 1 OR reason = 'auth_error')
                        LIMIT 1;
                        """,
                        (provider, account_scope, limit_id),
                    ).fetchone()
                    if cd_row is not None:
                        cd_upd_dt = quota.parse_utc_iso(cd_row["auth_error_updated_at"] or cd_row["updated_at"])
                        eff_start_dt = probe_start_dt or now_dt
                        if cd_upd_dt is None or eff_start_dt > cd_upd_dt:
                            _clear_auth_error_preserving_timed_conn(
                                conn, provider, account_scope, limit_id, now_dt, ts
                            )

                # Independent per-window reconciliation with causal observed_at >= completed_at check (P1-03).
                if trusted_updates_by_window:
                    awaiting_rows = conn.execute(
                        """
                        SELECT task_id, baseline_version_5h, baseline_version_week,
                               reconciled_5h, reconciled_week, completed_at
                        FROM quota_reservations
                        WHERE provider = ? AND account_scope = ? AND limit_id = ?
                          AND status = 'awaiting_reconcile';
                        """,
                        (provider, account_scope, limit_id),
                    ).fetchall()
                    for ar in awaiting_rows:
                        r5 = int(ar["reconciled_5h"] or 0)
                        rw = int(ar["reconciled_week"] or 0)
                        comp_dt = quota.parse_utc_iso(ar["completed_at"]) if ar["completed_at"] else None

                        if not r5 and quota.WINDOW_5H_SECONDS in trusted_updates_by_window:
                            new_v5, obs_5 = trusted_updates_by_window[quota.WINDOW_5H_SECONDS]
                            obs_5_dt = quota.parse_utc_iso(obs_5)
                            causal_ok = comp_dt is None or (obs_5_dt is not None and obs_5_dt >= comp_dt)
                            if new_v5 > int(ar["baseline_version_5h"] or 0) and causal_ok:
                                r5 = 1

                        if not rw and quota.WINDOW_WEEK_SECONDS in trusted_updates_by_window:
                            new_vw, obs_w = trusted_updates_by_window[quota.WINDOW_WEEK_SECONDS]
                            obs_w_dt = quota.parse_utc_iso(obs_w)
                            causal_ok = comp_dt is None or (obs_w_dt is not None and obs_w_dt >= comp_dt)
                            if new_vw > int(ar["baseline_version_week"] or 0) and causal_ok:
                                rw = 1

                        if r5 and rw:
                            conn.execute(
                                """
                                UPDATE quota_reservations
                                SET reconciled_5h = 1,
                                    reconciled_week = 1,
                                    status = 'released',
                                    released_at = ?,
                                    updated_at = ?
                                WHERE task_id = ? AND status = 'awaiting_reconcile';
                                """,
                                (ts, ts, str(ar["task_id"])),
                            )
                            reconciled_total += 1
                        elif r5 != int(ar["reconciled_5h"] or 0) or rw != int(ar["reconciled_week"] or 0):
                            conn.execute(
                                """
                                UPDATE quota_reservations
                                SET reconciled_5h = ?,
                                    reconciled_week = ?,
                                    updated_at = ?
                                WHERE task_id = ? AND status = 'awaiting_reconcile';
                                """,
                                (r5, rw, ts, str(ar["task_id"])),
                            )

            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
    return reconciled_total


def mark_provider_snapshots_unknown(
    provider: str,
    *,
    observed_at: str,
    source: str,
    bus_dir: str | Path | None = None,
) -> int:
    """Degrade existing provider snapshots to `unknown` on probe failure while preserving `last_known_exhausted`."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return 0
    ts = utc_now_iso()
    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cur = conn.execute(
                """
                UPDATE quota_snapshots
                SET state = 'unknown',
                    remaining_pct = NULL,
                    observed_at = ?,
                    source = ?,
                    updated_at = ?
                WHERE provider = ?;
                """,
                (observed_at, source, ts, provider),
            )
            conn.execute("COMMIT;")
            return max(0, cur.rowcount)
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def record_route_cooldown(
    bucket_key: tuple[str, str, str],
    *,
    reason: str,
    until_at: str | None,
    bus_dir: str | Path | None = None,
) -> routing.ActiveCooldown:
    """Persist or escalate a bucket-level cooldown (`rate_limited`, `quota_exhausted`, `auth_error`), layering auth_error with timed deadlines."""
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    provider, account_scope, limit_id = bucket_key
    now_utc = datetime.now(timezone.utc)
    ts = utc_now_iso()
    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            existing = conn.execute(
                """
                SELECT reason, until_at, consecutive_failures,
                       auth_error_active, auth_error_updated_at,
                       timed_reason, timed_until_at, updated_at
                FROM route_cooldowns
                WHERE provider = ? AND account_scope = ? AND limit_id = ?
                LIMIT 1;
                """,
                (provider, account_scope, limit_id),
            ).fetchone()
            if existing is not None and str(existing["reason"]) == reason:
                consec = int(existing["consecutive_failures"] or 1) + 1
            else:
                consec = 1

            cur_auth_active = bool(
                existing is not None
                and (int(existing["auth_error_active"] or 0) == 1 or str(existing["reason"]) == "auth_error")
            )
            cur_auth_upd = (
                str(existing["auth_error_updated_at"] or existing["updated_at"])
                if (existing is not None and cur_auth_active)
                else None
            )
            cur_timed_reason: str | None = None
            cur_timed_until: str | None = None
            cur_timed_dt: datetime | None = None
            if existing is not None:
                cand_tr = existing["timed_reason"] or (
                    existing["reason"] if str(existing["reason"]) in ("rate_limited", "quota_exhausted") else None
                )
                cand_tu = existing["timed_until_at"] or (
                    existing["until_at"] if str(existing["reason"]) in ("rate_limited", "quota_exhausted") else None
                )
                if cand_tr in ("rate_limited", "quota_exhausted") and cand_tu:
                    dt = quota.parse_utc_iso(cand_tu)
                    if dt is not None and dt > now_utc:
                        cur_timed_reason = str(cand_tr)
                        cur_timed_until = str(cand_tu)
                        cur_timed_dt = dt

            if reason == "auth_error":
                eff_reason = "auth_error"
                eff_until = None
                auth_active = 1
                auth_upd = ts
                timed_reason = cur_timed_reason
                timed_until = cur_timed_until
            else:
                new_dt = quota.parse_utc_iso(until_at) if until_at else None
                merged_until = until_at
                if cur_timed_dt is not None and (new_dt is None or cur_timed_dt > new_dt):
                    merged_until = cur_timed_until
                if cur_timed_reason == "quota_exhausted":
                    merged_timed_reason = "quota_exhausted"
                else:
                    merged_timed_reason = reason
                timed_reason = merged_timed_reason
                timed_until = merged_until
                if cur_auth_active:
                    eff_reason = "auth_error"
                    eff_until = None
                    auth_active = 1
                    auth_upd = cur_auth_upd or ts
                else:
                    eff_reason = merged_timed_reason
                    eff_until = merged_until
                    auth_active = 0
                    auth_upd = None

            conn.execute(
                """
                INSERT INTO route_cooldowns (
                    provider, account_scope, limit_id, reason, until_at, consecutive_failures,
                    auth_error_active, auth_error_updated_at, timed_reason, timed_until_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider, account_scope, limit_id) DO UPDATE SET
                    reason = excluded.reason,
                    until_at = excluded.until_at,
                    consecutive_failures = excluded.consecutive_failures,
                    auth_error_active = excluded.auth_error_active,
                    auth_error_updated_at = excluded.auth_error_updated_at,
                    timed_reason = excluded.timed_reason,
                    timed_until_at = excluded.timed_until_at,
                    updated_at = excluded.updated_at;
                """,
                (
                    provider,
                    account_scope,
                    limit_id,
                    eff_reason,
                    eff_until,
                    consec,
                    auth_active,
                    auth_upd,
                    timed_reason,
                    timed_until,
                    ts,
                ),
            )
            conn.execute("COMMIT;")
            return routing.ActiveCooldown(
                bucket_key=bucket_key,
                reason=eff_reason,
                until_at=eff_until,
                consecutive_failures=consec,
            )
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def clear_route_cooldown(
    bucket_key: tuple[str, str, str],
    *,
    reason: str | None = None,
    bus_dir: str | Path | None = None,
) -> int:
    """Clear a persisted cooldown for a bucket (all reasons or a specific reason, preserving layered timed cooldowns when clearing auth_error)."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return 0
    provider, account_scope, limit_id = bucket_key
    now_utc = datetime.now(timezone.utc)
    ts = utc_now_iso()
    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            if reason == "auth_error":
                cleared = _clear_auth_error_preserving_timed_conn(
                    conn, provider, account_scope, limit_id, now_utc, ts
                )
                conn.execute("COMMIT;")
                return cleared
            elif reason is not None:
                cur = conn.execute(
                    """
                    DELETE FROM route_cooldowns
                    WHERE provider = ? AND account_scope = ? AND limit_id = ? AND reason = ?;
                    """,
                    (provider, account_scope, limit_id, reason),
                )
            else:
                cur = conn.execute(
                    """
                    DELETE FROM route_cooldowns
                    WHERE provider = ? AND account_scope = ? AND limit_id = ?;
                    """,
                    (provider, account_scope, limit_id),
                )
            conn.execute("COMMIT;")
            return max(0, cur.rowcount)
        except Exception:
            conn.execute("ROLLBACK;")
            raise


_COOLDOWN_SEVERITY = {
    "rate_limited": 1,
    "quota_exhausted": 2,
    "auth_error": 3,
}


def _apply_task_routing_outcome_conn(
    conn: sqlite3.Connection,
    *,
    bucket_key: tuple[str, str, str],
    failure_class: str,
    retry_after_seconds: float | None = None,
    task_started_at: str | None = None,
    exhausted_window_seconds: int | None = None,
    default_rate_limit_seconds: float = 60.0,
    max_rate_limit_backoff_seconds: float = 900.0,
    default_exhausted_seconds: float = 300.0,
    now_dt: datetime | None = None,
) -> None:
    """Apply routing cooldown & exhaustion outcome atomically inside an active BEGIN IMMEDIATE TX (P1-07/P1-08/R3-P1-02/03)."""
    provider, account_scope, limit_id = bucket_key
    now_utc = now_dt.astimezone(timezone.utc) if now_dt is not None else datetime.now(timezone.utc)
    ts = utc_now_iso()

    existing = conn.execute(
        """
        SELECT reason, until_at, consecutive_failures,
               auth_error_active, auth_error_updated_at,
               timed_reason, timed_until_at, updated_at
        FROM route_cooldowns
        WHERE provider = ? AND account_scope = ? AND limit_id = ?
        LIMIT 1;
        """,
        (provider, account_scope, limit_id),
    ).fetchone()

    existing_active = False
    existing_reason: str | None = None
    existing_until_dt: datetime | None = None
    existing_updated_dt: datetime | None = None
    existing_failures = 0
    cur_auth_active = False
    cur_auth_upd: str | None = None
    cur_timed_reason: str | None = None
    cur_timed_until_dt: datetime | None = None
    cur_timed_until_iso: str | None = None

    if existing is not None:
        existing_reason = str(existing["reason"])
        existing_failures = int(existing["consecutive_failures"] or 0)
        existing_updated_dt = quota.parse_utc_iso(existing["updated_at"])
        if existing["until_at"] is None:
            existing_active = True
        else:
            existing_until_dt = quota.parse_utc_iso(existing["until_at"])
            existing_active = existing_until_dt is None or now_utc < existing_until_dt
        cur_auth_active = bool(int(existing["auth_error_active"] or 0) == 1 or existing_reason == "auth_error")
        if cur_auth_active:
            cur_auth_upd = str(existing["auth_error_updated_at"] or existing["updated_at"])
        cand_tr = existing["timed_reason"] or (
            existing_reason if existing_reason in ("rate_limited", "quota_exhausted") else None
        )
        cand_tu = existing["timed_until_at"] or (
            existing["until_at"] if existing_reason in ("rate_limited", "quota_exhausted") else None
        )
        if cand_tr in ("rate_limited", "quota_exhausted") and cand_tu:
            tdt = quota.parse_utc_iso(cand_tu)
            if tdt is not None and tdt > now_utc:
                cur_timed_reason = str(cand_tr)
                cur_timed_until_dt = tdt
                cur_timed_until_iso = str(cand_tu)

    if failure_class == "ok":
        if existing is not None:
            # Causal guard (P1-07 / R4-P1-01 / R5-P1-01): when auth_error is active, clear auth_error
            # while preserving any still-active layered timed cooldown; never erase an unexpired timed cooldown on success.
            started_dt = quota.parse_utc_iso(task_started_at) if task_started_at else None
            if cur_auth_active:
                auth_upd_dt = quota.parse_utc_iso(cur_auth_upd) if cur_auth_upd else existing_updated_dt
                if started_dt is not None and auth_upd_dt is not None and started_dt > auth_upd_dt:
                    _clear_auth_error_preserving_timed_conn(
                        conn, provider, account_scope, limit_id, now_utc, ts
                    )
            elif not existing_active:
                conn.execute(
                    """
                    DELETE FROM route_cooldowns
                    WHERE provider = ? AND account_scope = ? AND limit_id = ?;
                    """,
                    (provider, account_scope, limit_id),
                )
        return

    if failure_class not in ("rate_limited", "quota_exhausted", "auth_error"):
        return

    # Always persist durable per-window exhaustion history + invalidate disproven healthy percentages (P1-08 / R4-P1-02 / R5-P2-01).
    if failure_class == "quota_exhausted":
        if exhausted_window_seconds is not None:
            conn.execute(
                """
                INSERT INTO quota_snapshots (
                    provider, account_scope, limit_id, window_seconds,
                    remaining_pct, reset_at, observed_at, state, source,
                    observation_version, last_known_exhausted, exhausted_at, updated_at
                ) VALUES (?, ?, ?, ?, NULL, NULL, ?, 'unknown', 'runner_quota_exhausted', 1, 1, ?, ?)
                ON CONFLICT(provider, account_scope, limit_id, window_seconds) DO UPDATE SET
                    state = 'unknown',
                    remaining_pct = NULL,
                    source = 'runner_quota_exhausted',
                    last_known_exhausted = 1,
                    exhausted_at = CASE
                        WHEN exhausted_at IS NULL OR excluded.exhausted_at > exhausted_at
                        THEN excluded.exhausted_at
                        ELSE exhausted_at
                    END,
                    updated_at = excluded.updated_at;
                """,
                (provider, account_scope, limit_id, int(exhausted_window_seconds), ts, ts, ts),
            )
        else:
            snap_rows = conn.execute(
                """
                SELECT window_seconds
                FROM quota_snapshots
                WHERE provider = ? AND account_scope = ? AND limit_id = ?;
                """,
                (provider, account_scope, limit_id),
            ).fetchall()
            if snap_rows:
                conn.execute(
                    """
                    UPDATE quota_snapshots
                    SET state = 'unknown',
                        remaining_pct = NULL,
                        source = 'runner_quota_exhausted',
                        last_known_exhausted = 1,
                        exhausted_at = CASE
                            WHEN exhausted_at IS NULL OR ? > exhausted_at THEN ? ELSE exhausted_at
                        END,
                        updated_at = ?
                    WHERE provider = ? AND account_scope = ? AND limit_id = ?;
                    """,
                    (ts, ts, ts, provider, account_scope, limit_id),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO quota_snapshots (
                        provider, account_scope, limit_id, window_seconds,
                        remaining_pct, reset_at, observed_at, state, source,
                        observation_version, last_known_exhausted, exhausted_at, updated_at
                    ) VALUES (?, ?, ?, ?, NULL, NULL, ?, 'unknown', 'runner_quota_exhausted', 1, 1, ?, ?);
                    """,
                    (provider, account_scope, limit_id, int(quota.WINDOW_5H_SECONDS), ts, ts, ts),
                )

    if failure_class == "auth_error":
        # Layer auth_error over any active timed cooldown without discarding the timed deadline (R3-P1-02).
        new_failures = (existing_failures + 1) if (existing_reason == "auth_error") else 1
        conn.execute(
            """
            INSERT INTO route_cooldowns (
                provider, account_scope, limit_id, reason, until_at, consecutive_failures,
                auth_error_active, auth_error_updated_at, timed_reason, timed_until_at, updated_at
            ) VALUES (?, ?, ?, 'auth_error', NULL, ?, 1, ?, ?, ?, ?)
            ON CONFLICT(provider, account_scope, limit_id) DO UPDATE SET
                reason = excluded.reason,
                until_at = excluded.until_at,
                consecutive_failures = excluded.consecutive_failures,
                auth_error_active = excluded.auth_error_active,
                auth_error_updated_at = excluded.auth_error_updated_at,
                timed_reason = excluded.timed_reason,
                timed_until_at = excluded.timed_until_at,
                updated_at = excluded.updated_at;
            """,
            (provider, account_scope, limit_id, new_failures, ts, cur_timed_reason, cur_timed_until_iso, ts),
        )
        return

    new_until_dt: datetime | None = None
    if failure_class == "rate_limited":
        prev_fail = existing_failures if (existing_reason == "rate_limited" or cur_timed_reason == "rate_limited") else 0
        if retry_after_seconds is not None and retry_after_seconds > 0:
            cd_secs = float(retry_after_seconds)
        else:
            cd_secs = min(
                max_rate_limit_backoff_seconds,
                default_rate_limit_seconds * (2 ** min(prev_fail, 6)),
            )
        new_until_dt = now_utc + timedelta(seconds=cd_secs)
    elif failure_class == "quota_exhausted":
        snap_rows = conn.execute(
            """
            SELECT window_seconds, reset_at
            FROM quota_snapshots
            WHERE provider = ? AND account_scope = ? AND limit_id = ? AND reset_at IS NOT NULL;
            """,
            (provider, account_scope, limit_id),
        ).fetchall()
        matching_dts: list[datetime] = []
        all_future_dts: list[datetime] = []
        for sr in snap_rows:
            dt = quota.parse_utc_iso(sr["reset_at"])
            if dt is not None and dt > now_utc:
                all_future_dts.append(dt)
                if exhausted_window_seconds is not None and int(sr["window_seconds"]) == int(exhausted_window_seconds):
                    matching_dts.append(dt)
        if exhausted_window_seconds is not None:
            # Never substitute an unrelated sibling window's reset_at for an identified exhausted window (R2-P1-03).
            if matching_dts:
                new_until_dt = min(matching_dts)
            else:
                new_until_dt = now_utc + timedelta(seconds=default_exhausted_seconds)
        elif all_future_dts:
            new_until_dt = min(all_future_dts)
        else:
            new_until_dt = now_utc + timedelta(seconds=default_exhausted_seconds)

    # Monotonic deadline merge across ALL active timed failure classes AND across active auth_error (R2-P1-04 / R3-P1-02).
    if cur_timed_until_dt is not None and (new_until_dt is None or cur_timed_until_dt > new_until_dt):
        new_until_dt = cur_timed_until_dt
    elif (
        existing_active
        and existing_until_dt is not None
        and new_until_dt is not None
        and existing_until_dt > new_until_dt
    ):
        new_until_dt = existing_until_dt

    merged_timed_reason = (
        "quota_exhausted"
        if (cur_timed_reason == "quota_exhausted" or failure_class == "quota_exhausted")
        else "rate_limited"
    )
    merged_timed_until_iso = quota.format_utc_iso(new_until_dt) if new_until_dt is not None else None

    if cur_auth_active:
        eff_reason = "auth_error"
        eff_until_iso = None
        auth_active = 1
        auth_upd = cur_auth_upd or ts
        new_failures = existing_failures if existing_failures > 0 else 1
    else:
        eff_reason = merged_timed_reason
        eff_until_iso = merged_timed_until_iso
        auth_active = 0
        auth_upd = None
        new_failures = (existing_failures + 1) if (existing_reason == merged_timed_reason) else 1

    conn.execute(
        """
        INSERT INTO route_cooldowns (
            provider, account_scope, limit_id, reason, until_at, consecutive_failures,
            auth_error_active, auth_error_updated_at, timed_reason, timed_until_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(provider, account_scope, limit_id) DO UPDATE SET
            reason = excluded.reason,
            until_at = excluded.until_at,
            consecutive_failures = excluded.consecutive_failures,
            auth_error_active = excluded.auth_error_active,
            auth_error_updated_at = excluded.auth_error_updated_at,
            timed_reason = excluded.timed_reason,
            timed_until_at = excluded.timed_until_at,
            updated_at = excluded.updated_at;
        """,
        (
            provider,
            account_scope,
            limit_id,
            eff_reason,
            eff_until_iso,
            new_failures,
            auth_active,
            auth_upd,
            merged_timed_reason,
            merged_timed_until_iso,
            ts,
        ),
    )


def apply_task_routing_outcome(
    bucket_key: tuple[str, str, str],
    *,
    failure_class: str,
    retry_after_seconds: float | None = None,
    task_started_at: str | None = None,
    exhausted_window_seconds: int | None = None,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 15000,
) -> None:
    """Standalone atomic wrapper around `_apply_task_routing_outcome_conn`."""
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            _apply_task_routing_outcome_conn(
                conn,
                bucket_key=bucket_key,
                failure_class=failure_class,
                retry_after_seconds=retry_after_seconds,
                task_started_at=task_started_at,
                exhausted_window_seconds=exhausted_window_seconds,
            )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def get_consecutive_cooldown_failures(
    bucket_key: tuple[str, str, str],
    *,
    reason: str,
    bus_dir: str | Path | None = None,
) -> int:
    """Read current consecutive failure count for a bucket+reason before computing backoff."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return 0
    provider, account_scope, limit_id = bucket_key
    with _db_conn(resolved_bus) as conn:
        row = conn.execute(
            """
            SELECT reason, consecutive_failures
            FROM route_cooldowns
            WHERE provider = ? AND account_scope = ? AND limit_id = ?
            LIMIT 1;
            """,
            (provider, account_scope, limit_id),
        ).fetchone()
    if row is None or str(row["reason"]) != reason:
        return 0
    return int(row["consecutive_failures"] or 0)


def fail_prestart_blocked_task(
    task_id: str,
    *,
    reason: str,
    summary: str,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 15000,
) -> bool:
    """Block a claimed queued auto-routed task before launch and immediately release its reservation."""
    resolved_bus = get_bus_dir(bus_dir)
    now = utc_now_iso()
    clean_summary = _sanitize_utf8_text(summary) or f"Pre-start hard gate blocked: {reason}"
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cur = conn.execute(
                """
                UPDATE tasks
                SET status = 'failed',
                    exit_code = 1,
                    failure_class = 'prestart_gate_blocked',
                    summary = ?,
                    updated_at = ?,
                    finished_at = ?
                WHERE id = ? AND status = 'running';
                """,
                (clean_summary[:4000], now, now, task_id),
            )
            updated = cur.rowcount == 1
            if updated:
                conn.execute(
                    """
                    UPDATE quota_reservations
                    SET status = 'released', released_at = ?, updated_at = ?
                    WHERE task_id = ? AND status IN ('active', 'awaiting_reconcile');
                    """,
                    (now, now, task_id),
                )
            conn.execute("COMMIT;")
            return updated
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def enqueue_auto_routed_task(
    *,
    task_profile: str,
    prompt: str,
    cwd: str,
    mode: str = "workspace",
    approval_mode: str = "default",
    group_id: str | None = None,
    parent_task_id: str | None = None,
    client_request_id: str | None = None,
    write_policy: str = "",
    timeout_seconds: int | None = None,
    routing_config: routing.RoutingConfig,
    capabilities: dict[str, Any] | None,
    worker_alive: bool = True,
    now: datetime | None = None,
    bus_dir: str | Path | None = None,
) -> tuple[dict[str, Any] | None, bool, routing.RouteEvaluation | None]:
    """Atomically evaluate quota-aware route and enqueue task + reservation in a single BEGIN IMMEDIATE TX.

    Strictly zero filesystem probes or subprocess calls inside the SQLite transaction.
    NEVER writes `runner='auto'` into `tasks.runner`.
    """
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)

    # All filesystem canonicalization happens strictly OUTSIDE the transaction.
    canonical_cwd = str(config.canonicalize_path(cwd))
    project_root = resolve_project_root(canonical_cwd)
    mutex_key = config.path_comparison_key(project_root)

    req_id = client_request_id.strip() if isinstance(client_request_id, str) and client_request_id.strip() else None
    clean_wp = (write_policy or "").strip().lower()
    intent_digest = compute_request_digest(
        {
            "runner": "auto",
            "task_profile": task_profile,
            "cwd": canonical_cwd,
            "mode": mode,
            "approval_mode": approval_mode,
            "write_policy": clean_wp,
            "prompt": prompt,
            "timeout_seconds": timeout_seconds,
            "group_id": group_id,
            "parent_task_id": parent_task_id,
        }
    )

    task_id = generate_task_id()
    log_path = str(get_logs_dir(resolved_bus) / f"{task_id}.log")
    now_iso = utc_now_iso()

    created_row: dict[str, Any] | None = None
    evaluation: routing.RouteEvaluation | None = None
    should_wake = False

    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            # 1. Idempotency check on original routing intent BEFORE profile validation, scoring, or reservation (P2-05).
            if req_id is not None:
                existing = conn.execute(
                    "SELECT * FROM tasks WHERE client_request_id = ? LIMIT 1;",
                    (req_id,),
                ).fetchone()
                if existing is not None:
                    prev_intent = existing["routing_intent_digest"]
                    if prev_intent is None or str(prev_intent) != intent_digest:
                        raise IdempotencyConflictError(
                            f"client_request_id {req_id!r} conflicts with existing task routing intent"
                        )
                    conn.execute("COMMIT;")
                    d = _row_to_dict(existing)
                    assert d is not None
                    return d, True, None

            if task_profile not in routing_config.profiles:
                raise ValueError(
                    f"Unknown task_profile={task_profile!r}; available profiles: {sorted(routing_config.profiles.keys())}"
                )
            profile_cfg = routing_config.profiles[task_profile]

            # Capture production clock AFTER BEGIN IMMEDIATE (P2-06).
            eval_now = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)

            # 2. Read latest snapshots, cooldowns, reservations, and inflight counts.
            snapshots, reservations, cooldowns, inflight_by_bucket = _load_routing_state_conn(conn, now_dt=eval_now)

            # 3. Pure-function routing decision.
            evaluation = routing.evaluate_route(
                now=eval_now,
                task_profile=task_profile,
                routing_config=routing_config,
                capabilities=capabilities,
                snapshots=snapshots,
                reservations=reservations,
                cooldowns=cooldowns,
                inflight_by_bucket=inflight_by_bucket,
                worker_alive=worker_alive,
            )

            if evaluation.refresh_required:
                refresh_provs = [
                    c.candidate.bucket.provider
                    for c in evaluation.candidates
                    if c.refresh_required
                ]
                _bump_quota_refresh_request_conn(conn, refresh_provs)
                should_wake = True

            if evaluation.selected is None:
                conn.execute("COMMIT;")
            else:
                sel = evaluation.selected
                resolved_runner = sel.candidate.runner
                if resolved_runner == "auto" or resolved_runner not in ("agy", "codex"):
                    raise RuntimeError(f"Routing engine returned illegal concrete runner={resolved_runner!r}")
                decision_json = _sanitize_utf8_text(
                    json.dumps(evaluation.to_decision_dict(), ensure_ascii=False, sort_keys=True)
                )

                # 4. Persist concrete runner/model/effort + routing_decision_json + routing_intent_digest.
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, runner, group_id, parent_task_id, client_request_id,
                        request_digest, mutex_key,
                        cwd, project_root, prompt, mode, approval_mode,
                        model, effort, session_id,
                        read_only, read_only_downgraded, read_only_reason,
                        write_policy, timeout_seconds, status, log_path,
                        routing_decision_json, routing_intent_digest,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, 0, NULL, ?, ?, 'pending', ?, ?, ?, ?, ?);
                    """,
                    (
                        task_id,
                        resolved_runner,
                        group_id,
                        parent_task_id,
                        req_id,
                        mutex_key,
                        canonical_cwd,
                        project_root,
                        prompt,
                        mode,
                        approval_mode,
                        sel.candidate.model,
                        sel.candidate.effort,
                        clean_wp,
                        timeout_seconds,
                        log_path,
                        decision_json,
                        intent_digest,
                        now_iso,
                        now_iso,
                    ),
                )

                # 5. Atomically create quota reservation in the same transaction.
                b = sel.candidate.bucket
                ver_rows = conn.execute(
                    """
                    SELECT window_seconds, observation_version
                    FROM quota_snapshots
                    WHERE provider = ? AND account_scope = ? AND limit_id = ?;
                    """,
                    (b.provider, b.account_scope, b.limit_id),
                ).fetchall()
                ver_by_win = {int(vr["window_seconds"]): int(vr["observation_version"] or 0) for vr in ver_rows}
                b_ver_5h = ver_by_win.get(quota.WINDOW_5H_SECONDS, 0)
                b_ver_week = ver_by_win.get(quota.WINDOW_WEEK_SECONDS, 0)
                conn.execute(
                    """
                    INSERT INTO quota_reservations (
                        task_id, provider, account_scope, limit_id,
                        cost_5h, cost_week, status,
                        baseline_observed_at, baseline_version,
                        baseline_version_5h, baseline_version_week,
                        reconciled_5h, reconciled_week,
                        created_at, updated_at, released_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?, ?, NULL);
                    """,
                    (
                        task_id,
                        b.provider,
                        b.account_scope,
                        b.limit_id,
                        float(profile_cfg.cost_5h),
                        float(profile_cfg.cost_week),
                        sel.snapshot_observed_at,
                        int(sel.snapshot_version),
                        b_ver_5h,
                        b_ver_week,
                        1 if float(profile_cfg.cost_5h) <= 0.0 else 0,
                        1 if float(profile_cfg.cost_week) <= 0.0 else 0,
                        now_iso,
                        now_iso,
                    ),
                )
                row = conn.execute("SELECT * FROM tasks WHERE id = ?;", (task_id,)).fetchone()
                conn.execute("COMMIT;")
                created_row = _row_to_dict(row)
                should_wake = True
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK;")
            if req_id is not None:
                existing = conn.execute(
                    "SELECT * FROM tasks WHERE client_request_id = ? LIMIT 1;",
                    (req_id,),
                ).fetchone()
                if existing is not None:
                    prev_intent = existing["routing_intent_digest"]
                    if prev_intent is None or str(prev_intent) != intent_digest:
                        raise IdempotencyConflictError(
                            f"client_request_id {req_id!r} conflicts with existing task routing intent"
                        )
                    d = _row_to_dict(existing)
                    assert d is not None
                    return d, True, None
            raise
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise

    if should_wake:
        wake.signal_wake(resolved_bus)
    return created_row, False, evaluation


def earliest_next_quota_events_by_provider(
    *,
    now: datetime,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> dict[str, datetime]:
    """Return earliest future `reset_at` or `until_at` per provider (raises on DB read errors)."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return {}
    now_utc = now.astimezone(timezone.utc) if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    by_provider: dict[str, datetime] = {}
    with _db_conn(resolved_bus, busy_timeout_ms=busy_timeout_ms) as conn:
        for prov, raw_ts in conn.execute(
            "SELECT provider, reset_at FROM quota_snapshots WHERE reset_at IS NOT NULL;"
        ).fetchall():
            dt = quota.parse_utc_iso(raw_ts)
            if dt is not None and dt > now_utc:
                p = str(prov)
                if p not in by_provider or dt < by_provider[p]:
                    by_provider[p] = dt
        for prov, raw_until, raw_timed in conn.execute(
            "SELECT provider, until_at, timed_until_at FROM route_cooldowns WHERE until_at IS NOT NULL OR timed_until_at IS NOT NULL;"
        ).fetchall():
            for raw_ts in (raw_until, raw_timed):
                if not raw_ts:
                    continue
                dt = quota.parse_utc_iso(raw_ts)
                if dt is not None and dt > now_utc:
                    p = str(prov)
                    if p not in by_provider or dt < by_provider[p]:
                        by_provider[p] = dt
    return by_provider


def earliest_next_quota_event_at(
    *,
    now: datetime,
    bus_dir: str | Path | None = None,
    busy_timeout_ms: int = 1000,
) -> datetime | None:
    """Return earliest future `reset_at` (from quota_snapshots) or `until_at` (from route_cooldowns)."""
    by_prov = earliest_next_quota_events_by_provider(
        now=now,
        bus_dir=bus_dir,
        busy_timeout_ms=busy_timeout_ms,
    )
    if not by_prov:
        return None
    return min(by_prov.values())

