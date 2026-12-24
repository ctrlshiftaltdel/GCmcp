"""SQLite WAL task queue, permanent session binding, trusted log I/O, and crash recovery for GCmcp."""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import threading
import time
import uuid
from typing import Any, Iterator

from gcmcp import config, wake

TASK_ID_RE = re.compile(r"^task_\d+_[0-9a-f]{8}$")
VALID_STATUSES = ("pending", "running", "done", "failed", "cancelled")
TERMINAL_STATUSES = ("done", "failed", "cancelled")
VALID_MODES = ("read_only", "workspace", "full")
VALID_APPROVAL_MODES = ("default", "auto")
MAX_LOG_SLICE_BYTES = 65536
PRUNE_DELETE_BATCH_SIZE = 500


class SessionBindingConflictError(ValueError):
    """Raised when a session_id conflicts with an existing permanent (runner, project_root, policy_domain) binding."""


class SessionBindingVerificationError(RuntimeError):
    """Raised when a session binding cannot be safely verified or normalized (e.g. path probe failure)."""

_INIT_LOCK = threading.Lock()
_INITIALIZED_BUS_DIRS: set[str] = set()

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    runner TEXT NOT NULL,
    group_id TEXT,
    parent_task_id TEXT,
    client_request_id TEXT,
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
    log_path TEXT NOT NULL,
    live_activity TEXT,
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
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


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
    """Resolve canonical project root (git toplevel if inside a repo, else canonical on-disk path)."""
    canonical = str(config.canonicalize_path(cwd))
    if not os.path.isdir(canonical):
        return canonical
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "rev-parse", "--show-toplevel"],
            cwd=canonical,
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return str(config.canonicalize_path(proc.stdout.strip()))
    except Exception:
        pass
    return canonical


def resolve_mutex_key(cwd: str | Path, project_root: str | Path | None = None) -> str:
    """Per-project mutual exclusion key (case-normalized on macOS/Windows)."""
    if project_root:
        return config.path_comparison_key(project_root)
    return config.path_comparison_key(resolve_project_root(cwd))


@contextmanager
def _db_conn(bus_dir: str | Path | None = None, *, timeout: float = 15.0) -> Iterator[sqlite3.Connection]:
    resolved_bus = get_bus_dir(bus_dir)
    resolved_bus.mkdir(parents=True, exist_ok=True)
    db_path = resolved_bus / "bus.db"
    conn = sqlite3.connect(str(db_path), timeout=timeout, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        # P1-2: Do NOT run PRAGMA journal_mode=WAL on every connection (WAL is persisted in DB header by init_db).
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        yield conn
    finally:
        conn.close()


def init_db(bus_dir: str | Path | None = None, *, enforce_local_fs: bool = False) -> Path:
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
    with _db_conn(resolved_bus) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.executescript(SCHEMA_SQL)
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(session_bindings);").fetchall()}
            if "policy_domain" not in cols:
                conn.execute(
                    "ALTER TABLE session_bindings ADD COLUMN policy_domain TEXT NOT NULL DEFAULT 'unknown';"
                )
                existing_bindings = conn.execute(
                    "SELECT session_id, runner, project_root FROM session_bindings;"
                ).fetchall()
                for b in existing_bindings:
                    sid = str(b["session_id"])
                    b_runner = str(b["runner"])
                    b_proj_key = config.path_comparison_key(str(b["project_root"]))
                    task_rows = conn.execute(
                        """
                        SELECT runner, project_root, effective_write_policy
                        FROM tasks
                        WHERE session_id = ?
                          AND started_at IS NOT NULL
                          AND status IN ('done', 'failed', 'cancelled')
                          AND COALESCE(failure_class, '') NOT IN ('protocol_error', 'crash_recovery', 'io_error', 'runtime_error', 'policy_denied', 'validation_error');
                        """,
                        (sid,),
                    ).fetchall()
                    if not task_rows:
                        inferred = "unknown"
                    else:
                        domains: set[str] = set()
                        consistent = True
                        for tr in task_rows:
                            tr_runner = str(tr["runner"])
                            tr_proj_key = config.path_comparison_key(str(tr["project_root"]))
                            if tr_runner != b_runner or tr_proj_key != b_proj_key:
                                consistent = False
                                break
                            eff = (tr["effective_write_policy"] or "").strip().lower()
                            if eff == "host":
                                domains.add("host")
                            elif eff in ("readonly", "workspace"):
                                domains.add("restricted")
                            else:
                                domains.add("unknown")
                        inferred = (
                            next(iter(domains))
                            if (consistent and len(domains) == 1 and "unknown" not in domains)
                            else "unknown"
                        )
                    conn.execute(
                        "UPDATE session_bindings SET policy_domain = ? WHERE session_id = ?;",
                        (inferred, sid),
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


def _record_session_binding_conn(
    conn: sqlite3.Connection,
    session_id: str | None,
    runner: str,
    project_root: str,
    policy_domain: str = "restricted",
) -> None:
    if not session_id:
        return
    try:
        canonical_root = str(config.canonicalize_path(project_root))
        canonical_key = config.path_comparison_key(canonical_root)
    except (RuntimeError, OSError) as exc:
        raise SessionBindingVerificationError(
            f"Unable to verify project_root for session {session_id!r}: {exc}"
        ) from exc
    clean_domain = "host" if policy_domain == "host" else "restricted"
    existing = conn.execute(
        "SELECT runner, project_root, policy_domain FROM session_bindings WHERE session_id = ? LIMIT 1;",
        (session_id,),
    ).fetchone()
    if existing is not None:
        prev_runner = str(existing["runner"])
        try:
            prev_root = str(config.canonicalize_path(str(existing["project_root"])))
            prev_key = config.path_comparison_key(prev_root)
        except (RuntimeError, OSError) as exc:
            raise SessionBindingVerificationError(
                f"Unable to verify existing binding project_root for session {session_id!r}: {exc}"
            ) from exc
        prev_domain = str(existing["policy_domain"] or "unknown")
        if prev_runner != runner or prev_key != canonical_key or prev_domain != clean_domain:
            raise SessionBindingConflictError(
                f"Session binding conflict for {session_id!r}: existing=({prev_runner}, {prev_root}, {prev_domain}), "
                f"attempted=({runner}, {canonical_root}, {clean_domain})"
            )
        return
    conn.execute(
        """
        INSERT INTO session_bindings (session_id, runner, project_root, policy_domain, created_at)
        VALUES (?, ?, ?, ?, ?);
        """,
        (session_id, runner, canonical_root, clean_domain, utc_now_iso()),
    )


def register_session_binding(
    session_id: str,
    runner: str,
    project_root: str,
    *,
    policy_domain: str = "restricted",
    bus_dir: str | Path | None = None,
) -> None:
    """Explicitly register a session_id -> (runner, project_root, policy_domain) binding in permanent storage."""
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            _record_session_binding_conn(conn, session_id, runner, project_root, policy_domain=policy_domain)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def _validate_session_binding_conn(
    conn: sqlite3.Connection,
    session_id: str,
    runner: str,
    project_root: str,
    policy_domain: str | None = None,
) -> None:
    """Fail-closed session binding check inside an active SQLite connection/transaction (P1-4)."""
    if not session_id:
        return
    canonical_root = str(config.canonicalize_path(project_root))
    canonical_key = config.path_comparison_key(canonical_root)

    binding = conn.execute(
        "SELECT runner, project_root, policy_domain FROM session_bindings WHERE session_id = ? LIMIT 1;",
        (session_id,),
    ).fetchone()

    if binding is None:
        # Backward check for pre-existing terminal tasks rows only if ALL rows agree unambiguously.
        # Never backfill from running/pending, protocol_error, crash_recovery, or io_error tasks.
        task_rows = conn.execute(
            """
            SELECT runner, project_root, effective_write_policy
            FROM tasks
            WHERE session_id = ?
              AND started_at IS NOT NULL
              AND status IN ('done', 'failed', 'cancelled')
              AND COALESCE(failure_class, '') NOT IN ('protocol_error', 'crash_recovery', 'io_error', 'runtime_error', 'policy_denied', 'validation_error');
            """,
            (session_id,),
        ).fetchall()
        if task_rows:
            triples: set[tuple[str, str, str]] = set()
            rep_root = ""
            for tr in task_rows:
                eff = (tr["effective_write_policy"] or "").strip().lower()
                dom = "host" if eff == "host" else ("restricted" if eff in ("readonly", "workspace") else "unknown")
                r_canon = str(config.canonicalize_path(str(tr["project_root"])))
                rep_root = r_canon
                triples.add((str(tr["runner"]), config.path_comparison_key(r_canon), dom))
            if len(triples) == 1:
                t_runner, _, t_dom = next(iter(triples))
                if t_dom in ("restricted", "host"):
                    _record_session_binding_conn(
                        conn,
                        session_id,
                        t_runner,
                        rep_root,
                        policy_domain=t_dom,
                    )
                    binding = conn.execute(
                        "SELECT runner, project_root, policy_domain FROM session_bindings WHERE session_id = ? LIMIT 1;",
                        (session_id,),
                    ).fetchone()
                else:
                    raise ValueError(
                        f"Legacy session {session_id!r} has unknown/ambiguous policy_domain='unknown'; "
                        "re-binding required (fail-closed)."
                    )
            else:
                raise ValueError(
                    f"Legacy session {session_id!r} has ambiguous historical bindings; re-binding required (fail-closed)."
                )

    if binding is None:
        raise ValueError(
            f"Unknown or unbound session_id {session_id!r}; resuming external or unregistered sessions is refused (fail-closed)."
        )

    prev_runner = str(binding["runner"])
    prev_root = str(config.canonicalize_path(str(binding["project_root"])))
    prev_key = config.path_comparison_key(prev_root)
    prev_domain = str(binding["policy_domain"] or "unknown")
    if prev_runner != runner:
        raise ValueError(
            f"Session {session_id!r} belongs to runner={prev_runner!r}, cannot resume with runner={runner!r}"
        )
    if prev_key != canonical_key:
        raise ValueError(
            f"Cross-project session resume refused: session {session_id!r} is bound to "
            f"{prev_root}, not {canonical_root}"
        )
    if prev_domain not in ("restricted", "host"):
        raise ValueError(
            f"Legacy session {session_id!r} has unknown/ambiguous policy_domain={prev_domain!r}; "
            "re-binding required (fail-closed)."
        )
    if policy_domain is not None and prev_domain != policy_domain:
        raise ValueError(
            f"Cross-policy-domain session resume refused: session {session_id!r} is bound to "
            f"policy_domain={prev_domain!r}, cannot resume under {policy_domain!r}"
        )


def validate_session_binding(
    session_id: str,
    runner: str,
    project_root: str,
    *,
    policy_domain: str | None = None,
    bus_dir: str | Path | None = None,
) -> None:
    """Enforce that session_id is permanently bound to (runner, project_root, policy_domain) — fail-closed."""
    if not session_id:
        return
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    with _db_conn(resolved_bus) as conn:
        _validate_session_binding_conn(conn, session_id, runner, project_root, policy_domain=policy_domain)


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
    """Insert a new pending task (or return existing deduplicated task by client_request_id).

    Returns (task_dict, deduplicated).
    Validates session binding atomically inside BEGIN IMMEDIATE (P1-4) and calls
    wake.signal_wake() strictly AFTER transaction COMMIT.
    """
    resolved_bus = get_bus_dir(bus_dir)
    _ensure_db_initialized(resolved_bus)
    canonical_cwd = str(config.canonicalize_path(cwd))
    project_root = resolve_project_root(canonical_cwd)

    req_id = client_request_id.strip() if isinstance(client_request_id, str) and client_request_id.strip() else None
    clean_sid = session_id.strip() if isinstance(session_id, str) and session_id.strip() else None
    task_id = generate_task_id()
    log_path = str(get_logs_dir(resolved_bus) / f"{task_id}.log")
    now = utc_now_iso()

    deduplicated = False
    created_row: dict[str, Any] | None = None

    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            if req_id is not None:
                existing = conn.execute(
                    "SELECT * FROM tasks WHERE client_request_id = ? LIMIT 1;",
                    (req_id,),
                ).fetchone()
                if existing is not None:
                    conn.execute("COMMIT;")
                    created_row = _row_to_dict(existing)
                    assert created_row is not None
                    return created_row, True

            if clean_sid is not None:
                req_domain = derive_policy_domain(mode=mode, write_policy=write_policy)
                _validate_session_binding_conn(
                    conn,
                    clean_sid,
                    runner,
                    project_root,
                    policy_domain=req_domain,
                )

            conn.execute(
                """
                INSERT INTO tasks (
                    id, runner, group_id, parent_task_id, client_request_id,
                    cwd, project_root, prompt, mode, approval_mode,
                    model, effort, session_id,
                    read_only, read_only_downgraded, read_only_reason,
                    write_policy, timeout_seconds, status, log_path,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?);
                """,
                (
                    task_id,
                    runner,
                    group_id,
                    parent_task_id,
                    req_id,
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
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK;")
            if req_id is not None:
                existing = conn.execute(
                    "SELECT * FROM tasks WHERE client_request_id = ? LIMIT 1;",
                    (req_id,),
                ).fetchone()
                if existing is not None:
                    d = _row_to_dict(existing)
                    assert d is not None
                    return d, True
            raise
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    # Strictly outside DB transaction: wake the Worker.
    wake.signal_wake(resolved_bus)
    assert created_row is not None
    return created_row, deduplicated


def is_read_only_task(task: dict[str, Any] | sqlite3.Row) -> bool:
    """Return True iff the task qualifies for shared read-lock execution on its project."""
    if task["runner"] == "shell":
        return bool(task["read_only"]) and not bool(task["read_only_downgraded"])
    wp = (task["write_policy"] or "").strip().lower()
    return task["mode"] == "read_only" and wp in ("", "readonly")


def claim_next_task(
    *,
    busy_cwds: set[str] | None = None,
    busy_read_cwds: set[str] | None = None,
    busy_write_cwds: set[str] | None = None,
    busy_sessions: set[tuple[str, str]] | None = None,
    allowed_runners: list[str] | None = None,
    worker_pid: int | None = None,
    bus_dir: str | Path | None = None,
) -> dict[str, Any] | None:
    """Lock-free SELECT EXISTS pre-check followed by BEGIN IMMEDIATE atomic claim with project RW + session locks."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return None

    runners = list(allowed_runners) if allowed_runners is not None else []
    if allowed_runners is not None and not runners:
        return None

    with _db_conn(resolved_bus) as conn:
        # 1. Lock-free read-only pre-check (filtered by allowed_runners) with explicit cur.close().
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

        # 2. Acquire write lock only when pending work actually exists.
        conn.execute("BEGIN IMMEDIATE;")
        try:
            def _safe_busy_keys(path_or_key: str) -> tuple[str, ...]:
                try:
                    return (config.path_comparison_key(path_or_key),)
                except (RuntimeError, OSError):
                    raw = str(path_or_key)
                    try:
                        canon = str(config.canonicalize_path(raw))
                    except OSError:
                        canon = raw
                    return tuple(dict.fromkeys((raw, raw.lower(), canon, canon.lower())))

            read_busy: set[str] = set()
            for p in (busy_read_cwds or ()):
                read_busy.update(_safe_busy_keys(p))
            write_busy: set[str] = set()
            for p in (busy_write_cwds or ()):
                write_busy.update(_safe_busy_keys(p))
            for p in (busy_cwds or ()):
                write_busy.update(_safe_busy_keys(p))
            active_sessions: set[tuple[str, str]] = set(busy_sessions or ())
            running_rows = conn.execute(
                "SELECT runner, project_root, mode, write_policy, read_only, read_only_downgraded, session_id FROM tasks WHERE status = 'running';"
            ).fetchall()
            for r in running_rows:
                pkeys = _safe_busy_keys(r["project_root"])
                if is_read_only_task(r):
                    read_busy.update(pkeys)
                else:
                    write_busy.update(pkeys)
                sid = r["session_id"]
                if sid:
                    active_sessions.add((str(r["runner"]), str(sid)))

            # P1-5 & P2-2: Inspect ALL pending tasks across all pools in FIFO order so waiting writers
            # erect a strict barrier against BOTH later readers AND later writers in other pools.
            allowed_set = set(runners) if runners else None
            pending_rows = conn.execute(
                "SELECT * FROM tasks WHERE status = 'pending' ORDER BY created_at ASC, rowid ASC;"
            ).fetchall()

            chosen: sqlite3.Row | None = None
            chosen_proj_key: str | None = None
            writer_waiting_projects: set[str] = set()
            for cand in pending_rows:
                try:
                    proj_key = config.path_comparison_key(cand["project_root"])
                except (RuntimeError, OSError) as exc:
                    fail_now = utc_now_iso()
                    conn.execute(
                        """
                        UPDATE tasks
                        SET status = 'failed',
                            exit_code = -1,
                            failure_class = 'runtime_error',
                            summary = ?,
                            updated_at = ?,
                            finished_at = ?
                        WHERE id = ? AND status = 'pending';
                        """,
                        (
                            _sanitize_utf8_text(f"Project path verification failed during dispatch: {exc}")[:4000],
                            fail_now,
                            fail_now,
                            cand["id"],
                        ),
                    )
                    continue
                cand_runner = str(cand["runner"])
                runner_allowed = allowed_set is None or cand_runner in allowed_set
                cand_sid = cand["session_id"]
                sess_key = (cand_runner, str(cand_sid)) if cand_sid else None
                sess_blocked = sess_key is not None and sess_key in active_sessions

                if is_read_only_task(cand):
                    if not runner_allowed or sess_blocked:
                        continue
                    if proj_key not in write_busy and proj_key not in writer_waiting_projects:
                        chosen = cand
                        chosen_proj_key = proj_key
                        break
                else:
                    if (
                        runner_allowed
                        and not sess_blocked
                        and proj_key not in write_busy
                        and proj_key not in read_busy
                        and proj_key not in writer_waiting_projects
                    ):
                        chosen = cand
                        chosen_proj_key = proj_key
                        break
                    writer_waiting_projects.add(proj_key)

            if chosen is None:
                conn.execute("COMMIT;")
                return None

            now = utc_now_iso()
            conn.execute(
                """
                UPDATE tasks
                SET status = 'running', started_at = ?, updated_at = ?, worker_pid = ?
                WHERE id = ? AND status = 'pending';
                """,
                (now, now, worker_pid or os.getpid(), chosen["id"]),
            )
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
) -> None:
    """Update live observability metadata for a running task (never commits permanent session_bindings mid-stream)."""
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
    with _db_conn(bus_dir) as conn:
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
    effective_write_policy: str | None = None,
    policy_domain: str | None = None,
    bus_dir: str | Path | None = None,
) -> bool:
    """Conditionally transition a running task to its terminal state and persist permanent session binding."""
    now = utc_now_iso()
    clean_summary = _sanitize_utf8_text(summary) or ""
    clean_diff = _sanitize_utf8_text(git_diff_stat)
    clean_fc = _sanitize_utf8_text(failure_class)
    clean_sid = None if clear_session_id else _sanitize_utf8_text(session_id)
    clean_usage: str | None = None
    if token_usage:
        try:
            clean_usage = _sanitize_utf8_text(json.dumps(token_usage, ensure_ascii=False))
        except (TypeError, ValueError):
            clean_usage = None
    clean_denied = _sanitize_utf8_text(json.dumps(denied_actions, ensure_ascii=False)) if denied_actions else None
    session_sql = "session_id = NULL" if clear_session_id else "session_id = COALESCE(?, session_id)"
    with _db_conn(bus_dir) as conn:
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
                    effective_write_policy = COALESCE(?, effective_write_policy),
                    updated_at = ?,
                    finished_at = ?
                WHERE id = ? AND status = 'running';
                """,
                sql_params,
            )
            updated = cur.rowcount > 0
            if updated and record_session_binding and clean_sid and not clear_session_id and clean_fc != "protocol_error":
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
                    _record_session_binding_conn(
                        conn,
                        clean_sid,
                        str(row["runner"]),
                        str(row["project_root"]),
                        policy_domain=dom,
                    )
            conn.execute("COMMIT;")
            return updated
        except Exception:
            conn.execute("ROLLBACK;")
            raise


def cancel_task(task_id: str, *, bus_dir: str | Path | None = None) -> dict[str, Any]:
    """Cancel a pending task immediately or request fast cancellation of a running task."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return {"found": False, "cancelled": False, "message": f"Task not found: {task_id}"}
    now = utc_now_iso()
    wake_needed = False

    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            row = conn.execute("SELECT status FROM tasks WHERE id = ?;", (task_id,)).fetchone()
            if row is None:
                conn.execute("COMMIT;")
                return {"found": False, "cancelled": False, "message": f"Task not found: {task_id}"}
            cur_status = row["status"]
            if cur_status == "pending":
                conn.execute(
                    """
                    UPDATE tasks
                    SET status = 'cancelled', cancel_requested = 1, exit_code = -15,
                        summary = 'Cancelled while pending.', updated_at = ?, finished_at = ?
                    WHERE id = ? AND status = 'pending';
                    """,
                    (now, now, task_id),
                )
                conn.execute("COMMIT;")
                return {"found": True, "cancelled": True, "was_running": False, "status": "cancelled"}
            if cur_status == "running":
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


def is_cancel_requested(task_id: str, *, bus_dir: str | Path | None = None) -> bool:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return False
    with _db_conn(resolved_bus) as conn:
        row = conn.execute("SELECT cancel_requested FROM tasks WHERE id = ?;", (task_id,)).fetchone()
        return bool(row and row["cancel_requested"])


def list_cancel_requested_running_ids(*, bus_dir: str | Path | None = None) -> list[str]:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return []
    with _db_conn(resolved_bus) as conn:
        rows = conn.execute(
            "SELECT id FROM tasks WHERE status = 'running' AND cancel_requested = 1;"
        ).fetchall()
        return [str(r["id"]) for r in rows]


def list_running_tasks(*, bus_dir: str | Path | None = None) -> list[dict[str, Any]]:
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return []
    with _db_conn(resolved_bus) as conn:
        rows = conn.execute("SELECT * FROM tasks WHERE status = 'running';").fetchall()
    return [d for d in (_row_to_dict(r) for r in rows) if d is not None]


def recover_orphaned_tasks(*, bus_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Mark stale `running` tasks left by a crashed Worker as `failed` and return their records."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return []
    now = utc_now_iso()
    recovered: list[dict[str, Any]] = []
    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            rows = conn.execute("SELECT * FROM tasks WHERE status = 'running';").fetchall()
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
                    WHERE status = 'running';
                    """,
                    (now, now),
                )
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise
    return recovered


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
    with _db_conn(resolved_bus) as conn:
        rows = conn.execute(
            f"SELECT * FROM tasks {where} ORDER BY created_at DESC LIMIT ?;",
            params,
        ).fetchall()
    return [d for d in (_row_to_dict(r) for r in rows) if d is not None]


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


# --- Pruning ---

def prune_tasks(
    *,
    keep_days: int = 14,
    keep_min: int = 50,
    max_tasks: int = 500,
    dry_run: bool = False,
    bus_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Prune old terminal tasks and their logs (DB-first batched deletion; preserves session_bindings)."""
    resolved_bus = get_bus_dir(bus_dir)
    if not (resolved_bus / "bus.db").is_file():
        return {
            "deleted_tasks": 0,
            "deleted_logs": 0,
            "freed_bytes": 0,
            "keep_days": keep_days,
            "keep_min": keep_min,
        }
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max(0, keep_days))).isoformat(timespec="milliseconds")
    with _db_conn(resolved_bus) as conn:
        all_rows = conn.execute(
            "SELECT id, status, created_at FROM tasks ORDER BY created_at DESC;"
        ).fetchall()

    protected_ids = {r["id"] for r in all_rows[: max(0, keep_min)]}
    candidates: list[str] = []
    for idx, r in enumerate(all_rows):
        if r["status"] not in TERMINAL_STATUSES:
            continue
        if r["id"] in protected_ids:
            continue
        over_max = max_tasks > 0 and idx >= max_tasks
        too_old = keep_days > 0 and str(r["created_at"]) < cutoff
        if over_max or too_old:
            candidates.append(str(r["id"]))

    deleted_tasks = len(candidates)
    deleted_logs = 0
    freed_bytes = 0

    if not candidates:
        return {
            "deleted_tasks": 0,
            "deleted_logs": 0,
            "freed_bytes": 0,
            "keep_days": keep_days,
            "keep_min": keep_min,
        }

    if dry_run:
        dir_fd: int | None = None
        try:
            dir_fd = open_trusted_logs_dir_fd(resolved_bus, create=False)
        except OSError:
            dir_fd = None
        try:
            for tid in candidates:
                if dir_fd is not None and is_valid_task_id(tid):
                    try:
                        st = os.lstat(f"{tid}.log", dir_fd=dir_fd)
                        if stat.S_ISREG(st.st_mode):
                            deleted_logs += 1
                            freed_bytes += st.st_size
                    except OSError:
                        pass
        finally:
            if dir_fd is not None:
                os.close(dir_fd)
        return {
            "deleted_tasks": deleted_tasks,
            "deleted_logs": deleted_logs,
            "freed_bytes": freed_bytes,
            "keep_days": keep_days,
            "keep_min": keep_min,
        }

    # Delete DB rows FIRST in safe batches (< SQLite 999 variable limit), then unlink logs.
    actually_deleted = 0
    with _db_conn(resolved_bus) as conn:
        conn.execute("BEGIN IMMEDIATE;")
        try:
            for i in range(0, len(candidates), PRUNE_DELETE_BATCH_SIZE):
                batch = candidates[i : i + PRUNE_DELETE_BATCH_SIZE]
                placeholders = ",".join("?" for _ in batch)
                cur = conn.execute(
                    f"DELETE FROM tasks WHERE id IN ({placeholders}) AND status IN ('done', 'failed', 'cancelled');",
                    batch,
                )
                actually_deleted += max(0, cur.rowcount)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    dir_fd = None
    try:
        dir_fd = open_trusted_logs_dir_fd(resolved_bus, create=False)
    except OSError:
        dir_fd = None
    try:
        for tid in candidates:
            if dir_fd is not None and is_valid_task_id(tid):
                fname = f"{tid}.log"
                try:
                    st = os.lstat(fname, dir_fd=dir_fd)
                    if stat.S_ISREG(st.st_mode):
                        os.unlink(fname, dir_fd=dir_fd)
                        deleted_logs += 1
                        freed_bytes += st.st_size
                except OSError:
                    pass
    finally:
        if dir_fd is not None:
            os.close(dir_fd)

    return {
        "deleted_tasks": actually_deleted,
        "deleted_logs": deleted_logs,
        "freed_bytes": freed_bytes,
        "keep_days": keep_days,
        "keep_min": keep_min,
    }
