"""Controlled file slicing (`read_file_slice`) and atomic patching (`patch_file_atomic`) engine."""

from __future__ import annotations

import base64
import codecs
import difflib
import errno
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, Callable

from gcmcp import config, db, isolation

logger = logging.getLogger("gcmcp.file_ops")

MAX_READ_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB
READ_CHUNK_BYTES = 64 * 1024  # 64 KiB
MAX_CURSOR_BYTES = 512
MAX_CURSOR_JSON_BYTES = 384
CURSOR_VERSION = 1

MAX_EDITS = 64
MAX_EDITS_TOTAL_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_OCCURRENCES_PER_EDIT = 10000
MAX_TOTAL_OCCURRENCES = 20000
MAX_DIFF_PREVIEW_BYTES = 16 * 1024  # 16 KiB

HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
TMP_NAME_RE = re.compile(r"\A\.gcmcp\.tmp\.[0-9a-f]{16}\Z")
B64URL_RE = re.compile(r"\A[A-Za-z0-9_-]+={0,2}\Z")

UF_IMMUTABLE = getattr(stat, "UF_IMMUTABLE", 0x00000002)
SF_IMMUTABLE = getattr(stat, "SF_IMMUTABLE", 0x00020000)
IMMUTABLE_FLAGS_MASK = UF_IMMUTABLE | SF_IMMUTABLE


class FileOpError(Exception):
    """Structured error carrying a Phase 3 failure_class and exit_code."""

    def __init__(self, failure_class: str, detail: str, *, exit_code: int = 1) -> None:
        super().__init__(detail)
        self.failure_class = failure_class
        self.detail = detail
        self.exit_code = exit_code


class TwoStepAbortPersistError(RuntimeError):
    """Raised when step-1 terminal persistence fails in _two_step_abort so Worker retries with cleanup_status='pending'."""

    def __init__(
        self,
        *,
        task_status: str,
        file_state: str,
        exit_code: int,
        failure_class: str,
        summary: str,
        result_dict: dict[str, Any],
        cleanup_status: str = "pending",
    ) -> None:
        super().__init__(summary)
        self.task_status = task_status
        self.file_state = file_state
        self.exit_code = exit_code
        self.failure_class = failure_class
        self.summary = summary
        self.result_dict = result_dict
        self.cleanup_status = cleanup_status


def _stat_fingerprint(st: os.stat_result) -> tuple[int, ...]:
    """Explicit 8-tuple metadata fingerprint (never compare os.stat_result directly)."""
    return (
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mode,
        st.st_uid,
        st.st_nlink,
        st.st_mtime_ns,
        st.st_ctime_ns,
    )


def _has_lone_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8", errors="strict")
        return False
    except UnicodeEncodeError:
        return True


def encode_cursor(offset: int, line: int, sha256: str) -> str:
    payload = {"v": CURSOR_VERSION, "offset": int(offset), "line": int(line), "sha256": sha256}
    raw_json = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
    return base64.urlsafe_b64encode(raw_json).decode("ascii")


def decode_cursor(raw: str) -> tuple[int, int, str]:
    """Strictly decode and validate an untrusted cursor token. Raises FileOpError('invalid_cursor', ...)."""
    if not isinstance(raw, str) or not raw:
        raise FileOpError("invalid_cursor", "Cursor must be a non-empty string.")
    if len(raw) > MAX_CURSOR_BYTES or not B64URL_RE.fullmatch(raw):
        raise FileOpError("invalid_cursor", "Cursor exceeds maximum length or contains invalid base64url characters.")
    if len(raw) % 4 == 1 or ("=" in raw and len(raw) % 4 != 0):
        raise FileOpError("invalid_cursor", "Cursor has invalid base64url padding.")
    try:
        padded = raw + ("=" * ((4 - len(raw) % 4) % 4))
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise FileOpError("invalid_cursor", f"Cursor base64url decode failed: {exc}") from exc
    if base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != raw.rstrip("="):
        raise FileOpError("invalid_cursor", "Cursor is not canonical base64url.")
    if len(decoded) > MAX_CURSOR_JSON_BYTES:
        raise FileOpError("invalid_cursor", "Decoded cursor JSON exceeds maximum size.")
    try:
        obj = json.loads(decoded.decode("utf-8"))
    except Exception as exc:
        raise FileOpError("invalid_cursor", f"Cursor JSON decode failed: {exc}") from exc
    if not isinstance(obj, dict) or set(obj.keys()) != {"v", "offset", "line", "sha256"}:
        raise FileOpError("invalid_cursor", "Cursor JSON must contain exact keys {'v', 'offset', 'line', 'sha256'}.")
    v = obj["v"]
    offset = obj["offset"]
    line = obj["line"]
    sha = obj["sha256"]
    if type(v) is not int or v != CURSOR_VERSION:
        raise FileOpError("invalid_cursor", f"Unsupported cursor version: {v!r}")
    if type(offset) is not int or offset < 0:
        raise FileOpError("invalid_cursor", f"Invalid cursor offset: {offset!r}")
    if type(line) is not int or line < 1:
        raise FileOpError("invalid_cursor", f"Invalid cursor line: {line!r}")
    if type(sha) is not str or not HEX64_RE.fullmatch(sha):
        raise FileOpError("invalid_cursor", "Invalid cursor sha256 format.")
    return offset, line, sha


def validate_patch_edits(edits: list[dict[str, Any]]) -> None:
    """Validate `edits` list bounds, types, non-empty old_text, no NUL/surrogates, and occurrence limits."""
    if not isinstance(edits, list) or len(edits) < 1 or len(edits) > MAX_EDITS:
        raise ValueError(f"edits must contain between 1 and {MAX_EDITS} items")
    serialized = json.dumps(edits, ensure_ascii=False).encode("utf-8", errors="surrogatepass")
    if len(serialized) > MAX_EDITS_TOTAL_BYTES:
        raise ValueError(f"Serialized edits payload exceeds {MAX_EDITS_TOTAL_BYTES} bytes")
    total_occ = 0
    for idx, item in enumerate(edits):
        if not isinstance(item, dict):
            raise ValueError(f"edits[{idx}] must be an object")
        old_text = item.get("old_text")
        new_text = item.get("new_text")
        exp_occ = item.get("expected_occurrences", 1)
        if type(old_text) is not str or not old_text:
            raise ValueError(f"edits[{idx}].old_text must be a non-empty string")
        if type(new_text) is not str:
            raise ValueError(f"edits[{idx}].new_text must be a string")
        if type(exp_occ) is not int or exp_occ < 1 or exp_occ > MAX_OCCURRENCES_PER_EDIT:
            raise ValueError(f"edits[{idx}].expected_occurrences must be an integer in [1, {MAX_OCCURRENCES_PER_EDIT}]")
        if "\x00" in old_text or "\x00" in new_text:
            raise ValueError(f"edits[{idx}] must not contain NUL bytes")
        if _has_lone_surrogate(old_text) or _has_lone_surrogate(new_text):
            raise ValueError(f"edits[{idx}] must not contain lone UTF-16 surrogates")
        total_occ += exp_occ
        if total_occ > MAX_TOTAL_OCCURRENCES:
            raise ValueError(f"Total expected_occurrences across edits exceeds {MAX_TOTAL_OCCURRENCES}")


def _check_authorized_path(
    target_path_real: Path,
    case_sensitive: bool,
    iso_config: isolation.IsolationConfig,
    protected: isolation.ProtectedPaths,
    *,
    is_dir: bool = False,
) -> None:
    target_key = config.normalize_key_for_case_sensitivity(str(target_path_real), case_sensitive=case_sensitive)
    if is_dir:
        is_prot, reason = protected.is_protected_dir_for_file_key(target_key)
    else:
        is_prot, reason = protected.is_protected_for_file_key(target_key)
    if is_prot:
        raise FileOpError("policy_denied", f"Target path is in a protected control-plane location: {reason}")
    in_allowed = False
    for raw_root in iso_config.allowed_project_roots:
        try:
            root_real = config.canonicalize_path(raw_root)
            root_cs = config.is_path_case_sensitive(root_real)
            root_key = config.normalize_key_for_case_sensitivity(str(root_real), case_sensitive=root_cs)
            cand_key = config.normalize_key_for_case_sensitivity(str(target_path_real), case_sensitive=root_cs)
        except OSError:
            continue
        if cand_key == root_key or cand_key.startswith(root_key.rstrip("/") + "/"):
            in_allowed = True
            break
    if not in_allowed:
        raise FileOpError(
            "policy_denied",
            f"Target path {target_path_real} is outside allowed_project_roots.",
        )


def _open_verified_parent_and_root(
    target_path: str,
    iso_config: isolation.IsolationConfig,
    protected: isolation.ProtectedPaths,
) -> tuple[int, Path, str, bool, Path, str, int, int, int, int, str]:
    """Open target's parent directory strictly (A5 O_NOFOLLOW + F_GETPATH) and verify authorization.

    Returns:
        (parent_fd, parent_real, basename, parent_cs, project_root, mutex_key,
         root_dev, root_ino, parent_dev, parent_ino, rel_dir_path)
    """
    try:
        clean = config.validate_lexical_path(target_path)
    except ValueError as exc:
        raise FileOpError("policy_denied", str(exc)) from exc

    p = Path(clean)
    basename = p.name
    if not basename or clean == "/":
        raise FileOpError("policy_denied", f"Target path must reference a file, not root: {target_path!r}")
    parent_path = p.parent

    try:
        parent_fd, parent_real, parent_cs = config.open_strict_dir_fd(parent_path)
    except config.SymlinkRejectedError as exc:
        raise FileOpError("symlink_rejected", str(exc)) from exc
    except FileNotFoundError as exc:
        raise FileOpError("io_error", f"Parent directory not found: {parent_path}") from exc
    except NotADirectoryError as exc:
        raise FileOpError("policy_denied", f"Parent path is not a directory: {parent_path}") from exc
    except OSError as exc:
        raise FileOpError("io_error", f"Failed opening parent directory {parent_path}: {exc}") from exc

    try:
        parent_st = os.fstat(parent_fd)
        if not stat.S_ISDIR(parent_st.st_mode):
            raise FileOpError("policy_denied", f"Parent path is not a directory: {parent_real}")
        target_real = parent_real / basename

        # Authorize BOTH parent (as directory) and target path against allowed_project_roots and ProtectedPaths.
        _check_authorized_path(parent_real, parent_cs, iso_config, protected, is_dir=True)
        _check_authorized_path(target_real, parent_cs, iso_config, protected, is_dir=False)

        project_root = config.find_git_project_root(parent_real, canonicalized=True)
        # Ensure project_root itself is opened strictly so (root_dev, root_ino) is verified.
        try:
            root_fd, root_real, root_cs = config.open_strict_dir_fd(project_root)
        except config.SymlinkRejectedError as exc:
            raise FileOpError("symlink_rejected", str(exc)) from exc
        except OSError as exc:
            raise FileOpError("io_error", f"Failed opening project root {project_root}: {exc}") from exc

        try:
            root_st = os.fstat(root_fd)
            root_dev, root_ino = root_st.st_dev, root_st.st_ino
        finally:
            os.close(root_fd)

        try:
            rel_dir = str(parent_real.relative_to(root_real))
        except ValueError:
            rel_dir = "."
            root_real = parent_real
            root_dev, root_ino = parent_st.st_dev, parent_st.st_ino
            root_cs = parent_cs

        mutex_key = config.normalize_key_for_case_sensitivity(str(root_real), case_sensitive=root_cs)
        return (
            parent_fd,
            parent_real,
            basename,
            parent_cs,
            root_real,
            mutex_key,
            root_dev,
            root_ino,
            parent_st.st_dev,
            parent_st.st_ino,
            rel_dir,
        )
    except Exception:
        os.close(parent_fd)
        raise


def _reverify_parent_dir(
    parent_fd: int,
    *,
    expected_parent_dev: int,
    expected_parent_ino: int,
    expected_parent_real: Path,
    parent_cs: bool,
    canonical_root: Path,
    expected_root_dev: int,
    expected_root_ino: int,
    rel_dir_path: str,
) -> None:
    """Re-verify parent_fd and re-walk canonical_root/rel_dir_path step-by-step with O_NOFOLLOW."""
    try:
        cur_st = os.fstat(parent_fd)
    except OSError as exc:
        raise FileOpError("parent_rebound", f"fstat on parent_fd failed: {exc}") from exc
    if not stat.S_ISDIR(cur_st.st_mode) or (cur_st.st_dev, cur_st.st_ino) != (expected_parent_dev, expected_parent_ino):
        raise FileOpError("parent_rebound", "Parent directory device/inode changed during operation.")

    try:
        cur_path = config.get_fd_kernel_path(parent_fd)
    except OSError as exc:
        raise FileOpError("parent_rebound", f"F_GETPATH on parent_fd failed: {exc}") from exc

    k_cur = config.normalize_key_for_case_sensitivity(str(cur_path), case_sensitive=parent_cs)
    k_exp = config.normalize_key_for_case_sensitivity(str(expected_parent_real), case_sensitive=parent_cs)
    if k_cur != k_exp:
        raise FileOpError("parent_rebound", f"Parent directory moved from {expected_parent_real} to {cur_path}.")

    # Walk from canonical_root to rel_dir_path with O_NOFOLLOW to verify live directory tree identity.
    try:
        root_fd, _root_real, _root_cs = config.open_strict_dir_fd(canonical_root)
    except (config.SymlinkRejectedError, OSError) as exc:
        raise FileOpError("parent_rebound", f"Project root re-verification failed: {exc}") from exc

    walk_fd = root_fd
    try:
        r_st = os.fstat(walk_fd)
        if (r_st.st_dev, r_st.st_ino) != (expected_root_dev, expected_root_ino):
            raise FileOpError("parent_rebound", "Project root device/inode changed during operation.")
        if rel_dir_path and rel_dir_path != ".":
            dir_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            for part in Path(rel_dir_path).parts:
                if part in ("", "."):
                    continue
                if part == "..":
                    raise FileOpError("parent_rebound", "Invalid '..' in rel_dir_path.")
                try:
                    nxt = os.open(part, dir_flags, dir_fd=walk_fd)
                except OSError as exc:
                    raise FileOpError("parent_rebound", f"Parent re-walk failed at {part!r}: {exc}") from exc
                os.close(walk_fd)
                walk_fd = nxt
        final_st = os.fstat(walk_fd)
        if (final_st.st_dev, final_st.st_ino) != (expected_parent_dev, expected_parent_ino):
            raise FileOpError("parent_rebound", "Parent directory re-bound to a different directory.")
    finally:
        os.close(walk_fd)


def _open_target_file_strict(
    parent_fd: int,
    basename: str,
    parent_real: Path,
    parent_cs: bool,
    *,
    for_patch: bool,
) -> tuple[int, os.stat_result]:
    """Open target file strictly via O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC and verify A5/POSIX constraints."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(basename, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FileOpError("symlink_rejected", f"Refusing symlink target: {parent_real / basename}") from exc
        if exc.errno == errno.ENOENT:
            raise FileOpError("io_error", f"Target file not found: {parent_real / basename}") from exc
        if exc.errno == errno.EACCES:
            raise FileOpError("policy_denied", f"Permission denied opening target: {parent_real / basename}") from exc
        raise FileOpError("io_error", f"Failed opening target {parent_real / basename}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileOpError("policy_denied", f"Refusing non-regular file target: {parent_real / basename}")
        if st.st_uid != os.geteuid():
            raise FileOpError(
                "policy_denied",
                f"Refusing file owned by uid={st.st_uid} != euid={os.geteuid()}: {parent_real / basename}",
            )
        if st.st_nlink != 1:
            raise FileOpError(
                "policy_denied",
                f"Refusing hardlinked file (st_nlink={st.st_nlink} != 1): {parent_real / basename}",
            )
        real_fd_path = config.get_fd_kernel_path(fd)
        exp_path = parent_real / basename
        if config.normalize_key_for_case_sensitivity(str(real_fd_path), case_sensitive=parent_cs) != (
            config.normalize_key_for_case_sensitivity(str(exp_path), case_sensitive=parent_cs)
        ):
            raise FileOpError("path_rebound", f"Opened file path {real_fd_path} does not match {exp_path}.")
        if for_patch:
            if st.st_mode & 0o7000:
                raise FileOpError("policy_denied", f"Refusing file with special mode bits: {oct(st.st_mode)}")
            if not (st.st_mode & 0o200):
                raise FileOpError("policy_denied", f"Refusing non-owner-writable file for patch: {exp_path}")
            st_flags = getattr(st, "st_flags", 0)
            if st_flags & IMMUTABLE_FLAGS_MASK:
                raise FileOpError("policy_denied", f"Refusing BSD immutable file for patch: {exp_path}")
        return fd, st
    except Exception:
        os.close(fd)
        raise


def _rehash_fd(fd: int, max_bytes: int) -> tuple[str, int]:
    """Re-read an open file descriptor from offset 0 and return (sha256_hex, total_bytes)."""
    os.lseek(fd, 0, os.SEEK_SET)
    hasher = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise FileOpError("size_limit_exceeded", f"File grew beyond size limit ({max_bytes} bytes).")
        hasher.update(chunk)
    return hasher.hexdigest(), total


def presolve_file_task(
    row: dict[str, Any],
    iso_config: isolation.IsolationConfig,
    protected: isolation.ProtectedPaths,
    *,
    bus_dir: Path,
    busy_timeout_ms: int = 1000,
) -> bool:
    """Resolve a `queued` file task's canonical_root & mutex_key in background without blocking main loop."""
    task_id = str(row["task_id"])
    op = str(row["op"])
    dry_run = bool(row["dry_run"])
    target_path = str(row["target_path"])

    try:
        isolation.resolve_file_execution_policy(op, dry_run, iso_config, protected)
    except isolation.IsolationError as exc:
        db.fail_queued_file_task(
            task_id,
            failure_class="policy_denied",
            error_detail=str(exc),
            exit_code=1,
            bus_dir=bus_dir,
            busy_timeout_ms=busy_timeout_ms,
        )
        return True

    parent_fd: int | None = None
    try:
        (
            parent_fd,
            parent_real,
            basename,
            parent_cs,
            project_root,
            mutex_key,
            root_dev,
            root_ino,
            parent_dev,
            parent_ino,
            rel_dir,
        ) = _open_verified_parent_and_root(target_path, iso_config, protected)
        # Quick non-blocking lstat check on target (catches symlinks/FIFOs early without blocking).
        try:
            tst = os.lstat(basename, dir_fd=parent_fd)
            if stat.S_ISLNK(tst.st_mode):
                raise FileOpError("symlink_rejected", f"Refusing symlink target: {parent_real / basename}")
            if not stat.S_ISREG(tst.st_mode):
                raise FileOpError("policy_denied", f"Refusing non-regular file target: {parent_real / basename}")
        except FileNotFoundError as exc:
            raise FileOpError("io_error", f"Target file not found: {parent_real / basename}") from exc
    except FileOpError as exc:
        db.fail_queued_file_task(
            task_id,
            failure_class=exc.failure_class,
            error_detail=exc.detail,
            exit_code=exc.exit_code,
            bus_dir=bus_dir,
            busy_timeout_ms=busy_timeout_ms,
        )
        return True
    except Exception as exc:
        db.fail_queued_file_task(
            task_id,
            failure_class="runtime_error",
            error_detail=f"Presolve error: {exc}",
            exit_code=1,
            bus_dir=bus_dir,
            busy_timeout_ms=busy_timeout_ms,
        )
        return True
    finally:
        if parent_fd is not None:
            os.close(parent_fd)

    return db.mark_file_task_ready(
        task_id,
        canonical_root=str(project_root),
        mutex_key=mutex_key,
        root_dev=root_dev,
        root_ino=root_ino,
        parent_dev=parent_dev,
        parent_ino=parent_ino,
        rel_dir_path=rel_dir,
        bus_dir=bus_dir,
        busy_timeout_ms=busy_timeout_ms,
    )


def _utf8_safe_prefix_len(buf: bytes, limit: int) -> int:
    """Return largest length <= limit that does not split a multi-byte UTF-8 sequence."""
    if limit >= len(buf):
        return len(buf)
    if limit <= 0:
        return 0
    pos = limit
    # Back up while buf[pos] is a UTF-8 continuation byte (0b10xxxxxx).
    while pos > 0 and (buf[pos] & 0xC0) == 0x80:
        pos -= 1
    return pos


def execute_read_file_slice(
    *,
    task_id: str,
    target_path: str,
    request_payload: dict[str, Any],
    expected_mutex_key: str,
    iso_config: isolation.IsolationConfig,
    protected: isolation.ProtectedPaths,
    cancel_check: Callable[[], bool],
    timeout_check: Callable[[], bool],
) -> tuple[str, str, int, str, dict[str, Any]]:
    """Execute `read_file_slice` in-process with A5 strict open, streaming hash/UTF-8, and cursor verification.

    Returns: (task_status, file_state, exit_code, failure_class, file_result_dict)
    """
    start_line_req: int | None = request_payload.get("start_line")
    max_lines = max(1, min(int(request_payload.get("max_lines", 200)), 500))
    max_bytes = max(256, min(int(request_payload.get("max_bytes", 65536)), 262144))
    cursor_raw: str | None = request_payload.get("cursor")

    def _err(fc: str, detail: str, ec: int = 1, st: str = "failed", fs: str = "failed") -> tuple[str, str, int, str, dict[str, Any]]:
        res = db.build_default_file_result(
            op="read",
            path=target_path,
            dry_run=False,
            file_state=fs,
            cleanup_status="none",
            error_detail=detail,
            ok=False,
            applied=False,
        )
        return st, fs, ec, fc, res

    if cancel_check():
        return _err("cancelled", "Task cancelled before read.", ec=-15, st="cancelled", fs="cancelled")
    if timeout_check():
        return _err("timeout", "Task timed out before read.", ec=124)

    # 1. Re-verify policy.
    try:
        isolation.resolve_file_execution_policy("read", False, iso_config, protected)
    except isolation.IsolationError as exc:
        return _err("policy_denied", str(exc))

    # 2. Cursor format/type check (priority 1).
    cursor_parsed: tuple[int, int, str] | None = None
    if cursor_raw is not None:
        if start_line_req is not None:
            return _err("invalid_cursor", "start_line and cursor are mutually exclusive.")
        try:
            cursor_parsed = decode_cursor(cursor_raw)
        except FileOpError as exc:
            return _err(exc.failure_class, exc.detail, ec=exc.exit_code)
        eff_start_line = cursor_parsed[1]
    else:
        eff_start_line = 1 if start_line_req is None else int(start_line_req)
        if eff_start_line < 1:
            return _err("invalid_cursor", "start_line must be >= 1.")

    parent_fd: int | None = None
    tgt_fd: int | None = None
    try:
        (
            parent_fd,
            parent_real,
            basename,
            parent_cs,
            _project_root,
            cur_mutex_key,
            _root_dev,
            _root_ino,
            _parent_dev,
            _parent_ino,
            _rel_dir,
        ) = _open_verified_parent_and_root(target_path, iso_config, protected)
        if cur_mutex_key != expected_mutex_key:
            raise FileOpError(
                "path_rebound",
                f"Target project root changed between presolve and execution ({expected_mutex_key} != {cur_mutex_key}).",
            )

        tgt_fd, st = _open_target_file_strict(parent_fd, basename, parent_real, parent_cs, for_patch=False)
        if st.st_size > MAX_READ_FILE_BYTES:
            raise FileOpError(
                "size_limit_exceeded",
                f"File size {st.st_size} exceeds MAX_READ_FILE_BYTES ({MAX_READ_FILE_BYTES}).",
            )

        # Stream the file in 64 KiB chunks: compute full sha256, validate NUL & strict UTF-8,
        # track line numbers & collect the bounded slice window in O(max_bytes) memory.
        hasher = hashlib.sha256()
        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        total_bytes = 0
        total_lines = 0  # count of logical lines seen in file
        cur_line = 1
        prev_was_cr = False

        # For cursor mode: track exact byte offset & validate UTF-8 boundary + line number at cursor_offset.
        cursor_offset = cursor_parsed[0] if cursor_parsed is not None else None
        cursor_line_expected = cursor_parsed[1] if cursor_parsed is not None else None
        cursor_sha_expected = cursor_parsed[2] if cursor_parsed is not None else None
        cursor_offset_seen = cursor_offset == 0
        cursor_line_at_offset: int | None = 1 if cursor_offset == 0 else None
        cursor_utf8_boundary_ok = True

        # Slice collection buffer (up to max_bytes + 4 bytes lookahead for \r\n and UTF-8 boundary).
        slice_buf = bytearray()
        slice_started = cursor_offset == 0 or (cursor_offset is None and eff_start_line == 1)
        slice_start_offset = 0 if slice_started else -1
        slice_done = False
        slice_buf_cap = max_bytes + 8  # small lookahead for \r\n and UTF-8 boundary checks

        while True:
            if cancel_check():
                return _err("cancelled", "Task cancelled during read.", ec=-15, st="cancelled", fs="cancelled")
            if timeout_check():
                return _err("timeout", "Task timed out during read.", ec=124)

            chunk = os.read(tgt_fd, READ_CHUNK_BYTES)
            if not chunk:
                break
            chunk_start = total_bytes
            total_bytes += len(chunk)
            if total_bytes > MAX_READ_FILE_BYTES:
                raise FileOpError(
                    "size_limit_exceeded",
                    f"File grew beyond MAX_READ_FILE_BYTES ({MAX_READ_FILE_BYTES}) while streaming.",
                )
            if b"\x00" in chunk:
                raise FileOpError("binary_or_non_utf8", "File contains NUL byte (binary file refused).")
            try:
                decoder.decode(chunk, final=False)
            except UnicodeDecodeError as exc:
                raise FileOpError("binary_or_non_utf8", f"File is not valid UTF-8: {exc}") from exc
            hasher.update(chunk)

            # Scan chunk for cursor boundary, line counting, and slice start.
            if cursor_offset is not None and not cursor_offset_seen and chunk_start <= cursor_offset < total_bytes:
                rel = cursor_offset - chunk_start
                # Check UTF-8 boundary: byte at rel must not be continuation byte (0b10xxxxxx).
                if (chunk[rel] & 0xC0) == 0x80:
                    cursor_utf8_boundary_ok = False
                # Count newlines before rel in this chunk to know exact line number at cursor_offset.
                prefix_part = chunk[:rel]
                line_before = cur_line + prefix_part.count(b"\n")
                # Also check if we're splitting \r\n (prev byte was \r and chunk[rel] == \n).
                prev_b = chunk[rel - 1] if rel > 0 else (ord("\r") if prev_was_cr else 0)
                if prev_b == ord("\r") and chunk[rel] == ord("\n"):
                    cursor_utf8_boundary_ok = False
                cursor_line_at_offset = line_before
                cursor_offset_seen = True
                slice_started = True
                slice_start_offset = cursor_offset
                if not slice_done:
                    take = min(len(chunk) - rel, slice_buf_cap - len(slice_buf))
                    if take > 0:
                        slice_buf.extend(chunk[rel : rel + take])
                    if len(slice_buf) >= slice_buf_cap:
                        slice_done = True
            elif slice_started and not slice_done:
                take = min(len(chunk), slice_buf_cap - len(slice_buf))
                if take > 0:
                    slice_buf.extend(chunk[:take])
                if len(slice_buf) >= slice_buf_cap:
                    slice_done = True
            elif cursor_offset is None and not slice_started:
                # Advance line count to find eff_start_line.
                nl_count = chunk.count(b"\n")
                if cur_line + nl_count >= eff_start_line:
                    # Find the exact byte offset where eff_start_line begins.
                    needed = eff_start_line - cur_line
                    pos = 0
                    for _ in range(needed):
                        idx = chunk.index(b"\n", pos)
                        pos = idx + 1
                    slice_started = True
                    slice_start_offset = chunk_start + pos
                    if pos < len(chunk):
                        take = min(len(chunk) - pos, slice_buf_cap - len(slice_buf))
                        if take > 0:
                            slice_buf.extend(chunk[pos : pos + take])
                        if len(slice_buf) >= slice_buf_cap:
                            slice_done = True

            cur_line += chunk.count(b"\n")
            prev_was_cr = chunk[-1] == ord("\r")

        # Finalize strict UTF-8 decoder.
        try:
            decoder.decode(b"", final=True)
        except UnicodeDecodeError as exc:
            raise FileOpError("binary_or_non_utf8", f"File has truncated UTF-8 sequence at EOF: {exc}") from exc

        file_sha256 = hasher.hexdigest()

        # Compute exact total logical lines.
        ended_with_newline = False
        if total_bytes == 0:
            total_lines = 0
        else:
            # If file ends with '\n', cur_line was incremented after the final '\n', so total_lines = cur_line - 1.
            # Otherwise total_lines = cur_line.
            os.lseek(tgt_fd, total_bytes - 1, os.SEEK_SET)
            last_byte = os.read(tgt_fd, 1)
            ended_with_newline = last_byte == b"\n"
            total_lines = (cur_line - 1) if ended_with_newline else cur_line

        # Cursor error priority: (2) sha256 mismatch -> file_changed BEFORE (3) offset/boundary/line mismatch.
        if cursor_parsed is not None:
            assert cursor_offset is not None and cursor_line_expected is not None and cursor_sha_expected is not None
            if file_sha256 != cursor_sha_expected:
                raise FileOpError("file_changed", "File content changed since cursor was issued.")
            if cursor_offset > total_bytes:
                raise FileOpError("invalid_cursor", f"Cursor offset {cursor_offset} exceeds file_size {total_bytes}.")
            if cursor_offset == total_bytes:
                # At exact EOF: require unique exact EOF line.
                eof_line = (total_lines + 1) if ended_with_newline else max(1, total_lines)
                if cursor_line_expected != eof_line:
                    raise FileOpError("invalid_cursor", "Cursor line does not match EOF position.")
                cursor_line_at_offset = cursor_line_expected
                slice_started = True
                slice_start_offset = total_bytes
            else:
                if not cursor_offset_seen or not cursor_utf8_boundary_ok:
                    raise FileOpError("invalid_cursor", "Cursor offset is not on a valid UTF-8 / CRLF boundary.")
                if cursor_line_at_offset != cursor_line_expected:
                    raise FileOpError(
                        "invalid_cursor",
                        f"Cursor line mismatch: expected {cursor_line_expected}, actual {cursor_line_at_offset}.",
                    )

        # Build slice response per §2.2 boundary truth table.
        if total_bytes == 0:
            res = db.build_default_file_result(
                op="read",
                path=target_path,
                dry_run=False,
                file_state="read_ok",
                cleanup_status="none",
                error_detail=None,
                ok=True,
                applied=False,
            )
            res.update(
                {
                    "content": "",
                    "start_line": eff_start_line,
                    "end_line": 0,
                    "bytes_returned": 0,
                    "line_truncated": False,
                    "eof": True,
                    "next_cursor": None,
                    "sha256": file_sha256,
                    "file_size": 0,
                }
            )
            return "done", "read_ok", 0, "ok", res

        if not slice_started or slice_start_offset >= total_bytes:
            res = db.build_default_file_result(
                op="read",
                path=target_path,
                dry_run=False,
                file_state="read_ok",
                cleanup_status="none",
                error_detail=None,
                ok=True,
                applied=False,
            )
            res.update(
                {
                    "content": "",
                    "start_line": eff_start_line,
                    "end_line": total_lines,
                    "bytes_returned": 0,
                    "line_truncated": False,
                    "eof": True,
                    "next_cursor": None,
                    "sha256": file_sha256,
                    "file_size": total_bytes,
                }
            )
            return "done", "read_ok", 0, "ok", res

        # Slice out up to `max_lines` and `max_bytes` from `slice_buf` respecting UTF-8 and `\r\n` boundaries.
        raw_window = bytes(slice_buf)
        pos = 0
        lines_taken = 0
        line_truncated = False
        cur_logical_line = eff_start_line

        while pos < len(raw_window) and lines_taken < max_lines and pos < max_bytes:
            nl_idx = raw_window.find(b"\n", pos)
            if nl_idx != -1 and (nl_idx + 1) <= max_bytes:
                pos = nl_idx + 1
                lines_taken += 1
                cur_logical_line += 1
                continue
            # Either no newline within max_bytes or newline is beyond max_bytes.
            remaining_in_file = total_bytes - (slice_start_offset + pos)
            budget = max_bytes - pos
            if remaining_in_file <= budget and (nl_idx == -1 or (nl_idx + 1) > len(raw_window)):
                # Entire remainder of file fits within max_bytes (final line without trailing \n).
                pos = len(raw_window)
                lines_taken += 1
                break
            # Must truncate mid-line at `max_bytes` (respecting UTF-8 & CRLF).
            cut = _utf8_safe_prefix_len(raw_window, max_bytes)
            # Check if cut splits `\r\n`: byte at cut-1 is `\r` and next byte in file is `\n`.
            if cut > pos and raw_window[cut - 1] == ord("\r"):
                if cut < len(raw_window) and raw_window[cut] == ord("\n"):
                    cut -= 1
            if cut == pos:
                # Edge case: single multi-byte char or CRLF doesn't fit in remaining budget when lines already taken.
                if lines_taken > 0:
                    break
                # Even on first line with tiny budget, ensure progress only if possible.
                break
            pos = cut
            line_truncated = True
            break

        out_bytes = raw_window[:pos]
        content = out_bytes.decode("utf-8")
        next_offset = slice_start_offset + len(out_bytes)
        eof = next_offset >= total_bytes

        if len(out_bytes) == 0:
            end_line = eff_start_line - 1
        elif line_truncated:
            end_line = cur_logical_line
        elif out_bytes.endswith(b"\n"):
            end_line = cur_logical_line - 1
        else:
            end_line = cur_logical_line

        next_cursor = None if eof else encode_cursor(next_offset, cur_logical_line, file_sha256)

        res = db.build_default_file_result(
            op="read",
            path=target_path,
            dry_run=False,
            file_state="read_ok",
            cleanup_status="none",
            error_detail=None,
            ok=True,
            applied=False,
        )
        res.update(
            {
                "content": content,
                "start_line": eff_start_line,
                "end_line": end_line,
                "bytes_returned": len(out_bytes),
                "line_truncated": line_truncated,
                "eof": eof,
                "next_cursor": next_cursor,
                "sha256": file_sha256,
                "file_size": total_bytes,
            }
        )
        return "done", "read_ok", 0, "ok", res
    except FileOpError as exc:
        return _err(exc.failure_class, exc.detail, ec=exc.exit_code)
    except Exception as exc:
        return _err("runtime_error", f"Unhandled read error: {exc}")
    finally:
        if tgt_fd is not None:
            try:
                os.close(tgt_fd)
            except OSError:
                pass
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _build_bounded_diff_preview(old_text: str, new_text: str, path_label: str) -> tuple[str, bool]:
    """Generate a unified diff with 3 context lines, capped strictly at MAX_DIFF_PREVIEW_BYTES (16 KiB)."""
    old_lines = old_text.splitlines(keepends=True)
    new_lines = new_text.splitlines(keepends=True)
    diff_iter = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=f"a/{path_label}",
        tofile=f"b/{path_label}",
        n=3,
    )
    chunks: list[str] = []
    total_b = 0
    truncated = False
    for line in diff_iter:
        lb = len(line.encode("utf-8", errors="replace"))
        if total_b + lb > MAX_DIFF_PREVIEW_BYTES:
            truncated = True
            break
        chunks.append(line)
        total_b += lb
    return "".join(chunks), truncated


def _apply_edits_bounded(
    text: str,
    edits: list[dict[str, Any]],
    max_file_bytes: int,
) -> tuple[bytes, int]:
    """Apply non-overlapping edits with short-circuit match counting and output byte budget enforcement."""
    spans: list[tuple[int, int, str]] = []
    total_replacements = 0
    for idx, edit in enumerate(edits):
        old_t = str(edit["old_text"])
        new_t = str(edit["new_text"])
        exp = int(edit.get("expected_occurrences", 1))
        found = 0
        pos = 0
        while True:
            at = text.find(old_t, pos)
            if at == -1:
                break
            found += 1
            if found > exp:
                raise FileOpError(
                    "match_count_mismatch",
                    f"edits[{idx}] matched more than expected_occurrences={exp}.",
                )
            spans.append((at, at + len(old_t), new_t))
            pos = at + len(old_t)
        if found != exp:
            raise FileOpError(
                "match_count_mismatch",
                f"edits[{idx}] matched {found} time(s), expected {exp}.",
            )
        total_replacements += found

    spans.sort(key=lambda s: (s[0], s[1]))
    for i in range(1, len(spans)):
        if spans[i][0] < spans[i - 1][1]:
            raise FileOpError("overlapping_edits", "Edits produced overlapping match spans.")

    out = bytearray()
    cursor = 0
    for start, end, repl in spans:
        seg = text[cursor:start].encode("utf-8")
        rep = repl.encode("utf-8")
        if len(out) + len(seg) + len(rep) > max_file_bytes:
            raise FileOpError(
                "size_limit_exceeded",
                f"Patched output exceeds max_file_bytes ({max_file_bytes}).",
            )
        out.extend(seg)
        out.extend(rep)
        cursor = end
    tail = text[cursor:].encode("utf-8")
    if len(out) + len(tail) > max_file_bytes:
        raise FileOpError(
            "size_limit_exceeded",
            f"Patched output exceeds max_file_bytes ({max_file_bytes}).",
        )
    out.extend(tail)
    return bytes(out), total_replacements


def _safe_unlink_tmp(
    parent_fd: int,
    tmp_name: str,
    *,
    tmp_dev: int | None,
    tmp_ino: int | None,
    tmp_ctime_ns: int | None,
    tmp_size: int | None,
    expected_new_sha256: str | None,
    max_file_bytes: int,
) -> str:
    """Strictly verify temporary file identity before unlinking. Returns cleanup_status."""
    if not TMP_NAME_RE.fullmatch(tmp_name):
        return "skipped_unverified"
    if tmp_dev is None or tmp_ino is None or tmp_ctime_ns is None:
        return "skipped_unverified"

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(tmp_name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        return "cleaned"
    except OSError:
        return "skipped_unverified"

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "skipped_unverified"
        if st.st_uid != os.geteuid() or st.st_nlink != 1:
            return "skipped_unverified"
        if (st.st_dev, st.st_ino) != (tmp_dev, tmp_ino):
            return "skipped_unverified"

        if tmp_size is not None:
            # Completed write + fchmod: require exact (dev, ino, ctime_ns, size) + sha256 == new_sha256.
            if st.st_ctime_ns != tmp_ctime_ns or st.st_size != tmp_size:
                return "skipped_unverified"
            if not expected_new_sha256:
                return "skipped_unverified"
            fp_before = _stat_fingerprint(st)
            try:
                actual_sha, _ = _rehash_fd(fd, max_file_bytes)
            except (FileOpError, OSError):
                return "skipped_unverified"
            if actual_sha != expected_new_sha256:
                return "skipped_unverified"
            fp_after = _stat_fingerprint(os.fstat(fd))
            if fp_after != fp_before:
                return "skipped_unverified"
        else:
            # Crashed/aborted right after O_EXCL before write/fchmod completed:
            # require (dev, ino), st_ctime_ns >= tmp_ctime_ns, st_size <= max_file_bytes.
            if st.st_ctime_ns < tmp_ctime_ns or st.st_size > max_file_bytes:
                return "skipped_unverified"
            fp_after = _stat_fingerprint(st)

        # Final lstat barrier immediately before unlink.
        try:
            lst = os.lstat(tmp_name, dir_fd=parent_fd)
        except FileNotFoundError:
            return "cleaned"
        except OSError:
            return "skipped_unverified"
        if _stat_fingerprint(lst) != fp_after:
            return "skipped_unverified"

        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
            return "cleaned"
        except FileNotFoundError:
            return "cleaned"
        except OSError as exc:
            logger.warning("Failed unlinking verified tmp file %s: %s", tmp_name, exc)
            return "failed"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def execute_patch_file_atomic(
    *,
    task_id: str,
    target_path: str,
    request_payload: dict[str, Any],
    expected_mutex_key: str,
    iso_config: isolation.IsolationConfig,
    protected: isolation.ProtectedPaths,
    bus_dir: Path,
    cancel_check: Callable[[], bool],
    timeout_check: Callable[[], bool],
    enter_committing: Callable[[int, int, str, str, str], tuple[str, str]],
    busy_timeout_ms: int = 1000,
    test_hooks: dict[str, Callable[..., None]] | None = None,
) -> tuple[str, str, int, str, dict[str, Any], bool]:
    """Execute `patch_file_atomic` with A5 open, 8-tuple fingerprint barriers, and two-step cleanup.

    `enter_committing(target_dev, target_ino, old_sha256, new_sha256, prepared_result_json)`
    implements the `_entering_committing` arbitration table and returns `(decision, detail)`:
        - ("committed", "ok") -> DB is now `committing`; proceed to final barrier & os.replace.
        - ("cancelled", detail) -> abort before replace (two-step cleanup).
        - ("timeout", detail) -> abort before replace (two-step cleanup).
        - ("io_error", detail) -> DB confirmed still `preparing`; abort before replace (two-step cleanup).
        - ("ambiguous_keep_tmp", detail) -> DB re-read failed; DO NOT unlink tmp; leave for crash recovery.

    Returns:
        (task_status, file_state, exit_code, failure_class, file_result_dict, already_finalized_in_db)
    """
    hooks = test_hooks or {}
    dry_run = bool(request_payload.get("dry_run", False))
    expected_sha256 = str(request_payload.get("expected_sha256", ""))
    edits = request_payload.get("edits", [])
    max_file_bytes = max(1024, min(int(request_payload.get("max_file_bytes", 2097152)), 4194304))

    def _err(
        fc: str,
        detail: str,
        ec: int = 1,
        st: str = "failed",
        fs: str = "failed",
        cleanup_status: str = "none",
        already_finalized: bool = False,
    ) -> tuple[str, str, int, str, dict[str, Any], bool]:
        res = db.build_default_file_result(
            op="patch",
            path=target_path,
            dry_run=dry_run,
            file_state=fs,
            cleanup_status=cleanup_status,
            error_detail=detail,
            ok=False,
            applied=False,
        )
        return st, fs, ec, fc, res, already_finalized

    if cancel_check():
        return _err("cancelled", "Task cancelled before patch.", ec=-15, st="cancelled", fs="cancelled")
    if timeout_check():
        return _err("timeout", "Task timed out before patch.", ec=124)

    try:
        isolation.resolve_file_execution_policy("patch", dry_run, iso_config, protected)
    except isolation.IsolationError as exc:
        return _err("policy_denied", str(exc))

    parent_fd: int | None = None
    tgt_fd: int | None = None
    tgt_fd2: int | None = None
    tmp_fd: int | None = None

    tmp_created = False
    tmp_name: str | None = None
    tmp_dev: int | None = None
    tmp_ino: int | None = None
    tmp_ctime_ns: int | None = None
    tmp_size: int | None = None
    new_sha256: str | None = None
    replaced = False

    def _two_step_abort(
        fc: str,
        detail: str,
        *,
        ec: int = 1,
        st: str = "failed",
        fs: str = "failed",
    ) -> tuple[str, str, int, str, dict[str, Any], bool]:
        """Strict two-step cleanup: persist terminal + cleanup_status='pending' FIRST, then unlink tmp."""
        nonlocal tmp_fd
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
            tmp_fd = None

        if not tmp_created or parent_fd is None or tmp_name is None:
            return _err(fc, detail, ec=ec, st=st, fs=fs, cleanup_status="none", already_finalized=False)

        res = db.build_default_file_result(
            op="patch",
            path=target_path,
            dry_run=dry_run,
            file_state=fs,
            cleanup_status="pending",
            error_detail=detail,
            ok=False,
            applied=False,
        )
        try:
            persisted = db.complete_file_task(
                task_id,
                status=st,
                file_state=fs,
                exit_code=ec,
                failure_class=fc,
                summary=detail,
                result_dict=res,
                cleanup_status="pending",
                effective_write_policy="workspace",
                bus_dir=bus_dir,
                busy_timeout_ms=busy_timeout_ms,
            )
        except Exception as exc:
            logger.warning("Two-step abort step-1 DB persist failed for %s; keeping tmp for retry/recovery: %s", task_id, exc)
            raise TwoStepAbortPersistError(
                task_status=st,
                file_state=fs,
                exit_code=ec,
                failure_class=fc,
                summary=detail,
                result_dict=res,
                cleanup_status="pending",
            ) from exc
        if not persisted:
            raise TwoStepAbortPersistError(
                task_status=st,
                file_state=fs,
                exit_code=ec,
                failure_class=fc,
                summary=detail,
                result_dict=res,
                cleanup_status="pending",
            )
        if "after_pending_before_unlink" in hooks:
            hooks["after_pending_before_unlink"]()
        c_status = _safe_unlink_tmp(
            parent_fd,
            tmp_name,
            tmp_dev=tmp_dev,
            tmp_ino=tmp_ino,
            tmp_ctime_ns=tmp_ctime_ns,
            tmp_size=tmp_size,
            expected_new_sha256=new_sha256,
            max_file_bytes=max_file_bytes,
        )
        try:
            db.update_file_task_cleanup_status(task_id, c_status, bus_dir=bus_dir, busy_timeout_ms=busy_timeout_ms)
            res["cleanup_status"] = c_status
        except Exception as exc:
            logger.warning("Failed updating cleanup_status=%s for %s after unlink: %s", c_status, task_id, exc)
        return st, fs, ec, fc, res, True

    try:
        (
            parent_fd,
            parent_real,
            basename,
            parent_cs,
            project_root,
            cur_mutex_key,
            root_dev,
            root_ino,
            parent_dev,
            parent_ino,
            rel_dir,
        ) = _open_verified_parent_and_root(target_path, iso_config, protected)
        if cur_mutex_key != expected_mutex_key:
            raise FileOpError(
                "path_rebound",
                f"Target project root changed between presolve and execution ({expected_mutex_key} != {cur_mutex_key}).",
            )

        # Step 1: Open target strictly & read into memory up to max_file_bytes.
        tgt_fd, tgt_st = _open_target_file_strict(parent_fd, basename, parent_real, parent_cs, for_patch=not dry_run)
        if tgt_st.st_size > max_file_bytes:
            raise FileOpError(
                "size_limit_exceeded",
                f"File size {tgt_st.st_size} exceeds max_file_bytes ({max_file_bytes}).",
            )
        target_dev = tgt_st.st_dev
        target_ino = tgt_st.st_ino
        target_mode = tgt_st.st_mode
        target_uid = tgt_st.st_uid
        target_nlink = tgt_st.st_nlink
        final_mode = tgt_st.st_mode & 0o777

        orig_buf = bytearray()
        hasher = hashlib.sha256()
        while True:
            if cancel_check():
                return _err("cancelled", "Task cancelled while reading target.", ec=-15, st="cancelled", fs="cancelled")
            if timeout_check():
                return _err("timeout", "Task timed out while reading target.", ec=124)
            chunk = os.read(tgt_fd, READ_CHUNK_BYTES)
            if not chunk:
                break
            if len(orig_buf) + len(chunk) > max_file_bytes:
                raise FileOpError(
                    "size_limit_exceeded",
                    f"File grew beyond max_file_bytes ({max_file_bytes}) while reading.",
                )
            if b"\x00" in chunk:
                raise FileOpError("binary_or_non_utf8", "File contains NUL byte (binary file refused).")
            orig_buf.extend(chunk)
            hasher.update(chunk)

        os.close(tgt_fd)
        tgt_fd = None

        orig_bytes = bytes(orig_buf)
        try:
            orig_text = orig_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise FileOpError("binary_or_non_utf8", f"File is not valid UTF-8: {exc}") from exc

        old_sha256 = hasher.hexdigest()
        # Check expected_sha256 BEFORE matching, preview, or noop!
        if old_sha256 != expected_sha256:
            raise FileOpError(
                "sha256_mismatch",
                f"expected_sha256={expected_sha256} does not match current sha256={old_sha256}.",
            )

        out_bytes, replacements_count = _apply_edits_bounded(orig_text, edits, max_file_bytes)
        new_sha256 = hashlib.sha256(out_bytes).hexdigest()

        # Noop check (regardless of dry_run).
        if out_bytes == orig_bytes:
            res = db.build_default_file_result(
                op="patch",
                path=target_path,
                dry_run=dry_run,
                file_state="noop",
                cleanup_status="none",
                error_detail=None,
                ok=True,
                applied=False,
            )
            res.update(
                {
                    "old_sha256": old_sha256,
                    "new_sha256": new_sha256,
                    "replacements_count": 0,
                    "bytes_before": len(orig_bytes),
                    "bytes_after": len(out_bytes),
                    "diff_preview": "",
                    "diff_truncated": False,
                }
            )
            return "done", "noop", 0, "ok", res, False

        out_text = out_bytes.decode("utf-8")
        diff_preview, diff_truncated = _build_bounded_diff_preview(orig_text, out_text, basename)

        if dry_run:
            res = db.build_default_file_result(
                op="patch",
                path=target_path,
                dry_run=True,
                file_state="dry_run_ok",
                cleanup_status="none",
                error_detail=None,
                ok=True,
                applied=False,
            )
            res.update(
                {
                    "old_sha256": old_sha256,
                    "new_sha256": new_sha256,
                    "replacements_count": replacements_count,
                    "bytes_before": len(orig_bytes),
                    "bytes_after": len(out_bytes),
                    "diff_preview": diff_preview,
                    "diff_truncated": diff_truncated,
                }
            )
            return "done", "dry_run_ok", 0, "ok", res, False

        # --- Real atomic patch (dry_run=False) ---
        if cancel_check():
            return _err("cancelled", "Task cancelled before tmp creation.", ec=-15, st="cancelled", fs="cancelled")
        if timeout_check():
            return _err("timeout", "Task timed out before tmp creation.", ec=124)

        # Step 2: persist parent/tmp_name BEFORE creating tmp file.
        tmp_name = f".gcmcp.tmp.{secrets.token_hex(8)}"
        db.update_file_task_preparing(
            task_id,
            canonical_root=str(project_root),
            root_dev=root_dev,
            root_ino=root_ino,
            parent_dev=parent_dev,
            parent_ino=parent_ino,
            rel_dir_path=rel_dir,
            tmp_name=tmp_name,
            old_sha256=old_sha256,
            new_sha256=new_sha256,
            bus_dir=bus_dir,
            busy_timeout_ms=busy_timeout_ms,
        )

        _reverify_parent_dir(
            parent_fd,
            expected_parent_dev=parent_dev,
            expected_parent_ino=parent_ino,
            expected_parent_real=parent_real,
            parent_cs=parent_cs,
            canonical_root=project_root,
            expected_root_dev=root_dev,
            expected_root_ino=root_ino,
            rel_dir_path=rel_dir,
        )

        tmp_flags = (
            os.O_RDWR
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            tmp_fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=parent_fd)
        except OSError as exc:
            raise FileOpError("io_error", f"Failed creating temporary file {tmp_name}: {exc}") from exc
        tmp_created = True

        # Immediately fstat and persist (tmp_dev, tmp_ino, tmp_ctime_ns) with tmp_size=NULL.
        tmp_st_init = os.fstat(tmp_fd)
        tmp_dev = tmp_st_init.st_dev
        tmp_ino = tmp_st_init.st_ino
        tmp_ctime_ns = tmp_st_init.st_ctime_ns
        db.update_file_task_preparing(
            task_id,
            tmp_dev=tmp_dev,
            tmp_ino=tmp_ino,
            tmp_ctime_ns=tmp_ctime_ns,
            bus_dir=bus_dir,
            busy_timeout_ms=busy_timeout_ms,
        )
        if "after_tmp_excl_persist" in hooks:
            hooks["after_tmp_excl_persist"](parent_real / tmp_name)

        # Step 3: write output bytes, fsync, fchmod, fsync, then persist final (tmp_ctime_ns, tmp_size).
        view = memoryview(out_bytes)
        written = 0
        while written < len(out_bytes):
            if cancel_check():
                return _two_step_abort("cancelled", "Task cancelled during tmp write.", ec=-15, st="cancelled", fs="cancelled")
            if timeout_check():
                return _two_step_abort("timeout", "Task timed out during tmp write.", ec=124)
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise FileOpError("io_error", "Short write (0 bytes) while writing temporary file.")
            written += n
        os.fsync(tmp_fd)
        os.fchmod(tmp_fd, final_mode)
        os.fsync(tmp_fd)

        tmp_st_final = os.fstat(tmp_fd)
        tmp_fp_prepared = _stat_fingerprint(tmp_st_final)
        tmp_ctime_ns = tmp_st_final.st_ctime_ns
        tmp_size = tmp_st_final.st_size
        db.update_file_task_preparing(
            task_id,
            tmp_ctime_ns=tmp_ctime_ns,
            tmp_size=tmp_size,
            bus_dir=bus_dir,
            busy_timeout_ms=busy_timeout_ms,
        )

        # Build prepared_result_json for committing & crash recovery reconstruction.
        prepared_res = db.build_default_file_result(
            op="patch",
            path=target_path,
            dry_run=False,
            file_state="applied",
            cleanup_status="none",
            error_detail=None,
            ok=True,
            applied=True,
        )
        prepared_res.update(
            {
                "old_sha256": old_sha256,
                "new_sha256": new_sha256,
                "replacements_count": replacements_count,
                "bytes_before": len(orig_bytes),
                "bytes_after": len(out_bytes),
                "diff_preview": diff_preview,
                "diff_truncated": diff_truncated,
            }
        )
        prepared_res_json = json.dumps(prepared_res, ensure_ascii=False)

        # Step 4: Unique linearization point into `committing` via worker's `_entering_committing` arbitration.
        decision, detail = enter_committing(target_dev, target_ino, old_sha256, new_sha256, prepared_res_json)
        if decision == "cancelled":
            return _two_step_abort("cancelled", detail, ec=-15, st="cancelled", fs="cancelled")
        if decision == "timeout":
            return _two_step_abort("timeout", detail, ec=124)
        if decision == "io_error":
            return _two_step_abort("io_error", detail, ec=1)
        if decision == "ambiguous_keep_tmp":
            # DB re-read failed after CAS exception: NEVER unlink tmp, but still persist
            # terminal state via Worker retry queue so tasks.status does not stay 'running' forever.
            amb_res = db.build_default_file_result(
                op="patch",
                path=target_path,
                dry_run=dry_run,
                file_state="failed",
                cleanup_status="skipped_unverified",
                error_detail=detail,
                ok=False,
                applied=False,
            )
            raise TwoStepAbortPersistError(
                task_status="failed",
                file_state="failed",
                exit_code=1,
                failure_class="io_error",
                summary=detail,
                result_dict=amb_res,
                cleanup_status="skipped_unverified",
            )

        # Step 5: Dual 8-tuple fingerprint barrier + content re-hash + final metadata barrier -> os.replace.
        if "before_committing_rehash" in hooks:
            hooks["before_committing_rehash"](parent_real, basename, tmp_name)

        tmp_fp_before = _stat_fingerprint(os.fstat(tmp_fd))
        if tmp_fp_before != tmp_fp_prepared:
            return _two_step_abort("tmp_identity_mismatch", "Temporary file metadata changed between prepare and commit.")
        tmp_rehash, _ = _rehash_fd(tmp_fd, max_file_bytes)
        if tmp_rehash != new_sha256:
            return _two_step_abort("tmp_identity_mismatch", "Temporary file content hash mismatch before replace.")
        tmp_fp_after = _stat_fingerprint(os.fstat(tmp_fd))
        if tmp_fp_after != tmp_fp_prepared:
            return _two_step_abort("tmp_identity_mismatch", "Temporary file metadata changed during re-hash.")

        tgt_fd2, tgt_st2_before = _open_target_file_strict(parent_fd, basename, parent_real, parent_cs, for_patch=True)
        if (
            tgt_st2_before.st_dev,
            tgt_st2_before.st_ino,
            tgt_st2_before.st_mode,
            tgt_st2_before.st_uid,
            tgt_st2_before.st_nlink,
        ) != (target_dev, target_ino, target_mode, target_uid, target_nlink):
            return _two_step_abort("file_changed", "Target file identity or metadata changed before commit.")
        tgt_fp_before = _stat_fingerprint(tgt_st2_before)
        tgt_rehash, _ = _rehash_fd(tgt_fd2, max_file_bytes)
        if tgt_rehash != old_sha256:
            return _two_step_abort("file_changed", "Target file content changed before commit.")
        if "during_target_rehash_after_hash" in hooks:
            hooks["during_target_rehash_after_hash"](parent_real / basename)
        tgt_fp_after = _stat_fingerprint(os.fstat(tgt_fd2))
        if tgt_fp_after != tgt_fp_before:
            return _two_step_abort("file_changed", "Target file metadata changed during re-hash.")

        if "before_final_barrier" in hooks:
            hooks["before_final_barrier"](parent_real, basename, tmp_name)

        # Final metadata barrier immediately before os.replace.
        _reverify_parent_dir(
            parent_fd,
            expected_parent_dev=parent_dev,
            expected_parent_ino=parent_ino,
            expected_parent_real=parent_real,
            parent_cs=parent_cs,
            canonical_root=project_root,
            expected_root_dev=root_dev,
            expected_root_ino=root_ino,
            rel_dir_path=rel_dir,
        )
        try:
            tmp_lst = os.lstat(tmp_name, dir_fd=parent_fd)
        except OSError as exc:
            return _two_step_abort("tmp_identity_mismatch", f"Temporary file missing at final barrier: {exc}")
        if _stat_fingerprint(tmp_lst) != tmp_fp_after or _stat_fingerprint(os.fstat(tmp_fd)) != tmp_fp_after:
            return _two_step_abort("tmp_identity_mismatch", "Temporary file replaced or mutated at final barrier.")

        try:
            tgt_lst = os.lstat(basename, dir_fd=parent_fd)
        except OSError as exc:
            return _two_step_abort("file_changed", f"Target file missing at final barrier: {exc}")
        if _stat_fingerprint(tgt_lst) != tgt_fp_after or _stat_fingerprint(os.fstat(tgt_fd2)) != tgt_fp_after:
            return _two_step_abort("file_changed", "Target file replaced or mutated at final barrier.")

        # Atomic replace!
        os.replace(tmp_name, basename, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        replaced = True

        if "after_replace_before_fsync" in hooks:
            hooks["after_replace_before_fsync"](parent_fd)

        try:
            os.fsync(parent_fd)
        except OSError as exc:
            # Post-replace fsync failure: NEVER revert to applied=False!
            dur_res = dict(prepared_res)
            dur_res["ok"] = False
            dur_res["applied"] = True
            dur_res["file_state"] = "applied_durability_unknown"
            dur_res["error_detail"] = f"Atomic replace succeeded, but parent directory fsync failed: {exc}"
            return "failed", "applied_durability_unknown", 1, "applied_durability_unknown", dur_res, False

        return "done", "applied", 0, "ok", prepared_res, False

    except TwoStepAbortPersistError:
        raise
    except FileOpError as exc:
        if replaced:
            dur_res = db.build_default_file_result(
                op="patch",
                path=target_path,
                dry_run=False,
                file_state="applied_durability_unknown",
                cleanup_status="none",
                error_detail=f"Post-replace error: {exc.detail}",
                ok=False,
                applied=True,
            )
            return "failed", "applied_durability_unknown", 1, "applied_durability_unknown", dur_res, False
        return _two_step_abort(exc.failure_class, exc.detail, ec=exc.exit_code)
    except Exception as exc:
        if replaced:
            dur_res = db.build_default_file_result(
                op="patch",
                path=target_path,
                dry_run=False,
                file_state="applied_durability_unknown",
                cleanup_status="none",
                error_detail=f"Post-replace unhandled error: {exc}",
                ok=False,
                applied=True,
            )
            return "failed", "applied_durability_unknown", 1, "applied_durability_unknown", dur_res, False
        return _two_step_abort("runtime_error", f"Unhandled patch error: {exc}")
    finally:
        for fd_ref in (tgt_fd2, tgt_fd, tmp_fd, parent_fd):
            if fd_ref is not None:
                try:
                    os.close(fd_ref)
                except OSError:
                    pass


def _open_recovery_parent_fd(
    row: dict[str, Any],
    iso_config: isolation.IsolationConfig,
    protected: isolation.ProtectedPaths,
) -> tuple[int, Path, str, bool] | None:
    """Re-verify current Worker authorization AND persisted (root_dev, root_ino, parent_dev, parent_ino)."""
    canonical_root_s = row.get("canonical_root")
    root_dev = row.get("root_dev")
    root_ino = row.get("root_ino")
    parent_dev = row.get("parent_dev")
    parent_ino = row.get("parent_ino")
    rel_dir = row.get("rel_dir_path")
    target_path = str(row.get("target_path") or "")
    if not canonical_root_s or root_dev is None or root_ino is None or parent_dev is None or parent_ino is None:
        return None
    basename = Path(target_path).name
    if not basename:
        return None

    try:
        root_fd, root_real, root_cs = config.open_strict_dir_fd(canonical_root_s)
    except (config.SymlinkRejectedError, OSError):
        return None

    walk_fd = root_fd
    try:
        r_st = os.fstat(walk_fd)
        if (r_st.st_dev, r_st.st_ino) != (int(root_dev), int(root_ino)):
            os.close(walk_fd)
            return None
        if rel_dir and str(rel_dir) != ".":
            dir_flags = (
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            for part in Path(str(rel_dir)).parts:
                if part in ("", "."):
                    continue
                if part == "..":
                    os.close(walk_fd)
                    return None
                try:
                    nxt = os.open(part, dir_flags, dir_fd=walk_fd)
                except OSError:
                    os.close(walk_fd)
                    return None
                os.close(walk_fd)
                walk_fd = nxt
        p_st = os.fstat(walk_fd)
        if not stat.S_ISDIR(p_st.st_mode) or (p_st.st_dev, p_st.st_ino) != (int(parent_dev), int(parent_ino)):
            os.close(walk_fd)
            return None
        parent_real = config.get_fd_kernel_path(walk_fd)
        parent_cs = config.is_fd_case_sensitive(walk_fd)
        # Re-verify current Worker authorization (tightened allowed_roots forbids unauthorized cleanup).
        try:
            _check_authorized_path(parent_real, parent_cs, iso_config, protected, is_dir=True)
            _check_authorized_path(parent_real / basename, parent_cs, iso_config, protected, is_dir=False)
        except FileOpError:
            os.close(walk_fd)
            return None
        return walk_fd, parent_real, basename, parent_cs
    except Exception:
        try:
            os.close(walk_fd)
        except OSError:
            pass
        return None


def recover_file_tasks(
    iso_config: isolation.IsolationConfig,
    protected: isolation.ProtectedPaths,
    *,
    bus_dir: Path,
) -> dict[str, int]:
    """Startup crash recovery exclusively for `runner='file'` tasks (§4.3.5)."""
    stats = {"reverted_ready": 0, "cleaned_pending": 0, "recovered_inflight": 0, "recovered_committing": 0}

    # Check whether current Worker policy permits file mutations (tmp unlink requires patch write authorization).
    try:
        isolation.resolve_file_execution_policy("patch", False, iso_config, protected)
        patch_cleanup_authorized = True
    except isolation.IsolationError:
        patch_cleanup_authorized = False

    # 1. Revert stale `ready` tasks back to `queued` so authorization is re-evaluated.
    stats["reverted_ready"] = db.revert_ready_file_tasks_to_queued(bus_dir=bus_dir)

    rows = db.list_file_tasks_for_recovery(bus_dir=bus_dir)
    for row in rows:
        task_id = str(row["task_id"])
        op = str(row["op"])
        dry_run = bool(row["dry_run"])
        target_path = str(row["target_path"])
        fstate = str(row["file_state"])
        cstatus = str(row["cleanup_status"])
        req = {}
        try:
            req = json.loads(str(row.get("request_json") or "{}"))
        except json.JSONDecodeError:
            req = {}
        max_file_bytes = max(1024, min(int(req.get("max_file_bytes", 2097152)), 4194304))

        # 2. Resume pending cleanup on already-terminal tasks.
        if fstate in db.FILE_TERMINAL_STATES and cstatus == "pending":
            tmp_name = row.get("tmp_name")
            if not tmp_name:
                db.update_file_task_cleanup_status(task_id, "none", bus_dir=bus_dir)
                stats["cleaned_pending"] += 1
                continue
            if not patch_cleanup_authorized:
                db.update_file_task_cleanup_status(task_id, "skipped_unverified", bus_dir=bus_dir)
                stats["cleaned_pending"] += 1
                continue
            opened = _open_recovery_parent_fd(row, iso_config, protected)
            if opened is None:
                db.update_file_task_cleanup_status(task_id, "skipped_unverified", bus_dir=bus_dir)
                stats["cleaned_pending"] += 1
                continue
            p_fd, _p_real, _base, _p_cs = opened
            try:
                new_cs = _safe_unlink_tmp(
                    p_fd,
                    str(tmp_name),
                    tmp_dev=row.get("tmp_dev"),
                    tmp_ino=row.get("tmp_ino"),
                    tmp_ctime_ns=row.get("tmp_ctime_ns"),
                    tmp_size=row.get("tmp_size"),
                    expected_new_sha256=row.get("new_sha256"),
                    max_file_bytes=max_file_bytes,
                )
            finally:
                os.close(p_fd)
            db.update_file_task_cleanup_status(task_id, new_cs, bus_dir=bus_dir)
            stats["cleaned_pending"] += 1
            continue

        # 3. `reading` / `dry_running` / `preparing`: two-step crash_recovery + strict tmp cleanup.
        if fstate in ("reading", "dry_running", "preparing"):
            has_tmp = bool(row.get("tmp_name"))
            init_cs = "pending" if has_tmp else "none"
            detail = f"[crash_recovery] Worker terminated while file task was in state '{fstate}'."
            res = db.build_default_file_result(
                op=op,
                path=target_path,
                dry_run=dry_run,
                file_state="failed",
                cleanup_status=init_cs,
                error_detail=detail,
                ok=False,
                applied=False,
            )
            db.complete_file_task(
                task_id,
                status="failed",
                file_state="failed",
                exit_code=1,
                failure_class="crash_recovery",
                summary=detail,
                result_dict=res,
                cleanup_status=init_cs,
                bus_dir=bus_dir,
            )
            if has_tmp:
                if not patch_cleanup_authorized:
                    db.update_file_task_cleanup_status(task_id, "skipped_unverified", bus_dir=bus_dir)
                else:
                    opened = _open_recovery_parent_fd(row, iso_config, protected)
                    if opened is None:
                        db.update_file_task_cleanup_status(task_id, "skipped_unverified", bus_dir=bus_dir)
                    else:
                        p_fd, _p_real, _base, _p_cs = opened
                        try:
                            new_cs = _safe_unlink_tmp(
                                p_fd,
                                str(row["tmp_name"]),
                                tmp_dev=row.get("tmp_dev"),
                                tmp_ino=row.get("tmp_ino"),
                                tmp_ctime_ns=row.get("tmp_ctime_ns"),
                                tmp_size=row.get("tmp_size"),
                                expected_new_sha256=row.get("new_sha256"),
                                max_file_bytes=max_file_bytes,
                            )
                        finally:
                            os.close(p_fd)
                        db.update_file_task_cleanup_status(task_id, new_cs, bus_dir=bus_dir)
            stats["recovered_inflight"] += 1
            continue

        # 4. `committing`: prove replaced (excluding ctime_ns), prove unreplaced, or outcome_unknown.
        if fstate == "committing":
            stats["recovered_committing"] += 1
            opened = _open_recovery_parent_fd(row, iso_config, protected)
            tmp_dev = row.get("tmp_dev")
            tmp_ino = row.get("tmp_ino")
            tmp_size = row.get("tmp_size")
            target_dev = row.get("target_dev")
            target_ino = row.get("target_ino")
            old_sha = row.get("old_sha256")
            new_sha = row.get("new_sha256")
            tmp_name = row.get("tmp_name")
            prep_json = row.get("prepared_result_json")

            def _mark_outcome_unknown(reason: str) -> None:
                res_u = db.build_default_file_result(
                    op=op,
                    path=target_path,
                    dry_run=dry_run,
                    file_state="outcome_unknown",
                    cleanup_status="skipped_unverified",
                    error_detail=reason,
                    ok=False,
                    applied=None,
                )
                db.complete_file_task(
                    task_id,
                    status="failed",
                    file_state="outcome_unknown",
                    exit_code=1,
                    failure_class="outcome_unknown",
                    summary=reason,
                    result_dict=res_u,
                    cleanup_status="skipped_unverified",
                    bus_dir=bus_dir,
                )

            if opened is None or tmp_dev is None or tmp_ino is None or tmp_size is None or not new_sha:
                _mark_outcome_unknown("Cannot verify committing outcome on recovery (missing credentials or unauthorized root).")
                continue

            p_fd, p_real, basename, p_cs = opened
            try:
                tgt_fd: int | None = None
                try:
                    tgt_fd, tgt_st = _open_target_file_strict(p_fd, basename, p_real, p_cs, for_patch=False)
                    tgt_sha, _ = _rehash_fd(tgt_fd, max_file_bytes)
                except (FileOpError, OSError):
                    tgt_st = None
                    tgt_sha = None
                finally:
                    if tgt_fd is not None:
                        os.close(tgt_fd)

                # Case A: Confirmed replaced -> target (st_dev, st_ino) == (tmp_dev, tmp_ino) AND st_size == tmp_size AND sha256 == new_sha256 (exclude ctime_ns!).
                if (
                    tgt_st is not None
                    and (tgt_st.st_dev, tgt_st.st_ino) == (int(tmp_dev), int(tmp_ino))
                    and tgt_st.st_size == int(tmp_size)
                    and tgt_sha == str(new_sha)
                ):
                    rebuilt = db.build_default_file_result(
                        op="patch",
                        path=target_path,
                        dry_run=False,
                        file_state="applied",
                        cleanup_status="none",
                        error_detail=None,
                        ok=True,
                        applied=True,
                    )
                    if prep_json:
                        try:
                            parsed_prep = json.loads(str(prep_json))
                            if isinstance(parsed_prep, dict):
                                rebuilt.update(parsed_prep)
                        except json.JSONDecodeError:
                            pass
                    try:
                        os.fsync(p_fd)
                        rebuilt["ok"] = True
                        rebuilt["applied"] = True
                        rebuilt["file_state"] = "applied"
                        rebuilt["cleanup_status"] = "none"
                        db.complete_file_task(
                            task_id,
                            status="done",
                            file_state="applied",
                            exit_code=0,
                            failure_class="ok",
                            summary="Recovered committed atomic patch (verified replaced).",
                            result_dict=rebuilt,
                            cleanup_status="none",
                            bus_dir=bus_dir,
                        )
                    except OSError as exc:
                        rebuilt["ok"] = False
                        rebuilt["applied"] = True
                        rebuilt["file_state"] = "applied_durability_unknown"
                        rebuilt["cleanup_status"] = "none"
                        rebuilt["error_detail"] = f"Recovered replaced file, but parent fsync failed: {exc}"
                        db.complete_file_task(
                            task_id,
                            status="failed",
                            file_state="applied_durability_unknown",
                            exit_code=1,
                            failure_class="applied_durability_unknown",
                            summary=rebuilt["error_detail"],
                            result_dict=rebuilt,
                            cleanup_status="none",
                            bus_dir=bus_dir,
                        )
                    continue

                # Case B: Confirmed unreplaced -> target matches old identity & old_sha256, and tmp passes strict credentials.
                if (
                    tgt_st is not None
                    and target_dev is not None
                    and target_ino is not None
                    and old_sha
                    and (tgt_st.st_dev, tgt_st.st_ino) == (int(target_dev), int(target_ino))
                    and tgt_sha == str(old_sha)
                    and tmp_name
                ):
                    # Verify tmp exists and matches full strict credentials before committing crash_recovery.
                    tmp_verified = False
                    if TMP_NAME_RE.fullmatch(str(tmp_name)) and row.get("tmp_ctime_ns") is not None:
                        tflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
                        tfd: int | None = None
                        try:
                            tfd = os.open(str(tmp_name), tflags, dir_fd=p_fd)
                            tst = os.fstat(tfd)
                            if (
                                stat.S_ISREG(tst.st_mode)
                                and tst.st_uid == os.geteuid()
                                and tst.st_nlink == 1
                                and (tst.st_dev, tst.st_ino) == (int(tmp_dev), int(tmp_ino))
                                and tst.st_ctime_ns == int(row["tmp_ctime_ns"])
                                and tst.st_size == int(tmp_size)
                            ):
                                tsha, _ = _rehash_fd(tfd, max_file_bytes)
                                if tsha == str(new_sha):
                                    tmp_verified = True
                        except (FileOpError, OSError):
                            tmp_verified = False
                        finally:
                            if tfd is not None:
                                os.close(tfd)

                    if tmp_verified:
                        detail = "[crash_recovery] Worker crashed during committing before replace; target unchanged."
                        init_cs = "pending" if patch_cleanup_authorized else "skipped_unverified"
                        res_un = db.build_default_file_result(
                            op="patch",
                            path=target_path,
                            dry_run=False,
                            file_state="failed",
                            cleanup_status=init_cs,
                            error_detail=detail,
                            ok=False,
                            applied=False,
                        )
                        db.complete_file_task(
                            task_id,
                            status="failed",
                            file_state="failed",
                            exit_code=1,
                            failure_class="crash_recovery",
                            summary=detail,
                            result_dict=res_un,
                            cleanup_status=init_cs,
                            bus_dir=bus_dir,
                        )
                        if patch_cleanup_authorized:
                            c_st = _safe_unlink_tmp(
                                p_fd,
                                str(tmp_name),
                                tmp_dev=int(tmp_dev),
                                tmp_ino=int(tmp_ino),
                                tmp_ctime_ns=int(row["tmp_ctime_ns"]),
                                tmp_size=int(tmp_size),
                                expected_new_sha256=str(new_sha),
                                max_file_bytes=max_file_bytes,
                            )
                            db.update_file_task_cleanup_status(task_id, c_st, bus_dir=bus_dir)
                        continue

                # Case C: Anything else -> outcome_unknown.
                _mark_outcome_unknown("Worker crashed during committing; unable to prove replace outcome.")
            finally:
                os.close(p_fd)

    return stats
