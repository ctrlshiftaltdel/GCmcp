#!/usr/bin/env bash
set -euo pipefail
umask 077

_GCMCP_ONLINE_TMP_DIR=""
_gcmcp_cleanup_tmp() {
  if [[ -n "${_GCMCP_ONLINE_TMP_DIR:-}" && -d "${_GCMCP_ONLINE_TMP_DIR}" ]]; then
    rm -rf "${_GCMCP_ONLINE_TMP_DIR}"
  fi
}
trap _gcmcp_cleanup_tmp EXIT

usage() {
  cat <<'EOF'
Usage: install-online.sh [options]

Options:
  --version <tag|latest>       Release tag to install (default: latest; env: GCMCP_VERSION)
  --install-root <dir>         Pure-runtime install root (default: ~/.local/share/gcmcp; env: GCMCP_INSTALL_ROOT)
  --bus-dir <dir>              GCmcp bus state directory (default: ~/.gcmcp; env: GCMCP_BUS_DIR)
  --repo <owner/repo>          GitHub repository slug (default: ctrlshiftaltdel/GCmcp; env: GCMCP_RELEASE_REPO)
  --bundle-file <path>         Local offline bundle tar.gz (requires --checksums-file)
  --checksums-file <path>      Local offline SHA256SUMS.txt (requires --bundle-file)
  --switch-install-root        Migrate active bus_dir/LaunchAgent from another install_root
  --no-restart                 Install without starting/reloading LaunchAgent
  --no-launchagent             Install runtime & wrappers without writing ~/Library/LaunchAgents
  --force                      Force reinstall even if already on the same version
  --dry-run                    Resolve version and validate paths without writing to disk
  -h, --help                   Show this help message
EOF
}

expand_tilde() {
  local raw="$1"
  if [[ "$raw" == "~" ]]; then
    printf '%s\n' "$HOME"
  elif [[ "$raw" == "~/"* ]]; then
    printf '%s\n' "${HOME}/${raw#\~/}"
  else
    printf '%s\n' "$raw"
  fi
}

validate_base_python_candidate() {
  local cand="$1"
  local install_root="$2"
  [[ -n "$cand" && -x "$cand" ]] || return 1
  "$cand" -I -S -c '
import os, sys
if sys.version_info < (3, 9):
    sys.exit(1)
py = os.path.realpath(sys.argv[1])
root = os.path.realpath(os.path.expanduser(sys.argv[2]))
if sys.platform == "darwin":
    py_k, root_k = py.lower(), root.lower()
else:
    py_k, root_k = py, root
if py_k == root_k or py_k.startswith(root_k.rstrip("/") + "/"):
    sys.exit(1)
' "$cand" "$install_root" >/dev/null 2>&1
}

resolve_base_python() {
  local install_root="$1"
  local dry_run_mode="${2:-0}"
  local cand=""

  if [[ -f "$install_root/current/.venv/pyvenv.cfg" ]]; then
    local py_home=""
    py_home="$(awk -F= '/^[[:space:]]*home[[:space:]]*=/{gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit}' "$install_root/current/.venv/pyvenv.cfg" || true)"
    if [[ -n "$py_home" ]]; then
      cand="$py_home/python3"
      if validate_base_python_candidate "$cand" "$install_root"; then
        printf '%s\n' "$cand"
        return 0
      fi
    fi
  fi

  local uv_py=""
  uv_py="$(uv python find '>=3.11' 2>/dev/null || true)"
  if validate_base_python_candidate "$uv_py" "$install_root"; then
    printf '%s\n' "$uv_py"
    return 0
  fi

  if (( dry_run_mode )); then
    echo "Error: --dry-run requires an existing external Python >= 3.11 outside install_root ($install_root) (refusing to install Python during --dry-run)." >&2
    return 1
  fi

  echo "==> Installing managed Python 3.12 via uv (avoids Xcode CLT prompt)..." >&2
  uv python install 3.12 >/dev/null
  uv_py="$(uv python find --managed-python '>=3.11' 2>/dev/null || true)"
  if validate_base_python_candidate "$uv_py" "$install_root"; then
    printf '%s\n' "$uv_py"
    return 0
  fi

  echo "Error: unable to find a valid external Python >= 3.11 outside install_root ($install_root) via uv." >&2
  return 1
}

resolve_latest_tag() {
  local repo="$1"
  local curl_bin="/usr/bin/curl"
  if [[ ! -x "$curl_bin" ]]; then
    curl_bin="$(command -v curl)"
  fi
  local latest_url="https://github.com/${repo}/releases/latest"
  local expected_prefix="https://github.com/${repo}/releases/tag/"
  local headers=""
  headers="$("$curl_bin" -fsSI --proto '=https' --tlsv1.2 --proto-redir '=https' "$latest_url")"
  local tag=""
  tag="$(printf '%s\n' "$headers" | awk -v prefix="$expected_prefix" '
    tolower($0) ~ /^location:[[:space:]]*/ {
      line = $0
      sub(/\r$/, "", line)
      sub(/^[Ll][Oo][Cc][Aa][Tt][Ii][Oo][Nn]:[[:space:]]*/, "", line)
      if (index(tolower(line), tolower(prefix)) == 1) {
        rest = substr(line, length(prefix) + 1)
        sub(/[?#].*$/, "", rest)
        if (rest != "" && index(rest, "/") == 0) {
          print rest
          exit
        }
      }
    }
  ')"
  if [[ -z "$tag" ]]; then
    echo "Error: failed resolving latest release tag from $latest_url" >&2
    return 1
  fi
  printf '%s\n' "$tag"
}

validate_repo_slug() {
  local repo="$1"
  if [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    return 1
  fi
  local owner="${repo%%/*}"
  local name="${repo#*/}"
  if [[ "$owner" == "." || "$owner" == ".." || "$name" == "." || "$name" == ".." ]]; then
    return 1
  fi
  return 0
}

main() {
  if [[ "${GCMCP_WORKER_CHILD:-}" == "1" ]]; then
    echo "Error: refusing install-online.sh inside a GCmcp Worker child process (GCMCP_WORKER_CHILD=1)." >&2
    echo "Run install-online.sh from an external terminal." >&2
    exit 2
  fi

  local version="${GCMCP_VERSION:-latest}"
  local install_root="${GCMCP_INSTALL_ROOT:-$HOME/.local/share/gcmcp}"
  local bus_dir="${GCMCP_BUS_DIR:-$HOME/.gcmcp}"
  local repo="${GCMCP_RELEASE_REPO:-ctrlshiftaltdel/GCmcp}"
  local bundle_file=""
  local checksums_file=""
  local switch_install_root=0
  local no_restart=0
  local no_launchagent=0
  local force=0
  local dry_run=0

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)
        [[ $# -ge 2 ]] || { echo "Error: --version requires a value" >&2; exit 2; }
        version="$2"; shift 2 ;;
      --install-root)
        [[ $# -ge 2 ]] || { echo "Error: --install-root requires a value" >&2; exit 2; }
        install_root="$2"; shift 2 ;;
      --bus-dir)
        [[ $# -ge 2 ]] || { echo "Error: --bus-dir requires a value" >&2; exit 2; }
        bus_dir="$2"; shift 2 ;;
      --repo)
        [[ $# -ge 2 ]] || { echo "Error: --repo requires a value" >&2; exit 2; }
        repo="$2"; shift 2 ;;
      --bundle-file)
        [[ $# -ge 2 ]] || { echo "Error: --bundle-file requires a value" >&2; exit 2; }
        bundle_file="$2"; shift 2 ;;
      --checksums-file)
        [[ $# -ge 2 ]] || { echo "Error: --checksums-file requires a value" >&2; exit 2; }
        checksums_file="$2"; shift 2 ;;
      --switch-install-root)
        switch_install_root=1; shift ;;
      --no-restart)
        no_restart=1; shift ;;
      --no-launchagent)
        no_launchagent=1; shift ;;
      --force)
        force=1; shift ;;
      --dry-run)
        dry_run=1; shift ;;
      -h|--help)
        usage; exit 0 ;;
      *)
        echo "Error: unknown option: $1" >&2
        usage >&2
        exit 2 ;;
    esac
  done

  install_root="$(expand_tilde "$install_root")"
  bus_dir="$(expand_tilde "$bus_dir")"
  [[ -n "$bundle_file" ]] && bundle_file="$(expand_tilde "$bundle_file")"
  [[ -n "$checksums_file" ]] && checksums_file="$(expand_tilde "$checksums_file")"

  if ! validate_repo_slug "$repo"; then
    echo "Error: invalid --repo format: $repo" >&2
    exit 2
  fi

  if [[ -n "$bundle_file" || -n "$checksums_file" ]]; then
    if [[ -z "$bundle_file" || -z "$checksums_file" ]]; then
      echo "Error: --bundle-file and --checksums-file must be provided together." >&2
      exit 2
    fi
    if [[ ! -f "$bundle_file" || ! -f "$checksums_file" ]]; then
      echo "Error: --bundle-file or --checksums-file does not exist." >&2
      exit 1
    fi
  fi

  if ! command -v uv >/dev/null 2>&1; then
    echo "Error: uv is required. Install uv first (https://docs.astral.sh/uv/)." >&2
    exit 1
  fi

  local base_python=""
  base_python="$(resolve_base_python "$install_root" "$dry_run")"

  local tag="$version"
  if [[ "$tag" == "latest" ]]; then
    if [[ -n "$bundle_file" ]]; then
      local bname=""
      bname="$(basename "$bundle_file")"
      if [[ "$bname" =~ ^gcmcp-runtime-(v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?)\.tar\.gz$ ]]; then
        tag="${BASH_REMATCH[1]}"
      else
        echo "Error: cannot infer release tag from --bundle-file name ($bname); pass --version vX.Y.Z." >&2
        exit 2
      fi
    else
      tag="$(resolve_latest_tag "$repo")"
    fi
  fi

  if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?$ ]]; then
    echo "Error: invalid release version tag: $tag" >&2
    exit 2
  fi

  _GCMCP_ONLINE_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/gcmcp-online-install.XXXXXX")"

  local eff_bundle="$bundle_file"
  local eff_checksums="$checksums_file"
  if [[ -z "$eff_bundle" ]]; then
    local curl_bin="/usr/bin/curl"
    if [[ ! -x "$curl_bin" ]]; then
      curl_bin="$(command -v curl)"
    fi
    local tar_name="gcmcp-runtime-${tag}.tar.gz"
    local base_url="https://github.com/${repo}/releases/download/${tag}"
    eff_bundle="$_GCMCP_ONLINE_TMP_DIR/$tar_name"
    eff_checksums="$_GCMCP_ONLINE_TMP_DIR/SHA256SUMS.txt"
    echo "==> Downloading GCmcp $tag ($tar_name + SHA256SUMS.txt)..."
    "$curl_bin" -fsSL --proto '=https' --tlsv1.2 --proto-redir '=https' -o "$eff_bundle" "${base_url}/${tar_name}"
    "$curl_bin" -fsSL --proto '=https' --tlsv1.2 --proto-redir '=https' -o "$eff_checksums" "${base_url}/SHA256SUMS.txt"
  fi

  # Layer 1 + safe extraction of maintenance_gate.py on a single O_NOFOLLOW FD (zero TOCTOU).
  local staged_gate="$_GCMCP_ONLINE_TMP_DIR/maintenance_gate.py"
  "$base_python" -I -S - "$eff_bundle" "$eff_checksums" "$tag" "$staged_gate" <<'PYEOF'
import hashlib, json, os, re, stat, sys, tarfile
from pathlib import Path

bundle_path = Path(sys.argv[1])
checksums_path = Path(sys.argv[2])
expected_tag = sys.argv[3]
out_gate = Path(sys.argv[4])

MAX_MEMBER_BYTES = 50 * 1024 * 1024  # 50 MiB safety cap

def read_checksums_regular(p: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1024 * 1024:
            raise SystemExit(f"Error: invalid checksums file: {p}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read().decode("utf-8", errors="strict")
    finally:
        if fd >= 0:
            os.close(fd)

matches = []
for raw_line in read_checksums_regular(checksums_path).splitlines():
    line = raw_line.strip()
    if not line or line.startswith("#"):
        continue
    m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
    if not m:
        raise SystemExit(f"Error: malformed line in SHA256SUMS.txt: {raw_line!r}")
    if m.group(2).strip() == bundle_path.name or Path(m.group(2).strip()).name == bundle_path.name:
        matches.append(m.group(1).lower())
if len(matches) != 1:
    raise SystemExit(f"Error: expected exactly 1 SHA-256 entry for {bundle_path.name}, found {len(matches)}")

def validate_raw_tar_path(raw_name: str, *, is_dir: bool) -> list[str]:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name or raw_name.startswith("/"):
        raise SystemExit(f"Error: unsafe tar member path: {raw_name!r}")
    trimmed = raw_name[:-1] if (is_dir and raw_name.endswith("/")) else raw_name
    if not trimmed or trimmed.endswith("/"):
        raise SystemExit(f"Error: malformed tar member path: {raw_name!r}")
    parts = trimmed.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise SystemExit(f"Error: traversal/dot segment in tar member: {raw_name!r}")
    return parts

# Open tarball ONCE with O_NOFOLLOW, verify regular file, hash FD, seek(0), and inspect same FD.
b_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
b_fd = os.open(str(bundle_path), b_flags)
try:
    b_st = os.fstat(b_fd)
    if not stat.S_ISREG(b_st.st_mode):
        raise SystemExit(f"Error: bundle is not a regular file: {bundle_path}")
    with os.fdopen(b_fd, "rb") as b_fh:
        b_fd = -1
        h = hashlib.sha256()
        while True:
            chunk = b_fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
        actual = h.hexdigest()
        if actual != matches[0]:
            raise SystemExit(f"Error: tarball SHA-256 mismatch for {bundle_path.name}: expected {matches[0]}, got {actual}")
        b_fh.seek(0)

        with tarfile.open(fileobj=b_fh, mode="r:gz") as tf:
            members = tf.getmembers()
            if not members:
                raise SystemExit("Error: empty release bundle")
            top_dirs = set()
            seen_paths = set()
            by_norm = {}
            for m in members:
                if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev():
                    raise SystemExit(f"Error: forbidden non-regular/link tar member: {m.name!r}")
                if not (m.isfile() or m.isdir()):
                    raise SystemExit(f"Error: unsupported tar member: {m.name!r}")
                if m.isfile() and (m.size < 0 or m.size > MAX_MEMBER_BYTES):
                    raise SystemExit(f"Error: tar member exceeds size cap ({m.size} bytes): {m.name!r}")
                parts = validate_raw_tar_path(m.name, is_dir=m.isdir())
                if m.isfile() and len(parts) < 2:
                    raise SystemExit(f"Error: top-level regular file forbidden in bundle: {m.name!r}")
                norm = "/".join(parts)
                cmp_key = norm.lower() if sys.platform == "darwin" else norm
                if cmp_key in seen_paths:
                    raise SystemExit(f"Error: duplicate tar member path: {m.name!r}")
                seen_paths.add(cmp_key)
                top_dirs.add(parts[0])
                by_norm[norm] = m

            if len(top_dirs) != 1:
                raise SystemExit(f"Error: bundle must have one top-level directory, found {sorted(top_dirs)}")
            top = next(iter(top_dirs))

            m_manifest = by_norm.get(f"{top}/RELEASE_MANIFEST.json")
            if m_manifest is None or not m_manifest.isfile():
                raise SystemExit("Error: bundle missing regular RELEASE_MANIFEST.json")
            mf_fh = tf.extractfile(m_manifest)
            if mf_fh is None:
                raise SystemExit("Error: unable to read RELEASE_MANIFEST.json")
            manifest = json.loads(mf_fh.read(MAX_MEMBER_BYTES + 1).decode("utf-8", errors="strict"))
            if not isinstance(manifest, dict):
                raise SystemExit("Error: RELEASE_MANIFEST.json must be a JSON object")
            if manifest.get("tag") != expected_tag:
                raise SystemExit(f"Error: manifest tag {manifest.get('tag')!r} != {expected_tag!r}")
            files_map = manifest.get("files")
            if not isinstance(files_map, dict):
                raise SystemExit("Error: RELEASE_MANIFEST.json missing 'files' map")
            gate_meta = files_map.get("scripts/maintenance_gate.py")
            if (
                not isinstance(gate_meta, dict)
                or not isinstance(gate_meta.get("sha256"), str)
                or not re.match(r"^[0-9a-fA-F]{64}$", gate_meta["sha256"])
                or isinstance(gate_meta.get("size"), bool)
                or not isinstance(gate_meta.get("size"), int)
                or gate_meta["size"] < 0
                or gate_meta["size"] > MAX_MEMBER_BYTES
            ):
                raise SystemExit("Error: RELEASE_MANIFEST.json missing valid scripts/maintenance_gate.py metadata")

            m_gate = by_norm.get(f"{top}/scripts/maintenance_gate.py")
            if m_gate is None or not m_gate.isfile():
                raise SystemExit("Error: bundle missing regular scripts/maintenance_gate.py")
            g_fh = tf.extractfile(m_gate)
            if g_fh is None:
                raise SystemExit("Error: unable to read scripts/maintenance_gate.py")
            gate_bytes = g_fh.read(MAX_MEMBER_BYTES + 1)
            if len(gate_bytes) != gate_meta["size"]:
                raise SystemExit(
                    f"Error: scripts/maintenance_gate.py size mismatch: expected {gate_meta['size']}, got {len(gate_bytes)}"
                )
            gate_sha = hashlib.sha256(gate_bytes).hexdigest()
            if gate_sha != gate_meta["sha256"].lower():
                raise SystemExit("Error: scripts/maintenance_gate.py SHA-256 mismatch against RELEASE_MANIFEST.json")
            out_gate.write_bytes(gate_bytes)
            os.chmod(str(out_gate), 0o700)
finally:
    if b_fd >= 0:
        os.close(b_fd)
PYEOF

  local gate_args=(
    install-release
    --install-root "$install_root"
    --bus-dir "$bus_dir"
    --bundle-file "$eff_bundle"
    --checksums-file "$eff_checksums"
    --tag "$tag"
    --repo "$repo"
  )
  (( switch_install_root )) && gate_args+=(--switch-install-root)
  (( no_restart )) && gate_args+=(--no-restart)
  (( no_launchagent )) && gate_args+=(--no-launchagent)
  (( force )) && gate_args+=(--force)
  (( dry_run )) && gate_args+=(--dry-run)

  echo "==> Handing off to offline maintenance gate ($base_python -I -S)..."
  GCMCP_BUS_DIR="$bus_dir" "$base_python" -I -S "$staged_gate" "${gate_args[@]}"

  if (( ! dry_run )); then
    echo "==> Verifying with gcmcp doctor:"
    GCMCP_BUS_DIR="$bus_dir" "$bus_dir/bin/gcmcp" doctor
  fi
}

main "$@"
