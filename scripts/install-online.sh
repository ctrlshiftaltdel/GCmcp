#!/usr/bin/env bash
set -euo pipefail
umask 077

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

resolve_base_python() {
  local install_root="$1"
  local candidate=""

  if [[ -f "$install_root/current/.venv/pyvenv.cfg" ]]; then
    local py_home=""
    py_home="$(awk -F= '/^[[:space:]]*home[[:space:]]*=/{gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit}' "$install_root/current/.venv/pyvenv.cfg" || true)"
    if [[ -n "$py_home" && -x "$py_home/python3" ]]; then
      candidate="$py_home/python3"
    fi
  fi

  if [[ -z "$candidate" ]]; then
    local uv_py=""
    uv_py="$(uv python find '>=3.11' 2>/dev/null || true)"
    if [[ -n "$uv_py" && -x "$uv_py" ]]; then
      candidate="$uv_py"
    fi
  fi

  if [[ -z "$candidate" ]]; then
    echo "==> Installing managed Python 3.12 via uv (avoids Xcode CLT prompt)..." >&2
    uv python install 3.12 >/dev/null
    local uv_py=""
    uv_py="$(uv python find '>=3.11' 2>/dev/null || true)"
    if [[ -n "$uv_py" && -x "$uv_py" ]]; then
      candidate="$uv_py"
    fi
  fi

  if [[ -z "$candidate" ]]; then
    echo "Error: unable to find an external Python >= 3.11 via uv." >&2
    return 1
  fi

  if ! "$candidate" -I -S -c 'import sys; assert sys.version_info >= (3, 9)' >/dev/null 2>&1; then
    echo "Error: resolved base python failed isolated check (-I -S): $candidate" >&2
    return 1
  fi

  # Verify realpath of BASE_PYTHON is strictly outside install_root.
  if ! "$candidate" -I -S -c '
import os, sys
py = os.path.realpath(sys.argv[1])
root = os.path.realpath(os.path.expanduser(sys.argv[2]))
if py == root or py.startswith(root.rstrip("/") + "/"):
    sys.exit(1)
' "$candidate" "$install_root"; then
    echo "Error: base python ($candidate) must reside outside install_root ($install_root)." >&2
    return 1
  fi

  printf '%s\n' "$candidate"
}

resolve_latest_tag() {
  local repo="$1"
  local curl_bin="/usr/bin/curl"
  if [[ ! -x "$curl_bin" ]]; then
    curl_bin="$(command -v curl)"
  fi
  local latest_url="https://github.com/${repo}/releases/latest"
  local headers=""
  headers="$("$curl_bin" -fsSI --proto '=https' --tlsv1.2 --proto-redir '=https' "$latest_url")"
  local tag=""
  tag="$(printf '%s\n' "$headers" | awk '
    BEGIN { IGNORECASE = 1 }
    /^location:/ {
      sub(/\r$/, "", $0)
      sub(/^location:[[:space:]]*/, "", $0)
      if (match($0, /\/releases\/tag\/[^\/?#[:space:]]+$/)) {
        t = substr($0, RSTART + 14, RLENGTH - 14)
        print t
        exit
      }
    }
  ')"
  if [[ -z "$tag" ]]; then
    echo "Error: failed resolving latest release tag from $latest_url" >&2
    return 1
  fi
  printf '%s\n' "$tag"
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

  if [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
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
  base_python="$(resolve_base_python "$install_root")"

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

  local tmp_dir=""
  tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/gcmcp-online-install.XXXXXX")"
  trap 'rm -rf "${tmp_dir:-}"' EXIT

  local eff_bundle="$bundle_file"
  local eff_checksums="$checksums_file"
  if [[ -z "$eff_bundle" ]]; then
    local curl_bin="/usr/bin/curl"
    if [[ ! -x "$curl_bin" ]]; then
      curl_bin="$(command -v curl)"
    fi
    local tar_name="gcmcp-runtime-${tag}.tar.gz"
    local base_url="https://github.com/${repo}/releases/download/${tag}"
    eff_bundle="$tmp_dir/$tar_name"
    eff_checksums="$tmp_dir/SHA256SUMS.txt"
    echo "==> Downloading GCmcp $tag ($tar_name + SHA256SUMS.txt)..."
    "$curl_bin" -fsSL --proto '=https' --tlsv1.2 --proto-redir '=https' -o "$eff_bundle" "${base_url}/${tar_name}"
    "$curl_bin" -fsSL --proto '=https' --tlsv1.2 --proto-redir '=https' -o "$eff_checksums" "${base_url}/SHA256SUMS.txt"
  fi

  # Layer 1 + safe extraction of maintenance_gate.py using isolated base_python -I -S.
  local staged_gate="$tmp_dir/maintenance_gate.py"
  "$base_python" -I -S - "$eff_bundle" "$eff_checksums" "$tag" "$staged_gate" <<'PYEOF'
import hashlib, json, os, re, sys, tarfile
from pathlib import Path

bundle_path = Path(sys.argv[1])
checksums_path = Path(sys.argv[2])
expected_tag = sys.argv[3]
out_gate = Path(sys.argv[4])

def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

matches = []
for raw_line in checksums_path.read_text(encoding="utf-8", errors="strict").splitlines():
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
actual = sha256_file(bundle_path)
if actual != matches[0]:
    raise SystemExit(f"Error: tarball SHA-256 mismatch for {bundle_path.name}: expected {matches[0]}, got {actual}")

with tarfile.open(str(bundle_path), "r:gz") as tf:
    members = tf.getmembers()
    if not members:
        raise SystemExit("Error: empty release bundle")
    top_dirs = set()
    for m in members:
        if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev():
            raise SystemExit(f"Error: forbidden non-regular/link tar member: {m.name!r}")
        if not (m.isfile() or m.isdir()):
            raise SystemExit(f"Error: unsupported tar member: {m.name!r}")
        if not m.name or "\x00" in m.name or m.name.startswith("/") or m.name.startswith("\\"):
            raise SystemExit(f"Error: unsafe tar member path: {m.name!r}")
        parts = Path(m.name).parts
        if any(p in ("", ".", "..") for p in parts):
            raise SystemExit(f"Error: traversal segment in tar member: {m.name!r}")
        top_dirs.add(parts[0])
    if len(top_dirs) != 1:
        raise SystemExit(f"Error: bundle must have one top-level directory, found {sorted(top_dirs)}")
    top = next(iter(top_dirs))

    m_manifest = tf.getmember(f"{top}/RELEASE_MANIFEST.json")
    manifest = json.loads(tf.extractfile(m_manifest).read().decode("utf-8", errors="strict"))
    if manifest.get("tag") != expected_tag:
        raise SystemExit(f"Error: manifest tag {manifest.get('tag')!r} != {expected_tag!r}")
    gate_meta = (manifest.get("files") or {}).get("scripts/maintenance_gate.py")
    if not isinstance(gate_meta, dict) or not isinstance(gate_meta.get("sha256"), str):
        raise SystemExit("Error: RELEASE_MANIFEST.json missing scripts/maintenance_gate.py hash")

    m_gate = tf.getmember(f"{top}/scripts/maintenance_gate.py")
    gate_bytes = tf.extractfile(m_gate).read()
    gate_sha = hashlib.sha256(gate_bytes).hexdigest()
    if gate_sha != gate_meta["sha256"].lower():
        raise SystemExit("Error: scripts/maintenance_gate.py SHA-256 mismatch against RELEASE_MANIFEST.json")
    out_gate.write_bytes(gate_bytes)
    os.chmod(str(out_gate), 0o700)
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
