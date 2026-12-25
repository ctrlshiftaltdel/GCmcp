#!/usr/bin/env python3
"""Deterministic pure-runtime release bundle builder for GCmcp.

Produces 4 GitHub Release assets in `--out-dir`:
  1. gcmcp-runtime-<tag>.tar.gz   (whitelist-only runtime bundle with RELEASE_MANIFEST.json)
  2. gcmcp-<version>-py3-none-any.whl
  3. install-online.sh
  4. SHA256SUMS.txt
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from typing import Any

REQUIRED_SCRIPTS = (
    "launcher.py",
    "maintenance_gate.py",
    "com.local.gcmcp.worker.plist.example",
    "wait_pr_ci.sh",
)
EXECUTABLE_SCRIPTS = frozenset({"launcher.py", "maintenance_gate.py", "wait_pr_ci.sh"})
TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?$")


def _read_pyproject_meta(repo_root: Path) -> tuple[str, str]:
    pyproject = repo_root / "pyproject.toml"
    if not pyproject.is_file():
        raise RuntimeError(f"pyproject.toml not found in {repo_root}")
    data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    proj = data.get("project")
    if not isinstance(proj, dict):
        raise RuntimeError("Missing [project] table in pyproject.toml")
    version = proj.get("version")
    if not isinstance(version, str) or not version.strip():
        raise RuntimeError("Could not parse [project].version from pyproject.toml")
    requires_python = proj.get("requires-python")
    req_str = requires_python.strip() if isinstance(requires_python, str) and requires_python.strip() else ">=3.11"
    return version.strip(), req_str


def _detect_git_sha(repo_root: Path) -> str:
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if env_sha:
        return env_sha
    git_bin = shutil.which("git")
    if git_bin and (repo_root / ".git").exists():
        proc = subprocess.run(
            [git_bin, "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    return "unknown"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _add_deterministic_dir(tf: tarfile.TarFile, arcname: str) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.type = tarfile.DIRTYPE
    info.mode = 0o755
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tf.addfile(info)


def _add_deterministic_file(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.type = tarfile.REGTYPE
    info.size = len(data)
    info.mode = mode
    info.mtime = 0
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    tf.addfile(info, io.BytesIO(data))


def build_release_bundle(
    *,
    repo_root: Path,
    out_dir: Path,
    tag: str | None = None,
    wheel_path: Path | None = None,
    requirements_path: Path | None = None,
    allow_version_mismatch: bool = False,
) -> dict[str, Any]:
    version, requires_python = _read_pyproject_meta(repo_root)
    eff_tag = tag or f"v{version}"
    if not TAG_RE.match(eff_tag):
        raise RuntimeError(f"Invalid release tag: {eff_tag!r}")
    if not allow_version_mismatch and eff_tag != f"v{version}":
        raise RuntimeError(
            f"Tag {eff_tag!r} does not match pyproject.toml version {version!r} "
            "(pass --allow-version-mismatch only for synthetic tests)"
        )

    git_sha = _detect_git_sha(repo_root)
    uv_bin = shutil.which("uv")
    if (wheel_path is None or requirements_path is None) and not uv_bin:
        raise RuntimeError("uv is required to build wheel and export hash-locked requirements.txt")

    install_online_src = repo_root / "scripts" / "install-online.sh"
    if not install_online_src.is_file():
        raise RuntimeError(f"Missing scripts/install-online.sh at {install_online_src}")

    for sname in REQUIRED_SCRIPTS:
        sp = repo_root / "scripts" / sname
        if not sp.is_file():
            raise RuntimeError(f"Missing required runtime script: {sp}")

    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="gcmcp-bundle-build-") as tmp_str:
        tmp_dir = Path(tmp_str)

        # 1. Build or copy wheel
        if wheel_path is not None:
            built_wheel = wheel_path.resolve()
            if not built_wheel.is_file():
                raise RuntimeError(f"Provided --wheel not found: {built_wheel}")
        else:
            assert uv_bin is not None
            whl_out = tmp_dir / "wheels"
            whl_out.mkdir(parents=True, exist_ok=True)
            proc = subprocess.run(
                [uv_bin, "build", "--wheel", "--out-dir", str(whl_out), str(repo_root)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"uv build --wheel failed: {proc.stderr.strip() or proc.stdout.strip()}")
            found = sorted(whl_out.glob("gcmcp-*.whl"))
            if len(found) != 1:
                raise RuntimeError(f"Expected exactly 1 gcmcp-*.whl; built: {[p.name for p in found]}")
            built_wheel = found[0]

        # 2. Export hash-locked production requirements.txt (no dev deps, no editable project)
        if requirements_path is not None:
            req_file = requirements_path.resolve()
            if not req_file.is_file():
                raise RuntimeError(f"Provided --requirements not found: {req_file}")
            req_bytes = req_file.read_bytes()
        else:
            assert uv_bin is not None
            req_out = tmp_dir / "requirements.txt"
            proc = subprocess.run(
                [
                    uv_bin,
                    "export",
                    "--directory",
                    str(repo_root),
                    "--frozen",
                    "--no-dev",
                    "--no-emit-project",
                    "--format",
                    "requirements-txt",
                    "--no-header",
                    "-o",
                    str(req_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"uv export failed: {proc.stderr.strip() or proc.stdout.strip()}")
            req_bytes = req_out.read_bytes()
            if b"--hash=sha256:" not in req_bytes and req_bytes.strip():
                raise RuntimeError("uv export did not emit --hash=sha256: entries in requirements.txt")

        # 3. Assemble whitelist-only payload map: rel_path -> (bytes, mode)
        wheel_name = built_wheel.name if wheel_path is None else f"gcmcp-{version}-py3-none-any.whl"
        wheel_bytes = built_wheel.read_bytes()

        payload: dict[str, tuple[bytes, int]] = {
            "requirements.txt": (req_bytes, 0o644),
            f"wheels/{wheel_name}": (wheel_bytes, 0o644),
        }
        for sname in REQUIRED_SCRIPTS:
            sp = repo_root / "scripts" / sname
            mode = 0o755 if sname in EXECUTABLE_SCRIPTS else 0o644
            payload[f"scripts/{sname}"] = (sp.read_bytes(), mode)

        files_manifest: dict[str, dict[str, Any]] = {}
        for rel_path in sorted(payload.keys()):
            data, _mode = payload[rel_path]
            files_manifest[rel_path] = {
                "sha256": _sha256_bytes(data),
                "size": len(data),
            }

        manifest = {
            "schema_version": 1,
            "version": version,
            "tag": eff_tag,
            "git_sha": git_sha,
            "requires_python": requires_python,
            "files": files_manifest,
        }
        manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")

        # 4. Write deterministic tar.gz
        top_dir = f"gcmcp-runtime-{eff_tag}"
        tar_name = f"{top_dir}.tar.gz"
        tar_out = out_dir / tar_name

        with tar_out.open("wb") as raw_fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
                with tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.PAX_FORMAT) as tf:
                    _add_deterministic_dir(tf, top_dir)
                    _add_deterministic_dir(tf, f"{top_dir}/scripts")
                    _add_deterministic_dir(tf, f"{top_dir}/wheels")
                    _add_deterministic_file(tf, f"{top_dir}/RELEASE_MANIFEST.json", manifest_bytes, 0o644)
                    for rel_path in sorted(payload.keys()):
                        data, mode = payload[rel_path]
                        _add_deterministic_file(tf, f"{top_dir}/{rel_path}", data, mode)

        # 5. Copy standalone wheel & frozen install-online.sh to out_dir
        wheel_out = out_dir / wheel_name
        wheel_out.write_bytes(wheel_bytes)

        install_online_out = out_dir / "install-online.sh"
        shutil.copy2(str(install_online_src), str(install_online_out))
        os.chmod(str(install_online_out), 0o755)

        # 6. Write SHA256SUMS.txt covering all 3 top-level release assets
        assets = sorted([tar_out, wheel_out, install_online_out], key=lambda p: p.name)
        lines = [f"{_sha256_file(p)}  {p.name}\n" for p in assets]
        checksums_out = out_dir / "SHA256SUMS.txt"
        checksums_out.write_text("".join(lines), encoding="utf-8")

        return {
            "tag": eff_tag,
            "version": version,
            "git_sha": git_sha,
            "bundle_file": str(tar_out),
            "wheel_file": str(wheel_out),
            "install_script": str(install_online_out),
            "checksums_file": str(checksums_out),
        }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Build deterministic GCmcp pure-runtime release bundle.")
    parser.add_argument("--tag", default=None, help="Release tag (e.g. v1.1.0). Defaults to v<pyproject.version>.")
    parser.add_argument("--out-dir", default="dist/release", help="Output directory for release assets.")
    parser.add_argument("--repo-root", default=None, help="GCmcp repository root.")
    parser.add_argument("--wheel", default=None, help="Optional pre-built wheel path.")
    parser.add_argument("--requirements", default=None, help="Optional pre-exported requirements.txt path.")
    parser.add_argument("--allow-version-mismatch", action="store_true", help="Allow tag != pyproject.version (tests only).")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parent.parent
    out_dir = Path(args.out_dir).resolve()
    result = build_release_bundle(
        repo_root=repo_root,
        out_dir=out_dir,
        tag=args.tag,
        wheel_path=Path(args.wheel) if args.wheel else None,
        requirements_path=Path(args.requirements) if args.requirements else None,
        allow_version_mismatch=bool(args.allow_version_mismatch),
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
