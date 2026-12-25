"""Comprehensive verification suite for v1.1.0 pure-runtime distribution (DIST-* & REGRESSION-01).

All tests run strictly in isolated temporary directories and fake HOME directories,
never touching the running host `.venv`, `~/.gcmcp`, `~/.local/bin`, or `~/Library/LaunchAgents`.
"""

from __future__ import annotations

import fcntl
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from typing import Any

import pytest

from gcmcp import config, isolation

REPO_ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = REPO_ROOT / "scripts" / "build_release_bundle.py"
ONLINE_INSTALL_SCRIPT = REPO_ROOT / "scripts" / "install-online.sh"
MAINT_GATE_SCRIPT = REPO_ROOT / "scripts" / "maintenance_gate.py"


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _is_dir_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".gcmcp-write-probe-{os.getpid()}"
        probe.write_bytes(b"ok")
        probe.unlink()
        return True
    except OSError:
        return False


_FALLBACK_UV_CACHE: Path | None = None


def _resolve_writable_uv_cache(tmp_path_factory: pytest.TempPathFactory | None = None) -> str:
    global _FALLBACK_UV_CACHE
    env_cache = os.environ.get("UV_CACHE_DIR")
    if env_cache and _is_dir_writable(Path(env_cache)):
        return env_cache
    default_cache = Path.home() / ".cache" / "uv"
    if _is_dir_writable(default_cache):
        return str(default_cache)
    if _FALLBACK_UV_CACHE is None:
        assert tmp_path_factory is not None
        _FALLBACK_UV_CACHE = tmp_path_factory.mktemp("uv_cache")
    return str(_FALLBACK_UV_CACHE)


def _isolated_env(fake_home: Path, bus_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = str(fake_home)
    env["GCMCP_BUS_DIR"] = str(bus_dir)
    env.pop("GCMCP_WORKER_CHILD", None)
    env.pop("GCMCP_MAINT_LOCK_FD", None)
    real_home = Path.home()
    env["UV_CACHE_DIR"] = _resolve_writable_uv_cache()
    env.setdefault("UV_PYTHON_INSTALL_DIR", str(real_home / ".local" / "share" / "uv" / "python"))
    if extra:
        env.update(extra)
    return env


@pytest.fixture(scope="module")
def built_bundle_v1(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Build a real deterministic pure-runtime bundle once per test module."""
    uv_cache = _resolve_writable_uv_cache(tmp_path_factory)
    orig_uv_cache = os.environ.get("UV_CACHE_DIR")
    os.environ["UV_CACHE_DIR"] = uv_cache
    try:
        out_dir = tmp_path_factory.mktemp("dist_v1")
        builder = _load_module(BUILD_SCRIPT, "build_release_bundle_mod")
        return builder.build_release_bundle(repo_root=REPO_ROOT, out_dir=out_dir)
    finally:
        if orig_uv_cache is None:
            os.environ.pop("UV_CACHE_DIR", None)
        else:
            os.environ["UV_CACHE_DIR"] = orig_uv_cache


@pytest.fixture(scope="module")
def built_bundle_v2(tmp_path_factory: pytest.TempPathFactory, built_bundle_v1: dict[str, Any]) -> dict[str, Any]:
    """Build a second synthetic release bundle (v9.9.9) reusing the built wheel for upgrade tests."""
    uv_cache = _resolve_writable_uv_cache(tmp_path_factory)
    orig_uv_cache = os.environ.get("UV_CACHE_DIR")
    os.environ["UV_CACHE_DIR"] = uv_cache
    try:
        out_dir = tmp_path_factory.mktemp("dist_v2")
        builder = _load_module(BUILD_SCRIPT, "build_release_bundle_mod_v2")
        return builder.build_release_bundle(
            repo_root=REPO_ROOT,
            out_dir=out_dir,
            tag="v9.9.9",
            wheel_path=Path(built_bundle_v1["wheel_file"]),
            allow_version_mismatch=True,
        )
    finally:
        if orig_uv_cache is None:
            os.environ.pop("UV_CACHE_DIR", None)
        else:
            os.environ["UV_CACHE_DIR"] = orig_uv_cache


def _install_offline_release(
    bundle_info: dict[str, Any],
    *,
    fake_home: Path,
    install_root: Path,
    bus_dir: Path,
    extra_args: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    fake_home.mkdir(parents=True, exist_ok=True)
    cmd = [
        "bash",
        str(ONLINE_INSTALL_SCRIPT),
        "--bundle-file",
        str(bundle_info["bundle_file"]),
        "--checksums-file",
        str(bundle_info["checksums_file"]),
        "--install-root",
        str(install_root),
        "--bus-dir",
        str(bus_dir),
        "--no-launchagent",
        *(extra_args or []),
    ]
    return subprocess.run(
        cmd,
        env=_isolated_env(fake_home, bus_dir, extra_env),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_dist_layout_01_and_discovery_01_to_03(tmp_path: Path, built_bundle_v1: dict[str, Any]) -> None:
    """DIST-LAYOUT-01 & DIST-DISCOVERY-01..03: Pure-runtime layout + deterministic self-discovery."""
    fake_home = tmp_path / "home"
    install_root = tmp_path / "install_root"
    bus_dir = tmp_path / "bus_dir"

    proc = _install_offline_release(
        built_bundle_v1,
        fake_home=fake_home,
        install_root=install_root,
        bus_dir=bus_dir,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"

    tag = built_bundle_v1["tag"]
    rel_dir = install_root / "releases" / tag
    assert rel_dir.is_dir()
    assert (install_root / "current").is_symlink()
    assert os.readlink(str(install_root / "current")) == f"releases/{tag}"

    # Assert NO dev files exist anywhere in install_root or rel_dir
    for forbidden in ("src", "tests", "docs", ".git", "pyproject.toml", "uv.lock", "install.sh"):
        assert not (install_root / forbidden).exists(), f"Forbidden {forbidden} in install_root"
        assert not (rel_dir / forbidden).exists(), f"Forbidden {forbidden} in release dir"

    # Assert ONLY the 4 whitelisted scripts exist in rel_dir/scripts
    scripts_in_rel = sorted(p.name for p in (rel_dir / "scripts").iterdir())
    assert scripts_in_rel == sorted([
        "launcher.py",
        "maintenance_gate.py",
        "com.local.gcmcp.worker.plist.example",
        "wait_pr_ci.sh",
    ])

    # Assert stable control-plane anchors exist
    assert (install_root / config.INSTALL_ID_FILENAME).is_file()
    assert (install_root / config.INSTALL_MANIFEST_FILENAME).is_file()
    assert (rel_dir / config.RELEASE_META_FILENAME).is_file()

    # Assert pytest is NOT installed in release venv
    venv_py = rel_dir / ".venv" / "bin" / "python"
    r_pytest = subprocess.run([str(venv_py), "-I", "-c", "import pytest"], capture_output=True, text=True, check=False)
    assert r_pytest.returncode != 0, "Dev dependency pytest must NOT be installed in release venv"

    # DIST-DISCOVERY-01: via $BUS_DIR/bin/gcmcp doctor --json (with hostile GCMCP_INSTALL_ROOT env)
    doc = subprocess.run(
        [str(bus_dir / "bin" / "gcmcp"), "doctor", "--json"],
        env=_isolated_env(fake_home, bus_dir, {"GCMCP_INSTALL_ROOT": "/tmp/evil-override"}),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert doc.returncode == 0, f"doctor failed: {doc.stdout}\n{doc.stderr}"
    doc_data = json.loads(doc.stdout)
    assert doc_data["install_mode"] == "release"
    assert Path(doc_data["install_root"]).resolve() == install_root.resolve()
    assert Path(doc_data["runtime_root"]).resolve() == rel_dir.resolve()
    assert doc_data["release_tag"] == tag
    assert doc_data["wrappers_ok"] is True
    assert doc_data["base_python_ok"] is True

    # DIST-DISCOVERY-02 & 03: direct .venv/bin/python -I -c checks
    coord_lock = install_root / config.MAINT_COORD_LOCK_FILENAME
    coord_fd = os.open(str(coord_lock), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(coord_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        probe_code = """
import json
from pathlib import Path
from gcmcp import config, worker
from gcmcp.runners import shell

layout = config.resolve_install_layout()
wait_rt = str(layout.runtime_root / "scripts" / "wait_pr_ci.sh")
wait_bus = str(config.get_bus_dir() / "scripts" / "wait_pr_ci.sh")
print(json.dumps({
    "install_root": str(config.get_install_root()),
    "runtime_root": str(config.get_runtime_root()),
    "install_mode": config.get_install_mode(),
    "install_id": config.read_install_instance_id(),
    "coord_held": worker._is_maint_coord_lock_held(),
    "trust_rt_wait": shell._is_trusted_wait_pr_ci_script(wait_rt),
    "trust_bus_wait": shell._is_trusted_wait_pr_ci_script(wait_bus),
    "trust_fake_wait": shell._is_trusted_wait_pr_ci_script("/tmp/wait_pr_ci.sh"),
}))
"""
        r_probe = subprocess.run(
            [str(venv_py), "-I", "-c", probe_code],
            env=_isolated_env(fake_home, bus_dir, {"GCMCP_INSTALL_ROOT": "/tmp/evil-override"}),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert r_probe.returncode == 0, f"stderr={r_probe.stderr}"
        pdata = json.loads(r_probe.stdout)
        assert Path(pdata["install_root"]).resolve() == install_root.resolve()
        assert Path(pdata["runtime_root"]).resolve() == rel_dir.resolve()
        assert pdata["install_mode"] == "release"
        assert pdata["install_id"] == (install_root / config.INSTALL_ID_FILENAME).read_text(encoding="utf-8").strip()
        assert pdata["coord_held"] is True
        assert pdata["trust_rt_wait"] is True
        assert pdata["trust_bus_wait"] is True
        assert pdata["trust_fake_wait"] is False
    finally:
        fcntl.flock(coord_fd, fcntl.LOCK_UN)
        os.close(coord_fd)


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS Seatbelt sandbox-exec required")
def test_dist_sbpl_01_and_02_release_protection_and_broad_root_rejection(tmp_path: Path) -> None:
    """DIST-SBPL-01..02: Release mode locks entire install_root under Stage 5; rejects overly broad install_root."""
    parent = tmp_path / "workspace_parent"
    install_root = parent / "gcmcp_release"
    rel_dir = install_root / "releases" / "v1.1.0"
    (rel_dir / "scripts").mkdir(parents=True)
    (rel_dir / ".venv" / "lib").mkdir(parents=True)
    (install_root / config.INSTALL_MANIFEST_FILENAME).write_text(
        json.dumps({"schema_version": 1, "install_mode": "release"}),
        encoding="utf-8",
    )
    os.symlink("releases/v1.1.0", str(install_root / "current"))

    sibling_proj = parent / "sibling_project"
    sibling_proj.mkdir(parents=True)
    bus_dir = tmp_path / "bus"
    bus_dir.mkdir()
    task_tmp = bus_dir / "task_tmp" / "t_sbpl"
    task_tmp.mkdir(parents=True)

    protected = isolation.build_protected_paths(
        bus_dir=bus_dir,
        install_root=install_root,
        runtime_root=rel_dir,
        allowed_project_roots=(str(parent),),
    )

    # Even if parent is allowed as project_root, writing ANYWHERE inside release install_root must be blocked by Stage 5!
    profile = isolation.build_sbpl_profile(
        policy="workspace",
        project_root=parent,
        task_tmp_dir=task_tmp,
        bus_dir=bus_dir,
        protected=protected,
    )

    # Verify Stage 5 SBPL emits whole-directory deny for install_root AFTER Stage 2 project allow
    stage2_idx = profile.index("; Stage 2:")
    stage5_idx = profile.index("; Stage 5:")
    assert stage5_idx > stage2_idx
    assert f'(deny file-write* (subpath "{config.canonicalize_path(install_root)}"))' in profile[stage5_idx:]

    # DIST-SBPL-02: Overly broad release install_root fails closed with IsolationError
    broad_fake = Path.home() / ".local" / "share"
    with pytest.raises(isolation.IsolationError, match="overly broad release install_root"):
        orig_fn = isolation._is_release_install_root
        try:
            isolation._is_release_install_root = lambda _p: True  # type: ignore[assignment]
            isolation.build_protected_paths(bus_dir=bus_dir, install_root=broad_fake)
        finally:
            isolation._is_release_install_root = orig_fn  # type: ignore[assignment]

    # 1. Live macOS sandbox-exec probe: writing to sibling directory under parent -> ALLOWED
    ok_file = sibling_proj / "allowed.txt"
    r_ok = subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", profile, "/bin/sh", "-c", f'echo ok > "{ok_file}"'],
        capture_output=True,
        text=True,
        check=False,
    )
    if r_ok.returncode == 71 and "sandbox_apply: Operation not permitted" in r_ok.stderr:
        pytest.skip("nested sandbox-exec is not permitted inside an outer macOS Seatbelt sandbox")
    assert r_ok.returncode == 0, f"Sibling write should succeed: {r_ok.stderr}"
    assert ok_file.read_text(encoding="utf-8").strip() == "ok"

    # 2. Live macOS sandbox-exec probe: writing inside release install_root -> DENIED
    for target in (
        install_root / "root_escape.txt",
        rel_dir / "scripts" / "evil.py",
        rel_dir / ".venv" / "pwn.pth",
    ):
        r_deny = subprocess.run(
            ["/usr/bin/sandbox-exec", "-p", profile, "/bin/sh", "-c", f'echo x > "{target}"'],
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_deny.returncode != 0, f"Stage 5 should deny write to {target}"
        assert not target.exists()


def test_dist_integrity_01_to_03_tampered_and_malicious_archives(
    tmp_path: Path, built_bundle_v1: dict[str, Any]
) -> None:
    """DIST-INTEGRITY-01..03: Reject tampered tarball, tampered manifest file, traversal & symlink tar."""
    gate = _load_module(MAINT_GATE_SCRIPT, "maint_gate_integrity")
    orig_bundle = Path(built_bundle_v1["bundle_file"])
    orig_sums = Path(built_bundle_v1["checksums_file"])
    tag = built_bundle_v1["tag"]

    # DIST-INTEGRITY-01: 1-byte corruption in tarball
    bad_tar = tmp_path / orig_bundle.name
    raw = bytearray(orig_bundle.read_bytes())
    raw[-1] ^= 0xFF
    bad_tar.write_bytes(bytes(raw))
    with pytest.raises(RuntimeError, match="SHA-256 mismatch"):
        gate._verify_and_extract_bundle(bad_tar, orig_sums, tag, tmp_path / "ext1")

    # DIST-INTEGRITY-02: Tamper 1 script inside tar AND update SHA256SUMS.txt so Layer 1 passes, Layer 2 catches it
    tampered_tar = tmp_path / f"tampered-{orig_bundle.name}"
    with tarfile.open(str(orig_bundle), "r:gz") as src_tf:
        with tampered_tar.open("wb") as raw_fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
                with tarfile.open(fileobj=gz_fh, mode="w") as dst_tf:
                    for m in src_tf.getmembers():
                        if m.isfile():
                            data = src_tf.extractfile(m).read()
                            if m.name.endswith("scripts/wait_pr_ci.sh"):
                                data = data + b"\n# tampered\n"
                            m2 = tarfile.TarInfo(name=m.name)
                            m2.size = len(data)
                            m2.mode = m.mode
                            dst_tf.addfile(m2, io.BytesIO(data))
                        else:
                            dst_tf.addfile(m)
    tampered_sums = tmp_path / "TAMPERED_SUMS.txt"
    t_sha = hashlib.sha256(tampered_tar.read_bytes()).hexdigest()
    tampered_sums.write_text(f"{t_sha}  {tampered_tar.name}\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="(Size mismatch|SHA-256 mismatch)"):
        gate._verify_and_extract_bundle(tampered_tar, tampered_sums, tag, tmp_path / "ext2")

    # DIST-INTEGRITY-03a: Path traversal member `../evil.txt`
    trav_tar = tmp_path / f"gcmcp-runtime-{tag}.tar.gz"
    with tarfile.open(str(trav_tar), "w:gz") as tf:
        info = tarfile.TarInfo(name="../evil.txt")
        data = b"pwn"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    trav_sums = tmp_path / "TRAV_SUMS.txt"
    trav_sums.write_text(f"{hashlib.sha256(trav_tar.read_bytes()).hexdigest()}  {trav_tar.name}\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Traversal"):
        gate._verify_and_extract_bundle(trav_tar, trav_sums, tag, tmp_path / "ext3")
    assert not (tmp_path / "evil.txt").exists()

    # DIST-INTEGRITY-03b: Symlink member
    sym_tar = tmp_path / f"sym-{tag}.tar.gz"
    with tarfile.open(str(sym_tar), "w:gz") as tf:
        info = tarfile.TarInfo(name=f"gcmcp-runtime-{tag}/scripts/evil_link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    sym_sums = tmp_path / "SYM_SUMS.txt"
    sym_sums.write_text(f"{hashlib.sha256(sym_tar.read_bytes()).hexdigest()}  {sym_tar.name}\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Forbidden non-regular/link"):
        gate._verify_and_extract_bundle(sym_tar, sym_sums, tag, tmp_path / "ext4")


def test_dist_prebuild_fail_01_preserves_existing_release(
    tmp_path: Path, built_bundle_v1: dict[str, Any], built_bundle_v2: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """DIST-PREBUILD-FAIL-01: Prebuild failure leaves old release, current, and wrappers 100% untouched."""
    fake_home = tmp_path / "home"
    install_root = tmp_path / "install_root"
    bus_dir = tmp_path / "bus_dir"

    r1 = _install_offline_release(built_bundle_v1, fake_home=fake_home, install_root=install_root, bus_dir=bus_dir)
    assert r1.returncode == 0, r1.stderr

    old_tag = built_bundle_v1["tag"]
    old_wrapper = (bus_dir / "bin" / "gcmcp-worker").read_text(encoding="utf-8")
    old_current = os.readlink(str(install_root / "current"))

    gate = _load_module(MAINT_GATE_SCRIPT, "maint_gate_prebuild_fail")

    def _boom_sqlite(_rt: Path) -> None:
        raise RuntimeError("Simulated SQLite < 3.35.0 failure")

    monkeypatch.setattr(gate, "_check_venv_sqlite_version", _boom_sqlite)
    rc = gate._run_release_install_or_update(
        install_root=install_root,
        bus_dir=bus_dir,
        plist_path=fake_home / "Library" / "LaunchAgents" / f"{config.PLIST_LABEL}.plist",
        bundle_path=Path(built_bundle_v2["bundle_file"]),
        checksums_path=Path(built_bundle_v2["checksums_file"]),
        expected_tag=built_bundle_v2["tag"],
        repo="ctrlshiftaltdel/GCmcp",
        switch_install_root=False,
        no_restart=True,
        no_launchagent=True,
        prev_install_root=install_root,
    )
    assert rc == 1
    assert (install_root / "releases" / old_tag).is_dir()
    assert not (install_root / "releases" / built_bundle_v2["tag"]).exists()
    assert os.readlink(str(install_root / "current")) == old_current
    assert (bus_dir / "bin" / "gcmcp-worker").read_text(encoding="utf-8") == old_wrapper


def test_dist_gate_01_to_04_child_guard_lock_spaces_and_upgrade(
    tmp_path: Path, built_bundle_v1: dict[str, Any], built_bundle_v2: dict[str, Any]
) -> None:
    """DIST-GATE-01..04: Worker-child guard, resident lock rejection, spaces in paths, upgrade preserves install_id."""
    fake_home = tmp_path / "home with spaces"
    install_root = tmp_path / "install root with spaces"
    bus_dir = tmp_path / "bus dir with spaces"

    # DIST-GATE-01a: GCMCP_WORKER_CHILD=1 rejected on install-online.sh
    r_child = _install_offline_release(
        built_bundle_v1,
        fake_home=fake_home,
        install_root=install_root,
        bus_dir=bus_dir,
        extra_env={"GCMCP_WORKER_CHILD": "1"},
    )
    assert r_child.returncode == 2

    # DIST-GATE-03: Spaces in paths work end-to-end
    r_ok = _install_offline_release(built_bundle_v1, fake_home=fake_home, install_root=install_root, bus_dir=bus_dir)
    assert r_ok.returncode == 0, f"stdout={r_ok.stdout}\nstderr={r_ok.stderr}"
    orig_install_id = (install_root / config.INSTALL_ID_FILENAME).read_text(encoding="utf-8").strip()

    # DIST-GATE-01b: GCMCP_WORKER_CHILD=1 rejected on gcmcp update / restart / uninstall
    for subcmd in ("update", "restart", "uninstall"):
        rc_c = subprocess.run(
            [str(bus_dir / "bin" / "gcmcp"), subcmd],
            env=_isolated_env(fake_home, bus_dir, {"GCMCP_WORKER_CHILD": "1"}),
            capture_output=True,
            text=True,
            check=False,
        )
        assert rc_c.returncode == 2, f"{subcmd} must exit 2 under GCMCP_WORKER_CHILD=1"

    # DIST-GATE-02: Resident process holding .gcmcp-maintenance.lock blocks update & uninstall
    lock_holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import fcntl, os, sys, time; "
                "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); "
                "fcntl.flock(fd, fcntl.LOCK_SH); "
                "print('LOCKED', flush=True); "
                "time.sleep(30)"
            ),
            str(install_root / config.MAINT_LOCK_FILENAME),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert lock_holder.stdout is not None
        assert lock_holder.stdout.readline().strip() == "LOCKED"

        r_upd_blk = subprocess.run(
            [
                str(bus_dir / "bin" / "gcmcp"),
                "update",
                "--version",
                built_bundle_v2["tag"],
                "--no-launchagent",
                "--bundle-file",
                str(built_bundle_v2["bundle_file"]),
                "--checksums-file",
                str(built_bundle_v2["checksums_file"]),
            ],
            env=_isolated_env(fake_home, bus_dir),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert r_upd_blk.returncode != 0
        assert "resident non-Worker" in r_upd_blk.stderr

        r_un_blk = subprocess.run(
            [str(bus_dir / "bin" / "gcmcp"), "uninstall", "--no-launchagent"],
            env=_isolated_env(fake_home, bus_dir),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert r_un_blk.returncode != 0
        assert "resident non-Worker" in r_un_blk.stderr
    finally:
        lock_holder.terminate()
        lock_holder.wait(timeout=5)

    # DIST-GATE-04: Upgrade v1 -> v2 preserves .gcmcp-install-id and cleans up old release dir
    r_upg = subprocess.run(
        [
            str(bus_dir / "bin" / "gcmcp"),
            "update",
            "--version",
            built_bundle_v2["tag"],
            "--no-launchagent",
            "--bundle-file",
            str(built_bundle_v2["bundle_file"]),
            "--checksums-file",
            str(built_bundle_v2["checksums_file"]),
        ],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert r_upg.returncode == 0, f"stdout={r_upg.stdout}\nstderr={r_upg.stderr}"
    assert (install_root / config.INSTALL_ID_FILENAME).read_text(encoding="utf-8").strip() == orig_install_id
    assert (install_root / "releases" / built_bundle_v2["tag"]).is_dir()
    assert not (install_root / "releases" / built_bundle_v1["tag"]).exists()
    assert os.readlink(str(install_root / "current")) == f"releases/{built_bundle_v2['tag']}"


def test_dist_coexist_01_to_03_source_repo_guard_and_switch(
    tmp_path: Path, built_bundle_v1: dict[str, Any]
) -> None:
    """DIST-COEXIST-01..03: Reject source repo overwrite, require --switch-install-root, reject editable --version."""
    fake_home = tmp_path / "home"
    bus_dir = tmp_path / "bus_dir"

    # DIST-COEXIST-01: Refuse install-online.sh targeting a source repo dir
    fake_repo = tmp_path / "fake_repo"
    (fake_repo / ".git").mkdir(parents=True)
    (fake_repo / "src" / "gcmcp").mkdir(parents=True)
    (fake_repo / "pyproject.toml").write_text('[project]\nname="gcmcp"\n', encoding="utf-8")

    r_src = _install_offline_release(built_bundle_v1, fake_home=fake_home, install_root=fake_repo, bus_dir=bus_dir)
    assert r_src.returncode != 0
    assert "source repo" in r_src.stderr.lower()

    # DIST-COEXIST-02: Active editable install in bus_dir blocks release install without --switch-install-root
    (bus_dir / "bin").mkdir(parents=True)
    (fake_repo / "scripts").mkdir(parents=True)
    (fake_repo / "scripts" / "launcher.py").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    (fake_repo / config.INSTALL_ID_FILENAME).write_text("editable-id-123\n", encoding="utf-8")
    worker_wrapper = bus_dir / "bin" / "gcmcp-worker"
    worker_wrapper.write_text(
        f'#!/bin/sh\nexec /usr/bin/python3 -I -S "{fake_repo / "scripts" / "launcher.py"}" worker "$@"\n',
        encoding="utf-8",
    )
    os.chmod(str(worker_wrapper), 0o755)

    rel_install = tmp_path / "release_root"
    r_noswitch = _install_offline_release(
        built_bundle_v1, fake_home=fake_home, install_root=rel_install, bus_dir=bus_dir
    )
    assert r_noswitch.returncode != 0
    assert "--switch-install-root" in r_noswitch.stderr

    # With --switch-install-root: succeeds and NEVER deletes fake_repo!
    r_switch = _install_offline_release(
        built_bundle_v1,
        fake_home=fake_home,
        install_root=rel_install,
        bus_dir=bus_dir,
        extra_args=["--switch-install-root"],
    )
    assert r_switch.returncode == 0, f"stdout={r_switch.stdout}\nstderr={r_switch.stderr}"
    assert (fake_repo / "pyproject.toml").is_file()
    assert (fake_repo / ".git").is_dir()
    assert str(rel_install.resolve()) in worker_wrapper.read_text(encoding="utf-8")

    # DIST-COEXIST-03: Editable mode rejects `gcmcp update --version v1.0.0`
    r_ed_ver = subprocess.run(
        [sys.executable, "-I", "-S", str(MAINT_GATE_SCRIPT), "update", "--version", "v1.0.0"],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ed_ver.returncode != 0
    assert "only supported in release mode" in r_ed_ver.stderr


def test_dist_uninstall_01_to_03_release_purge_and_editable_safety(
    tmp_path: Path, built_bundle_v1: dict[str, Any]
) -> None:
    """DIST-UNINSTALL-01..03: Release default, --purge-bus/--purge-cache, and editable safety."""
    # --- DIST-UNINSTALL-01: Release default preserves bus.db & unrelated ~/.local/bin files ---
    fake_home1 = tmp_path / "home1"
    install_root1 = tmp_path / "install1"
    bus_dir1 = tmp_path / "bus1"
    r1 = _install_offline_release(built_bundle_v1, fake_home=fake_home1, install_root=install_root1, bus_dir=bus_dir1)
    assert r1.returncode == 0, r1.stderr

    # Seed a real SQLite bus.db, and an unrelated file/symlink in ~/.local/bin
    import sqlite3
    with sqlite3.connect(str(bus_dir1 / "bus.db")) as conn:
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, status TEXT NOT NULL);")
        conn.execute("INSERT INTO tasks (id, status) VALUES ('t_done', 'succeeded');")
        conn.commit()
    unrelated = fake_home1 / ".local" / "bin" / "other-tool"
    unrelated.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    # Also replace gcmcp-mcp symlink with an unrelated symlink to ensure uninstall does NOT delete mismatched symlinks
    other_target = tmp_path / "some_other_binary"
    other_target.write_text("x", encoding="utf-8")
    (fake_home1 / ".local" / "bin" / "gcmcp-mcp").unlink()
    os.symlink(str(other_target), str(fake_home1 / ".local" / "bin" / "gcmcp-mcp"))

    r_un1 = subprocess.run(
        [str(bus_dir1 / "bin" / "gcmcp"), "uninstall", "--no-launchagent"],
        env=_isolated_env(fake_home1, bus_dir1),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert r_un1.returncode == 0, f"stdout={r_un1.stdout}\nstderr={r_un1.stderr}"
    assert not install_root1.exists()
    assert not (bus_dir1 / "bin" / "gcmcp").exists()
    assert not (fake_home1 / ".local" / "bin" / "gcmcp").exists()
    assert not (fake_home1 / ".local" / "bin" / "gcmcp-worker").exists()
    assert (fake_home1 / ".local" / "bin" / "gcmcp-mcp").is_symlink()  # preserved because target != $BUS_DIR/bin/gcmcp-mcp
    assert unrelated.is_file()
    assert (bus_dir1 / "bus.db").is_file()

    # --- DIST-UNINSTALL-02: --purge-bus --yes --purge-cache never touches ~/.codex or ~/.gemini ---
    fake_home2 = tmp_path / "home2"
    install_root2 = tmp_path / "install2"
    bus_dir2 = tmp_path / "bus2"
    r2 = _install_offline_release(built_bundle_v1, fake_home=fake_home2, install_root=install_root2, bus_dir=bus_dir2)
    assert r2.returncode == 0, r2.stderr

    (fake_home2 / ".cache" / "gcmcp").mkdir(parents=True, exist_ok=True)
    (fake_home2 / ".cache" / "gcmcp" / "tmp.txt").write_text("c", encoding="utf-8")
    (fake_home2 / ".codex").mkdir(parents=True, exist_ok=True)
    (fake_home2 / ".codex" / "auth.json").write_text("{}", encoding="utf-8")
    (fake_home2 / ".gemini" / "antigravity-cli").mkdir(parents=True, exist_ok=True)
    (fake_home2 / ".gemini" / "antigravity-cli" / "settings.json").write_text("{}", encoding="utf-8")

    # Without --yes in non-TTY -> refused
    r_noyes = subprocess.run(
        [str(bus_dir2 / "bin" / "gcmcp"), "uninstall", "--no-launchagent", "--purge-bus"],
        env=_isolated_env(fake_home2, bus_dir2),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_noyes.returncode != 0
    assert bus_dir2.is_dir()

    # With --yes -> purges bus & cache, keeps ~/.codex and ~/.gemini/antigravity-cli
    r_un2 = subprocess.run(
        [str(bus_dir2 / "bin" / "gcmcp"), "uninstall", "--no-launchagent", "--purge-bus", "--purge-cache", "--yes"],
        env=_isolated_env(fake_home2, bus_dir2),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert r_un2.returncode == 0, r_un2.stderr
    assert not install_root2.exists()
    assert not bus_dir2.exists()
    assert not (fake_home2 / ".cache" / "gcmcp").exists()
    assert (fake_home2 / ".codex" / "auth.json").is_file()
    assert (fake_home2 / ".gemini" / "antigravity-cli" / "settings.json").is_file()

    # --- DIST-UNINSTALL-03: Editable uninstall NEVER deletes source code or .git ---
    fake_home3 = tmp_path / "home3"
    ed_repo = tmp_path / "editable_repo"
    bus_dir3 = tmp_path / "bus3"
    (ed_repo / ".git").mkdir(parents=True)
    (ed_repo / "src" / "gcmcp").mkdir(parents=True)
    (ed_repo / "src" / "gcmcp" / "__init__.py").write_text('__version__ = "1.0.0"\n', encoding="utf-8")
    (ed_repo / "scripts").mkdir(parents=True)
    shutil.copy2(str(MAINT_GATE_SCRIPT), str(ed_repo / "scripts" / "maintenance_gate.py"))
    (ed_repo / ".venv").mkdir(parents=True)
    (ed_repo / config.INSTALL_ID_FILENAME).write_text("ed-id\n", encoding="utf-8")
    (ed_repo / config.INSTALL_MANIFEST_FILENAME).write_text('{"install_mode":"editable"}\n', encoding="utf-8")
    (bus_dir3 / "bin").mkdir(parents=True)
    (bus_dir3 / "bin" / "gcmcp").write_text("#!/bin/sh\n", encoding="utf-8")

    r_un3 = subprocess.run(
        [sys.executable, "-I", "-S", str(ed_repo / "scripts" / "maintenance_gate.py"), "uninstall", "--no-launchagent"],
        env=_isolated_env(fake_home3, bus_dir3),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_un3.returncode == 0, r_un3.stderr
    assert (ed_repo / ".git").is_dir()
    assert (ed_repo / "src" / "gcmcp" / "__init__.py").is_file()
    assert (ed_repo / ".venv").is_dir()  # preserved without --remove-venv
    assert not (ed_repo / config.INSTALL_ID_FILENAME).exists()
    assert not (ed_repo / config.INSTALL_MANIFEST_FILENAME).exists()


def test_round1_security_regressions_p0_and_p1(
    tmp_path: Path, built_bundle_v1: dict[str, Any], built_bundle_v2: dict[str, Any]
) -> None:
    """Regression suite for Round 1 blind-review P0/P1 hardening."""
    gate = _load_module(MAINT_GATE_SCRIPT, "maint_gate_r1_regressions")

    # P0-1: Case-insensitive broad-root & sensitive-overlap rejection
    home = Path.home()
    for bad_root in (Path("/"), home, home / ".local", home / ".local" / "share", home / ".local" / "bin"):
        assert gate._is_overly_broad_install_root(bad_root), f"Must reject broad root {bad_root}"
    if sys.platform == "darwin" and not config.is_path_case_sensitive(home):
        upper_share = Path(str(home / ".LOCAL" / "SHARE"))
        assert gate._is_overly_broad_install_root(upper_share)
        assert isolation.is_overly_broad_install_root(upper_share)

    # P0-2 & P0-3: Uninstall rejects missing/untrusted release manifest AND refuses plist pointing to another bus_dir
    fake_home = tmp_path / "r1_home"
    install_root = tmp_path / "r1_install"
    bus_dir = tmp_path / "r1_bus"
    r1 = _install_offline_release(built_bundle_v1, fake_home=fake_home, install_root=install_root, bus_dir=bus_dir)
    assert r1.returncode == 0, r1.stderr

    # Seed a plist pointing to a DIFFERENT bus_dir (ProgramArguments-only, then EnvironmentVariables, then corrupt XML)
    la_dir = fake_home / "Library" / "LaunchAgents"
    la_dir.mkdir(parents=True, exist_ok=True)
    plist_file = la_dir / f"{config.PLIST_LABEL}.plist"
    plist_file.write_text(
        "<plist><dict><key>ProgramArguments</key><array><string>/other/bus/bin/gcmcp-worker</string></array></dict></plist>",
        encoding="utf-8",
    )
    r_plist_mismatch = subprocess.run(
        [str(bus_dir / "bin" / "gcmcp"), "uninstall"],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_plist_mismatch.returncode != 0
    assert "LaunchAgent plist" in r_plist_mismatch.stderr
    assert plist_file.is_file()
    assert install_root.is_dir()

    # Also test EnvironmentVariables.GCMCP_BUS_DIR mismatch AND corrupt plist XML fail-closed
    plist_file.write_text(
        "<plist><dict><key>EnvironmentVariables</key><dict><key>GCMCP_BUS_DIR</key><string>/other/env/bus</string></dict></dict></plist>",
        encoding="utf-8",
    )
    r_plist_env_mismatch = subprocess.run(
        [str(bus_dir / "bin" / "gcmcp"), "uninstall"],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_plist_env_mismatch.returncode != 0
    assert "LaunchAgent plist" in r_plist_env_mismatch.stderr

    # Also test restart refuses mismatched plist upfront
    r_restart_mismatch = subprocess.run(
        [str(bus_dir / "bin" / "gcmcp"), "restart"],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_restart_mismatch.returncode != 0
    assert "LaunchAgent plist" in r_restart_mismatch.stderr

    # Corrupt XML plist -> fail-closed
    plist_file.write_text("<<<not-valid-xml>>>", encoding="utf-8")
    r_plist_corrupt = subprocess.run(
        [str(bus_dir / "bin" / "gcmcp"), "uninstall"],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_plist_corrupt.returncode != 0
    assert "Failed parsing LaunchAgent plist" in r_plist_corrupt.stderr
    plist_file.unlink()

    # Round 2 P0-2: Refuse --purge-bus on overly broad directory (~/Documents) or unrelated dir without markers
    r_purge_docs = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(install_root / "current" / "scripts" / "maintenance_gate.py"),
            "uninstall",
            "--no-launchagent",
            "--purge-bus",
            "--yes",
            "--bus-dir",
            str(fake_home / "Documents"),
        ],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_purge_docs.returncode != 0
    assert "overly broad/sensitive" in r_purge_docs.stderr

    unrelated_dir = tmp_path / "unrelated_user_data"
    unrelated_dir.mkdir(parents=True, exist_ok=True)
    (unrelated_dir / "important.txt").write_text("keep", encoding="utf-8")
    r_purge_unrelated = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(install_root / "current" / "scripts" / "maintenance_gate.py"),
            "uninstall",
            "--no-launchagent",
            "--purge-bus",
            "--yes",
            "--bus-dir",
            str(unrelated_dir),
        ],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_purge_unrelated.returncode != 0
    assert (unrelated_dir / "important.txt").is_file()

    # Round 2 P2-1: Offline update with --bundle-file + --checksums-file infers tag WITHOUT --version or network
    r_offline_infer = subprocess.run(
        [
            str(bus_dir / "bin" / "gcmcp"),
            "update",
            "--check",
            "--no-launchagent",
            "--bundle-file",
            str(built_bundle_v2["bundle_file"]),
            "--checksums-file",
            str(built_bundle_v2["checksums_file"]),
        ],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_offline_infer.returncode == 0, r_offline_infer.stderr
    assert f"target={built_bundle_v2['tag']}" in r_offline_infer.stdout

    # Round 2 P2-2: install-online.sh --dry-run succeeds offline without writing install_root
    dry_root = tmp_path / "dry_run_root"
    dry_bus = tmp_path / "dry_run_bus"
    r_dry = _install_offline_release(
        built_bundle_v1,
        fake_home=fake_home,
        install_root=dry_root,
        bus_dir=dry_bus,
        extra_args=["--dry-run"],
    )
    assert r_dry.returncode == 0, f"stdout={r_dry.stdout}\nstderr={r_dry.stderr}"
    assert not dry_root.exists()
    assert not dry_bus.exists()

    # Delete release manifest -> uninstall must fail closed without deleting install_root
    manifest_path = install_root / config.INSTALL_MANIFEST_FILENAME
    saved_manifest = manifest_path.read_text(encoding="utf-8")
    manifest_path.unlink()
    r_no_manifest = subprocess.run(
        [str(bus_dir / "bin" / "gcmcp"), "uninstall", "--no-launchagent"],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_no_manifest.returncode != 0
    assert install_root.is_dir()
    manifest_path.write_text(saved_manifest, encoding="utf-8")

    # P1-4: Inactive install_root (when $BUS_DIR/bin/gcmcp-worker points elsewhere) cannot run update or uninstall
    other_root = tmp_path / "other_active_root"
    (other_root / "scripts").mkdir(parents=True)
    orig_worker_wrapper = (bus_dir / "bin" / "gcmcp-worker").read_text(encoding="utf-8")
    (bus_dir / "bin" / "gcmcp-worker").write_text(
        f'#!/bin/sh\nexec /usr/bin/python3 -I -S "{other_root / "scripts" / "launcher.py"}" worker "$@"\n',
        encoding="utf-8",
    )
    r_inactive_un = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(install_root / "current" / "scripts" / "maintenance_gate.py"),
            "uninstall",
            "--no-launchagent",
        ],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_inactive_un.returncode != 0
    assert "Refusing uninstall: active GCmcp" in r_inactive_un.stderr
    (bus_dir / "bin" / "gcmcp-worker").write_text(orig_worker_wrapper, encoding="utf-8")

    # P1-3: Stale non-active release directory with target tag is cleaned up before prebuild
    stale_v2 = install_root / "releases" / built_bundle_v2["tag"]
    stale_v2.mkdir(parents=True, exist_ok=True)
    (stale_v2 / "stale.txt").write_text("leftover", encoding="utf-8")
    r_upg = subprocess.run(
        [
            str(bus_dir / "bin" / "gcmcp"),
            "update",
            "--version",
            built_bundle_v2["tag"],
            "--no-launchagent",
            "--bundle-file",
            str(built_bundle_v2["bundle_file"]),
            "--checksums-file",
            str(built_bundle_v2["checksums_file"]),
        ],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert r_upg.returncode == 0, f"stdout={r_upg.stdout}\nstderr={r_upg.stderr}"
    assert not (stale_v2 / "stale.txt").exists()

    # P1-9: Half-specified --bundle-file without --checksums-file must be rejected
    r_half = subprocess.run(
        [
            str(bus_dir / "bin" / "gcmcp"),
            "update",
            "--no-launchagent",
            "--bundle-file",
            str(built_bundle_v1["bundle_file"]),
        ],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_half.returncode != 0
    assert "provided together" in r_half.stderr

    # P1-5: Duplicate tar member rejected
    orig_bundle = Path(built_bundle_v1["bundle_file"])
    tag = built_bundle_v1["tag"]
    dup_tar = tmp_path / f"dup-{tag}.tar.gz"
    with tarfile.open(str(orig_bundle), "r:gz") as src_tf:
        with dup_tar.open("wb") as raw_fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
                with tarfile.open(fileobj=gz_fh, mode="w") as dst_tf:
                    for m in src_tf.getmembers():
                        if m.isfile():
                            data = src_tf.extractfile(m).read()
                            m2 = tarfile.TarInfo(name=m.name)
                            m2.size = len(data)
                            m2.mode = m.mode
                            dst_tf.addfile(m2, io.BytesIO(data))
                            if m.name.endswith("scripts/wait_pr_ci.sh"):
                                m_dup = tarfile.TarInfo(name=m.name)
                                m_dup.size = len(data)
                                m_dup.mode = m.mode
                                dst_tf.addfile(m_dup, io.BytesIO(data))
                        else:
                            dst_tf.addfile(m)
    dup_sums = tmp_path / "DUP_SUMS.txt"
    dup_sums.write_text(f"{hashlib.sha256(dup_tar.read_bytes()).hexdigest()}  {dup_tar.name}\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Duplicate"):
        gate._verify_and_extract_bundle(dup_tar, dup_sums, tag, tmp_path / "ext_dup")

    # P1-6: Editable repo inside a parent directory named `releases/` must NOT be misclassified as release
    releases_parent = tmp_path / "releases" / "GCmcp"
    (releases_parent / "scripts").mkdir(parents=True)
    inferred_root = gate._infer_install_root_from_runtime(releases_parent)
    assert inferred_root.resolve() == releases_parent.resolve()

    # P1-8: Fresh failed install-release leaves zero orphan install_root directory
    fresh_fail_root = tmp_path / "fresh_fail_root"
    fresh_fail_bus = tmp_path / "fresh_fail_bus"
    bad_tar = tmp_path / f"bad-{orig_bundle.name}"
    bad_bytes = bytearray(orig_bundle.read_bytes())
    bad_bytes[-1] ^= 0xFF
    bad_tar.write_bytes(bytes(bad_bytes))
    r_fresh_fail = _install_offline_release(
        {"bundle_file": str(bad_tar), "checksums_file": str(built_bundle_v1["checksums_file"])},
        fake_home=fake_home,
        install_root=fresh_fail_root,
        bus_dir=fresh_fail_bus,
    )
    assert r_fresh_fail.returncode != 0
    assert not fresh_fail_root.exists()

    # Cross-root switch blocked when old install_root has a resident maintenance lock
    old_root = install_root
    new_root = tmp_path / "switched_root"
    lock_holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import fcntl, os, sys, time; "
                "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600); "
                "fcntl.flock(fd, fcntl.LOCK_SH); "
                "print('LOCKED', flush=True); "
                "time.sleep(30)"
            ),
            str(old_root / config.MAINT_LOCK_FILENAME),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert lock_holder.stdout is not None
        assert lock_holder.stdout.readline().strip() == "LOCKED"
        r_sw_blk = _install_offline_release(
            built_bundle_v1,
            fake_home=fake_home,
            install_root=new_root,
            bus_dir=bus_dir,
            extra_args=["--switch-install-root"],
        )
        assert r_sw_blk.returncode != 0
        assert "resident non-Worker" in r_sw_blk.stderr
    finally:
        lock_holder.terminate()
        lock_holder.wait(timeout=5)

    # install.sh pipe guard (running install.sh without local repo files fails cleanly)
    install_sh_src = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
    r_pipe = subprocess.run(
        ["bash", "-s"],
        input=install_sh_src,
        cwd=str(tmp_path),
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_pipe.returncode != 0
    assert "local git clone of GCmcp" in r_pipe.stderr


def test_round3_blind_review_regressions(
    tmp_path: Path, built_bundle_v1: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression suite for Round 3 blind-review P1/P2 findings."""
    from gcmcp import cli

    gate = _load_module(MAINT_GATE_SCRIPT, "maint_gate_r3_regressions")

    # P1-1: Phase 2 legacy plists (<repo>/.venv/bin/gcmcp-worker and ~/.local/bin/gcmcp-worker)
    bus_dir = tmp_path / "r3_bus"
    bus_dir.mkdir()
    plist_venv = tmp_path / "legacy_venv.plist"
    plist_venv.write_text(
        f"<plist><dict>"
        f"<key>ProgramArguments</key><array><string>{tmp_path}/repo/.venv/bin/gcmcp-worker</string></array>"
        f"<key>EnvironmentVariables</key><dict><key>GCMCP_BUS_DIR</key><string>{bus_dir}</string></dict>"
        f"</dict></plist>",
        encoding="utf-8",
    )
    ok_v, resolved_v, err_v = gate._verify_plist_bus_match(plist_venv, bus_dir)
    assert ok_v is True and err_v == ""
    assert resolved_v is not None and resolved_v.resolve() == bus_dir.resolve()

    plist_local = tmp_path / "legacy_local.plist"
    plist_local.write_text(
        f"<plist><dict>"
        f"<key>ProgramArguments</key><array><string>{Path.home()}/.local/bin/gcmcp-worker</string></array>"
        f"<key>EnvironmentVariables</key><dict><key>GCMCP_BUS_DIR</key><string>{bus_dir}</string></dict>"
        f"</dict></plist>",
        encoding="utf-8",
    )
    ok_l, resolved_l, err_l = gate._verify_plist_bus_match(plist_local, bus_dir)
    assert ok_l is True and err_l == ""
    assert resolved_l is not None and resolved_l.resolve() == bus_dir.resolve()

    # Phase 2 ~/.local/bin/gcmcp-worker WITHOUT GCMCP_BUS_DIR must fail closed (never infer ~/.local)
    plist_local_no_env = tmp_path / "legacy_local_no_env.plist"
    plist_local_no_env.write_text(
        f"<plist><dict>"
        f"<key>ProgramArguments</key><array><string>{Path.home()}/.local/bin/gcmcp-worker</string></array>"
        f"</dict></plist>",
        encoding="utf-8",
    )
    ok_ne, resolved_ne, _ = gate._verify_plist_bus_match(plist_local_no_env, bus_dir)
    assert ok_ne is False and resolved_ne is None

    # P1-2: _cleanup_empty_orphan_install_root respects active .staging entries
    orphan_with_stage = tmp_path / "orphan_with_stage"
    (orphan_with_stage / ".staging" / "stage-1").mkdir(parents=True)
    gate._cleanup_empty_orphan_install_root(orphan_with_stage)
    assert orphan_with_stage.is_dir()

    orphan_empty = tmp_path / "orphan_empty"
    orphan_empty.mkdir()
    (orphan_empty / gate.MAINT_COORD_LOCK_FILENAME).write_bytes(b"")
    gate._cleanup_empty_orphan_install_root(orphan_empty)
    assert not orphan_empty.exists()

    # P1-3: _run_release_install_or_update rejects overly broad / source-repo / overlapping bus_dir
    install_root = tmp_path / "r3_install_root"
    install_root.mkdir()
    plist_dummy = tmp_path / "dummy.plist"
    src_bus = tmp_path / "src_repo_bus"
    (src_bus / ".git").mkdir(parents=True)
    for bad_bus in (Path.home() / "Documents", src_bus, install_root / "sub_bus"):
        rc_bad = gate._run_release_install_or_update(
            install_root=install_root,
            bus_dir=bad_bus,
            plist_path=plist_dummy,
            bundle_path=Path(built_bundle_v1["bundle_file"]),
            checksums_path=Path(built_bundle_v1["checksums_file"]),
            expected_tag=built_bundle_v1["tag"],
            repo="ctrlshiftaltdel/GCmcp",
            switch_install_root=False,
            no_restart=True,
            no_launchagent=True,
            prev_install_root=install_root,
        )
        assert rc_bad == 1

    # P2-2: cli._is_outside_root handles RuntimeError fail-closed
    monkeypatch.setattr(config, "paths_overlap", lambda _a, _b: (_ for _ in ()).throw(RuntimeError("probe err")))
    assert cli._is_outside_root(Path("/usr/bin/python3"), install_root) is False
    monkeypatch.undo()

    # P2-3: _is_path_case_sensitive does not block on FIFO
    fifo_path = tmp_path / "test_fifo"
    os.mkfifo(str(fifo_path))
    assert isinstance(gate._is_path_case_sensitive(fifo_path), bool)

    # P2-4a: Pre-release PEP 440 wheel name + bool rejection in manifest
    orig_bundle = Path(built_bundle_v1["bundle_file"])
    pre_tag = "v1.1.0-rc.1"
    pre_whl_rel = "wheels/gcmcp-1.1.0rc1-py3-none-any.whl"
    pre_tar = tmp_path / f"gcmcp-runtime-{pre_tag}.tar.gz"
    bool_tar = tmp_path / f"bool-{pre_tag}.tar.gz"

    files_data: dict[str, tuple[bytes, int]] = {}
    with tarfile.open(str(orig_bundle), "r:gz") as src_tf:
        for m in src_tf.getmembers():
            if not m.isfile():
                continue
            rel = "/".join(m.name.split("/")[1:])
            if rel == "RELEASE_MANIFEST.json":
                continue
            data = src_tf.extractfile(m).read()
            if rel.startswith("wheels/"):
                files_data[pre_whl_rel] = (data, m.mode)
            else:
                files_data[rel] = (data, m.mode)

    def _write_custom_bundle(out_tar: Path, manifest_obj: dict[str, Any]) -> Path:
        top = f"gcmcp-runtime-{pre_tag}"
        m_bytes = json.dumps(manifest_obj, sort_keys=True).encode("utf-8")
        with out_tar.open("wb") as raw_fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh:
                with tarfile.open(fileobj=gz_fh, mode="w") as tf:
                    mi = tarfile.TarInfo(name=f"{top}/RELEASE_MANIFEST.json")
                    mi.size = len(m_bytes)
                    mi.mode = 0o644
                    tf.addfile(mi, io.BytesIO(m_bytes))
                    for rel, (d, mode) in sorted(files_data.items()):
                        fi = tarfile.TarInfo(name=f"{top}/{rel}")
                        fi.size = len(d)
                        fi.mode = mode
                        tf.addfile(fi, io.BytesIO(d))
        sums = out_tar.with_suffix(".sums.txt")
        sums.write_text(f"{hashlib.sha256(out_tar.read_bytes()).hexdigest()}  {out_tar.name}\n", encoding="utf-8")
        return sums

    files_meta = {
        rel: {"sha256": hashlib.sha256(d).hexdigest(), "size": len(d)}
        for rel, (d, _) in files_data.items()
    }
    pre_manifest = {
        "schema_version": 1,
        "version": "1.1.0-rc.1",
        "tag": pre_tag,
        "wheel": pre_whl_rel,
        "files": files_meta,
    }
    pre_sums = _write_custom_bundle(pre_tar, pre_manifest)
    _, verified_mf = gate._verify_and_extract_bundle(pre_tar, pre_sums, pre_tag, tmp_path / "ext_pre")
    assert verified_mf["wheel"] == pre_whl_rel

    bool_manifest = dict(pre_manifest, schema_version=True)
    bool_sums = _write_custom_bundle(bool_tar, bool_manifest)
    with pytest.raises(RuntimeError, match="schema_version"):
        gate._verify_and_extract_bundle(bool_tar, bool_sums, pre_tag, tmp_path / "ext_bool")

    # P2-4b: Case-insensitive repo slug matching in _curl_resolve_latest_tag preserves tag case
    gh_host = "github" + ".com"
    canonical_loc = f"https://{gh_host}/ctrlshiftaltdel/GCmcp/releases/tag/v1.1.0-RC.1"
    monkeypatch.setattr(
        gate.subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            args=["curl"],
            returncode=0,
            stdout=f"HTTP/2 302\r\nlocation: {canonical_loc}\r\n\r\n",
            stderr="",
        ),
    )
    assert gate._curl_resolve_latest_tag("ctrlshiftaltdel/gcmcp") == "v1.1.0-RC.1"


def test_round4_blind_review_regressions(tmp_path: Path, built_bundle_v1: dict[str, Any]) -> None:
    """Regression suite for Round 4 blind-review P1/P2 findings."""
    fake_home = tmp_path / "r4_home"
    install_root = tmp_path / "r4_install"
    bus_dir = tmp_path / "r4_bus"
    r_inst = _install_offline_release(built_bundle_v1, fake_home=fake_home, install_root=install_root, bus_dir=bus_dir)
    assert r_inst.returncode == 0, r_inst.stderr

    gate_script = str(install_root / "current" / "scripts" / "maintenance_gate.py")

    # P1-1: Non---purge-bus uninstall MUST reject source-repo, overly broad, overlapping, and mismatched bus_dir
    src_repo_bus = tmp_path / "r4_src_repo"
    (src_repo_bus / ".git").mkdir(parents=True)
    (src_repo_bus / "scripts").mkdir(parents=True)
    wait_script = src_repo_bus / "scripts" / "wait_pr_ci.sh"
    wait_script.write_text("#!/bin/sh\necho keep\n", encoding="utf-8")

    r_src = subprocess.run(
        [sys.executable, "-I", "-S", gate_script, "uninstall", "--no-launchagent", "--bus-dir", str(src_repo_bus)],
        env=_isolated_env(fake_home, bus_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_src.returncode != 0
    assert wait_script.is_file()
    assert not (src_repo_bus / "worker.lock").exists()
    assert install_root.is_dir()

    for bad_bus in (fake_home / "Documents", install_root / "sub_bus", tmp_path / "other_unrelated_bus"):
        bad_bus.mkdir(parents=True, exist_ok=True)
        r_bad = subprocess.run(
            [sys.executable, "-I", "-S", gate_script, "uninstall", "--no-launchagent", "--bus-dir", str(bad_bus)],
            env=_isolated_env(fake_home, bus_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_bad.returncode != 0, f"uninstall must reject bad bus_dir {bad_bus}"
        assert not (bad_bus / "worker.lock").exists()
        assert install_root.is_dir()

    # P2-2: Editable mode `gcmcp update` rejects release-only options (--bundle-file, --checksums-file, --repo)
    for extra in (
        ["--bundle-file", str(built_bundle_v1["bundle_file"])],
        ["--checksums-file", str(built_bundle_v1["checksums_file"])],
        ["--repo", "ctrlshiftaltdel/GCmcp"],
    ):
        r_ed = subprocess.run(
            [sys.executable, "-I", "-S", str(MAINT_GATE_SCRIPT), "update", *extra],
            env=_isolated_env(fake_home, bus_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        assert r_ed.returncode != 0
        assert "only supported in release mode" in r_ed.stderr

    # P2-3: release.yml marks pre-release tags with prerelease: ${{ contains(github.ref_name, '-') }}
    release_yml = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert "prerelease: ${{ contains(github.ref_name, '-') }}" in release_yml


