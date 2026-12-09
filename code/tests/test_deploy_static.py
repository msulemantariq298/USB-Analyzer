"""Static validation of deployment assets (deploy/**, root launchers, .env.example).

Nothing here installs, registers or starts anything: PowerShell files are only *parsed* with the
PowerShell AST, shell scripts only checked with ``bash -n``, systemd/udev/env files are parsed as
text, and the stdlib deploy helper is exercised against throw-away databases in ``tmp_path``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
from pathlib import Path

import pytest

from usb_analyzer.core.config import Settings
from usb_analyzer.core.migrations import SCHEMA_VERSION

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY = REPO_ROOT / "deploy"
LINUX = DEPLOY / "linux"
WINDOWS = DEPLOY / "windows"
ENV_EXAMPLE = REPO_ROOT / "code" / ".env.example"
SETTINGS_ENV_KEYS = {f"USB_ANALYZER_{name.upper()}" for name in Settings.model_fields}
# Variables read via os.environ by product code rather than Settings fields (none remain:
# USB_ANALYZER_DISABLE_NOTIFICATIONS became Settings.disable_notifications).
PROCESS_ENV_ONLY: set[str] = set()
TEMPLATE_PLACEHOLDERS = {
    "@INSTALL_DIR@", "@DATA_DIR@", "@LOG_DIR@", "@CONFIG_DIR@",
    "@SERVICE_USER@", "@SERVICE_GROUP@", "@API_PORT@", "@POLICY_MODE@",
}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


# --------------------------------------------------------------------------- PowerShell
def _powershell() -> str | None:
    return shutil.which("powershell") or shutil.which("pwsh")


@pytest.mark.skipif(
    _powershell() is None,
    reason="PowerShell is not available on this host; AST parse not possible",
)
def test_all_powershell_files_parse_without_errors() -> None:
    exe = _powershell()
    assert exe is not None
    files = sorted([*WINDOWS.glob("*.ps1"), *WINDOWS.glob("*.psm1")])
    assert files, "no PowerShell deployment scripts found"
    script = (
        "$ErrorActionPreference='Stop'; $out=@(); "
        "foreach ($f in ($env:UA_PS_FILES -split '[|]')) { $t=$null; $e=$null; "
        "[void][System.Management.Automation.Language.Parser]::ParseFile($f,[ref]$t,[ref]$e); "
        "foreach ($x in $e) { $out += ('{0}:{1}: {2}' -f $f,$x.Extent.StartLineNumber,$x.Message) } }; "
        "ConvertTo-Json -InputObject @($out) -Compress"
    )
    result = subprocess.run(  # noqa: S603 - fixed local interpreter, parse only
        [exe, "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=120, check=False,
        env={**os.environ, "UA_PS_FILES": "|".join(str(f) for f in files)},
    )
    assert result.returncode == 0, result.stderr
    errors = json.loads(result.stdout.strip() or "[]")
    assert errors == [], "\n".join(errors)


# --------------------------------------------------------------------------- bash
def _bash() -> str | None:
    candidates: list[str] = []
    git = shutil.which("git")
    if git:
        git_root = Path(git).resolve().parent.parent
        candidates += [str(git_root / "bin" / "bash.exe"), str(git_root / "usr" / "bin" / "bash.exe")]
    found = shutil.which("bash")
    if found:
        candidates.append(found)
    for candidate in candidates:
        if not Path(candidate).is_file():
            continue
        try:
            probe = subprocess.run(  # noqa: S603
                [candidate, "-c", "echo ok"], capture_output=True, text=True, timeout=20, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if probe.returncode == 0 and probe.stdout.strip() == "ok":
            return candidate
    return None


@pytest.mark.skipif(
    _bash() is None,
    reason="No working bash (Git Bash / Linux bash) available for `bash -n`",
)
@pytest.mark.parametrize("script", sorted(LINUX.glob("*.sh")), ids=lambda p: p.name)
def test_shell_scripts_pass_bash_syntax_check(script: Path) -> None:
    bash = _bash()
    assert bash is not None
    # Index content is LF; normalise in case the Windows checkout converted to CRLF.
    result = subprocess.run(  # noqa: S603
        [bash, "-n", "-s"], input=_read(script), capture_output=True, text=True, timeout=30, check=False
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("script", sorted(LINUX.glob("*.sh")), ids=lambda p: p.name)
def test_shell_scripts_are_strict(script: Path) -> None:
    text = _read(script)
    assert text.startswith("#!/usr/bin/env bash\n")
    assert "set -euo pipefail" in text


@pytest.mark.parametrize("asset", sorted(p for p in LINUX.iterdir() if p.is_file()), ids=lambda p: p.name)
def test_linux_deploy_files_use_lf_line_endings(asset: Path) -> None:
    raw = asset.read_bytes()
    assert b"\r\n" not in raw and b"\r" not in raw, f"CR byte found in {asset.name}"


# --------------------------------------------------------------------------- env files
def _env_keys(text: str, *, include_commented: bool) -> dict[str, str]:
    pattern = r"^\s*#?\s*(USB_ANALYZER_[A-Z0-9_]+)=(.*)$" if include_commented else r"^(USB_ANALYZER_[A-Z0-9_]+)=(.*)$"
    return {m.group(1): m.group(2).strip() for m in re.finditer(pattern, text, re.MULTILINE)}


def test_env_example_keys_are_real_settings_fields() -> None:
    keys = _env_keys(_read(ENV_EXAMPLE), include_commented=True)
    unknown = sorted(set(keys) - SETTINGS_ENV_KEYS - PROCESS_ENV_ONLY)
    assert unknown == [], f"documented variables the runtime ignores: {unknown}"
    active = _env_keys(_read(ENV_EXAMPLE), include_commented=False)
    assert not (set(active) & PROCESS_ENV_ONLY), "process-env-only variables must not be active in a .env example"


def test_env_example_copied_verbatim_keeps_default_paths() -> None:
    """NEW-09: copying .env.example must not produce DATA_DIR/data/... paths."""
    defaults = Settings(_env_file=None)
    from_example = Settings(_env_file=str(ENV_EXAMPLE))
    for field in ("data_dir", "database_path", "quarantine_dir", "log_dir", "spool_dir", "auth_token_path",
                  "api_base_url", "api_port", "api_host", "policy_mode", "auth_enabled"):
        assert getattr(from_example, field) == getattr(defaults, field), field
    for field in ("quarantine_dir", "log_dir", "spool_dir"):
        assert "data" + os.sep + "data" not in str(getattr(from_example, field))


def test_env_example_active_values_match_defaults() -> None:
    # Compare with the declared field defaults (tests/conftest.py sets test-mode env overrides).
    for key, value in _env_keys(_read(ENV_EXAMPLE), include_commented=False).items():
        field = key.removeprefix("USB_ANALYZER_").lower()
        current = Settings.model_fields[field].default
        if isinstance(current, bool):
            assert value.lower() == str(current).lower(), key
        elif isinstance(current, (int, float)):
            assert float(value) == float(current), key
        else:
            assert value == str(current), key


def test_linux_env_template_is_single_source_of_truth() -> None:
    keys = _env_keys(_read(LINUX / "usb-analyzer.env.in"), include_commented=False)
    assert set(keys) <= SETTINGS_ENV_KEYS
    assert "USB_ANALYZER_API_BASE_URL" not in keys, "derived from host/port; pinning it causes port drift"
    assert keys["USB_ANALYZER_API_PORT"] == "@API_PORT@"
    assert keys["USB_ANALYZER_SERVICE_MANAGED"] == "true"
    for key in ("DATA_DIR", "LOG_DIR", "DATABASE_PATH", "QUARANTINE_DIR", "SPOOL_DIR", "AUTH_TOKEN_PATH"):
        assert "@" in keys[f"USB_ANALYZER_{key}"], key


# --------------------------------------------------------------------------- systemd
def _parse_unit(text: str) -> dict[str, list[tuple[str, str]]]:
    sections: dict[str, list[tuple[str, str]]] = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        header = re.fullmatch(r"\[([A-Za-z]+)\]", line)
        if header:
            current = header.group(1)
            sections.setdefault(current, [])
            continue
        assert current is not None, f"key outside a section: {line}"
        key, sep, value = line.partition("=")
        assert sep and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", key), f"malformed unit line: {line}"
        sections[current].append((key, value))
    return sections


UNIT_TEMPLATES = sorted(LINUX.glob("*.service.in"))


def test_no_unrendered_static_units_remain() -> None:
    assert [p.name for p in UNIT_TEMPLATES] == ["usb-analyzer-api.service.in", "usb-analyzer-monitor.service.in"]
    assert not list(LINUX.glob("*.service")), "static units with hardcoded paths must not ship"


@pytest.mark.parametrize("template", UNIT_TEMPLATES, ids=lambda p: p.name)
def test_systemd_templates_structure_and_hardening(template: Path) -> None:
    text = _read(template)
    sections = _parse_unit(text)
    assert set(sections) == {"Unit", "Service", "Install"}
    service = dict(sections["Service"])
    for required in ("User", "Group", "ExecStart", "WorkingDirectory", "EnvironmentFile", "Restart"):
        assert required in service, required
    assert service["EnvironmentFile"] == "@CONFIG_DIR@/usb-analyzer.env"
    assert service["ExecStart"].startswith("@INSTALL_DIR@/current/venv/bin/python -m ")
    assert service["NoNewPrivileges"] == "yes"
    assert service["ProtectSystem"] == "strict"
    assert service["ProtectHome"] == "read-only"
    assert service["CapabilityBoundingSet"] == ""
    assert "ProtectKernelTunables" not in service, "would make /sys read-only and break sysfs authorization"
    assert "AF_NETLINK" in service["RestrictAddressFamilies"].split()
    rw = service["ReadWritePaths"].split()
    assert rw[:2] == ["@DATA_DIR@", "@LOG_DIR@"]
    assert not any(p.lstrip("-").startswith("/sys") for p in rw), "no blanket writable /sys"
    if "monitor" in template.name:
        assert not any("media" in p or p.lstrip("-") == "/mnt" for p in rw), "scanner needs read-only media"
        assert "input" in service["SupplementaryGroups"].split()
    assert dict(sections["Install"])["WantedBy"] == "multi-user.target"
    # Template variables, never hardcoded install/data/log paths or ports.
    for literal in ("/opt/usb-analyzer", "/var/lib/usb-analyzer", "/var/log/usb-analyzer", "/etc/usb-analyzer", "8000"):
        assert literal not in text, literal
    assert set(re.findall(r"@[A-Z_]+@", text)) <= TEMPLATE_PLACEHOLDERS


def test_installer_renders_every_template_placeholder() -> None:
    install = _read(LINUX / "install.sh")
    rendered = set(re.findall(r"s\|(@[A-Z_]+@)\|", install))
    used: set[str] = set()
    for template in [*UNIT_TEMPLATES, LINUX / "usb-analyzer.env.in"]:
        used |= set(re.findall(r"@[A-Z_]+@", _read(template)))
    assert used <= rendered, sorted(used - rendered)
    assert "--prefix" in install and "udevadm settle" in install and "udevadm trigger" in install
    assert "switch_current" in install and "rollback" in install


def test_schema_version_guards_match_current_schema() -> None:
    assert SCHEMA_VERSION >= 4
    psm1 = _read(WINDOWS / "UsbAnalyzerDeploy.psm1")
    install = _read(LINUX / "install.sh")
    assert "version < 4" in psm1 and "version < 3" not in psm1
    assert "version < 4" in install and "version < 3" not in install


def test_linux_installer_safe_env_parsing_and_atomic_rollback_order() -> None:
    install = _read(LINUX / "install.sh")
    assert "grep -v '^#'" not in install and "xargs" not in install
    assert "subprocess.call" in install
    assert 'grep -q \'^USB_ANALYZER_SERVICE_MANAGED=\'' in install

    # Live backups and staged files must happen BEFORE live writes / switch_current.
    backup_env_idx = install.index('cp -a "${ENV_FILE}" "${LIVE_BACKUP}/usb-analyzer.env"')
    backup_conf_idx = install.index('cp -a "${INSTALL_CONF}" "${LIVE_BACKUP}/install.conf"')
    backup_api_idx = install.index('cp -a "${API_UNIT}" "${LIVE_BACKUP}/usb-analyzer-api.service"')
    backup_mon_idx = install.index('cp -a "${MON_UNIT}" "${LIVE_BACKUP}/usb-analyzer-monitor.service"')
    backup_udev_idx = install.index('cp -a "${UDEV_RULE}" "${LIVE_BACKUP}/99-usb-analyzer.rules"')
    staged_env_idx = install.index('STAGED_ENV="${STAGE_WORK}/usb-analyzer.env.staged"')
    commit_env_idx = install.index('mv -f "${STAGED_ENV}" "${ENV_FILE}"')
    commit_conf_idx = install.index('mv -f "${STAGED_CONF}" "${INSTALL_CONF}"')
    switch_idx = install.index('switch_current "${RELEASE}"')

    assert max(backup_env_idx, backup_conf_idx, backup_api_idx, backup_mon_idx, backup_udev_idx) < commit_env_idx
    assert staged_env_idx < commit_env_idx < switch_idx
    assert commit_conf_idx < switch_idx

    rollback_fn = install[install.index("rollback() {"):install.index('trap \'rollback')]
    for marker in (
        '${LIVE_BACKUP}/usb-analyzer.env',
        '${LIVE_BACKUP}/install.conf',
        '${LIVE_BACKUP}/usb-analyzer-api.service',
        '${LIVE_BACKUP}/usb-analyzer-monitor.service',
        '${LIVE_BACKUP}/99-usb-analyzer.rules',
        "systemctl daemon-reload",
        "udevadm control --reload-rules",
        'switch_current "${PREVIOUS}"',
        "restore-db",
    ):
        assert marker in rollback_fn, marker


def test_uninstall_validates_paths_before_rm_rf() -> None:
    text = _read(LINUX / "uninstall.sh")
    assert "safe_dir" in text
    for line in text.splitlines():
        if re.search(r"\brm -rf\b", line) and not line.lstrip().startswith("#"):
            assert "SAFE_INSTALL" in line or '"${t}"' in line, f"unvalidated rm -rf: {line.strip()}"


# --------------------------------------------------------------------------- udev
UDEV_TOKEN = re.compile(r'\s*([A-Z_]+(?:\{[^}]+\})?)\s*(==|!=|\+=|-=|:=|=)\s*"((?:[^"\\]|\\.)*)"\s*(?:,|$)')


def _udev_rules() -> list[list[tuple[str, str, str]]]:
    rules = []
    for raw in _read(LINUX / "99-usb-analyzer.rules").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pos, tokens = 0, []
        while pos < len(line):
            match = UDEV_TOKEN.match(line, pos)
            assert match, f"udev syntax error near: {line[pos:]!r}"
            tokens.append(match.groups())
            pos = match.end()
        rules.append(tokens)
    return rules


def test_udev_rules_syntax_and_semantics() -> None:
    rules = _udev_rules()
    assert len(rules) == 2
    valid_keys = re.compile(r"^(ACTION|SUBSYSTEM|KERNEL|ENV\{[A-Z_]+\}|TEST|RUN|GROUP|MODE|ATTR\{[a-z_]+\})$")
    for rule in rules:
        for key, _op, value in rule:
            assert valid_keys.match(key), key
            if key == "RUN":
                assert not re.search(r"(?<!\$)\$[0-9]", value), "shell $N must be escaped as $$N in udev"
    usb_rule = {k: v for k, _o, v in rules[0]}
    assert usb_rule["KERNEL"] == "[0-9]*-[0-9]*", "root hubs (usbN) must be excluded"
    assert "authorized" in usb_rule["RUN"] and "authorized_default" not in usb_rule["RUN"]
    input_rule = {k: v for k, _o, v in rules[1]}
    assert input_rule["GROUP"] == "input"
    assert "chgrp" not in input_rule["RUN"], "GROUP=input must be preserved (no chgrp fallback)"
    assert "setfacl" in input_rule["RUN"] and "logger" in input_rule["RUN"]


# --------------------------------------------------------------------------- Windows assets
def test_inno_setup_script_static_review() -> None:
    iss = _read(WINDOWS / "usb_analyzer.iss")
    for marker in ("function PrepareToInstall", "procedure CurStepChanged", "procedure CurUninstallStepChanged",
                   "MB_DEFBUTTON2", "IDNO", "Check: IsAdminInstallMode", "runasoriginaluser"):
        assert marker in iss, marker
    for script in re.findall(r"deploy\\windows\\([A-Za-z_]+\.ps1)", iss) + re.findall(r"'([A-Za-z_]+\.(?:ps1|psm1|py))'", iss):
        assert (WINDOWS / script).is_file() or (DEPLOY / "common" / script).is_file(), script
    assert "[UninstallRun]" not in iss, "uninstall is driven from [Code] so the purge choice is explicit"
    assert "{app}\\data" not in iss, "user data must never be deleted by the uninstaller"


@pytest.mark.parametrize("bat", ["start_usb_analyzer.bat", "stop_usb_analyzer.bat"])
def test_bat_launchers_resolve_paths_and_use_cli(bat: str) -> None:
    text = _read(REPO_ROOT / bat)
    assert 'set "UA_ROOT=%~dp0"' in text and 'cd /d "%UA_ROOT%"' in text
    assert "usb_analyzer_layout.cmd" in text and "%LOCALAPPDATA%\\USBAnalyzer" in text
    assert "data\\logs\\api.log" not in text
    assert not re.search(r"\bstart\s+\"?\"?\s*http", text, re.IGNORECASE), "never open a bare dashboard URL"
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith(("rem", "echo", "@")):
            continue
        # Every expansion of the script directory must be inside double quotes (paths with spaces).
        for match in re.finditer(r"%UA_ROOT%", stripped):
            assert stripped.count('"', 0, match.start()) % 2 == 1, f"unquoted path: {stripped}"
    if bat.startswith("start"):
        assert "-m usb_analyzer.service open" in text
        assert "--print-epoch" in text
        assert "--since %SINCE_EPOCH%" in text


def test_windows_deployment_scripts_static_guards() -> None:
    install_ps1 = _read(WINDOWS / "install_service.ps1")
    psm1 = _read(WINDOWS / "UsbAnalyzerDeploy.psm1")
    bootstrap = _read(WINDOWS / "bootstrap_venv.ps1")
    preinstall = _read(WINDOWS / "preinstall.ps1")
    post_install = _read(WINDOWS / "post_install.ps1")
    iss = _read(WINDOWS / "usb_analyzer.iss")

    # IPv6 bracketing & Session-0 wording
    assert "[$ApiHost]" in install_ps1
    assert "DEGRADED" in install_ps1 and "UNAVAILABLE" not in install_ps1

    # Layout file service_managed export
    assert 'set "USB_ANALYZER_SERVICE_MANAGED=true"' in psm1

    # Smoke imports include usb_analyzer package & core modules
    assert "usb_analyzer" in bootstrap and "usb_analyzer.core.config" in bootstrap

    # Rollback snapshot/restore wiring
    assert "usb_analyzer_layout.cmd" in preinstall
    assert "Save-UATaskXmlSnapshots" in preinstall
    assert "schtasks" in psm1.lower() and "/Query" in psm1 and "/XML" in psm1
    assert "usb_analyzer_layout.cmd" in post_install
    assert "Restore-UATaskXmlSnapshots" in post_install

    # Inno Setup Uninstall metadata & [Run] guard on post_install failure
    for marker in (
        "SnapshotUninstallMetadata",
        "RestoreUninstallMetadata",
        "PostInstallSucceeded",
        "PostInstallFailed",
        "Check: PostInstallSucceeded",
        "CurPageChanged",
    ):
        assert marker in iss, marker


# --------------------------------------------------------------------------- deploy_helpers (pure)
def _load_helpers():
    spec = importlib.util.spec_from_file_location("deploy_helpers", DEPLOY / "common" / "deploy_helpers.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_db(path: Path, version: int) -> None:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("CREATE TABLE t (v TEXT)")
    conn.execute("INSERT INTO t VALUES ('a')")
    conn.execute(f"PRAGMA user_version={version}")
    conn.commit()
    conn.close()


def test_helper_backup_and_restore_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    helpers = _load_helpers()
    db = tmp_path / "usb_analyzer.db"
    _make_db(db, 3)
    backup = tmp_path / "backups" / "pre.db"
    assert helpers.main(["backup-db", "--db", str(db), "--dest", str(backup)]) == 0
    assert json.loads(capsys.readouterr().out)["user_version"] == 3
    assert helpers.main(["backup-db", "--db", str(db), "--dest", str(backup)]) == 5  # never overwrites

    conn = sqlite3.connect(db)
    conn.execute("PRAGMA user_version=4")
    conn.execute("INSERT INTO t VALUES ('b')")
    conn.commit()
    conn.close()
    capsys.readouterr()
    assert helpers.main(["restore-db", "--db", str(db), "--backup", str(backup)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["user_version"] == 3 and result["kept_aside"], "replaced DB is kept, never deleted"
    assert all(Path(p).exists() for p in result["kept_aside"])
    assert helpers.main(["backup-db", "--db", str(tmp_path / "missing.db"), "--dest", str(tmp_path / "x.db"),
                         "--allow-missing"]) == 0


def test_helper_manifest_verification(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    helpers = _load_helpers()
    (tmp_path / "a.txt").write_text("hello", encoding="utf-8")
    import hashlib

    digest = hashlib.sha256(b"hello").hexdigest()
    manifest = tmp_path / "MANIFEST.sha256"
    manifest.write_text(f"﻿{digest}  a.txt\n", encoding="utf-8")
    assert helpers.main(["verify-manifest", "--root", str(tmp_path), "--manifest", str(manifest)]) == 0
    (tmp_path / "a.txt").write_text("tampered", encoding="utf-8")
    assert helpers.main(["verify-manifest", "--root", str(tmp_path), "--manifest", str(manifest)]) == 6
    manifest.write_text(f"{digest}  ../escape.txt\n", encoding="utf-8")
    assert helpers.main(["verify-manifest", "--root", str(tmp_path), "--manifest", str(manifest)]) == 6
    capsys.readouterr()


def test_helper_heartbeat_freshness_and_loopback_only(capsys: pytest.CaptureFixture[str]) -> None:
    helpers = _load_helpers()
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    fresh = {"status": "running", "updated_at": now.isoformat()}
    assert helpers.heartbeat_is_fresh(fresh, since_epoch=now.timestamp() - 5, max_age=30)
    assert helpers.heartbeat_is_fresh({**fresh, "pid": os.getpid()}, since_epoch=now.timestamp() - 5, max_age=30)
    assert helpers.heartbeat_is_fresh(
        {**fresh, "pid": 4242}, since_epoch=now.timestamp() - 5, max_age=30, pid_alive=lambda p: p == 4242
    )
    assert not helpers.heartbeat_is_fresh(
        {**fresh, "pid": 4242}, since_epoch=now.timestamp() - 5, max_age=30, pid_alive=lambda _p: False
    )
    assert not helpers.heartbeat_is_fresh(fresh, since_epoch=now.timestamp() + 60, max_age=30)
    stale = {"status": "running", "updated_at": (now - timedelta(minutes=5)).isoformat()}
    assert not helpers.heartbeat_is_fresh(stale, since_epoch=0, max_age=30)
    assert not helpers.heartbeat_is_fresh({"status": "stopped", "updated_at": now.isoformat()}, since_epoch=0, max_age=30)
    assert helpers.main(["check-health", "--url", "http://example.com/api/v1/health", "--timeout", "1"]) == 2
    capsys.readouterr()


def test_helper_preflight_accepts_current_interpreter(capsys: pytest.CaptureFixture[str]) -> None:
    helpers = _load_helpers()
    assert helpers.main(["preflight"]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert helpers.main(["preflight", "--require-minor", "2.7"]) == 3
    capsys.readouterr()


def test_deployment_doc_settings_field_count_matches_config() -> None:
    from usb_analyzer.core.config import Settings

    doc = (REPO_ROOT / "docs" / "DEPLOYMENT.md").read_text(encoding="utf-8")
    expected_count = len(Settings.model_fields)
    assert f"All {expected_count} `Settings` fields" in doc
