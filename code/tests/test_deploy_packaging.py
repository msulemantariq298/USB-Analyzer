"""Isolated packaging, rollback simulation, and AST validation tests.

All PowerShell and Python checks run against throw-away directories in ``tmp_path`` and mock
utilities; nothing touches the live host OS, Program Files, %LOCALAPPDATA%, or Task Scheduler.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY = REPO_ROOT / "deploy"
WINDOWS = DEPLOY / "windows"
LINUX = DEPLOY / "linux"
COMMON = DEPLOY / "common"


def _powershell() -> str | None:
    return shutil.which("powershell") or shutil.which("pwsh")


requires_powershell = pytest.mark.skipif(
    _powershell() is None,
    reason="PowerShell is not available on this host",
)


def _run_ps(script: str, *, env: dict[str, str] | None = None, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    exe = _powershell()
    if exe is None:
        pytest.skip("PowerShell is not available on this host")
    merged_env = {**os.environ, **(env or {})}
    return subprocess.run(  # noqa: S603 - fixed local PowerShell interpreter
        [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        env=merged_env,
    )


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_db(path: Path, version: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, time TEXT)")
        conn.execute(f"PRAGMA user_version={version}")
        conn.commit()
    finally:
        conn.close()


@requires_powershell
def test_powershell_ast_contains_expected_rollback_and_deploy_functions() -> None:
    script = r"""
$ErrorActionPreference = 'Stop'
$targets = @{
    'UsbAnalyzerDeploy.psm1' = @('Write-UALayoutFile', 'Save-UATaskXmlSnapshots', 'Restore-UATaskXmlSnapshots', 'Invoke-UAMigrationPreflight', 'Stop-UARuntime')
    'post_install.ps1'      = @('Invoke-Script', 'Invoke-Rollback')
    'install_service.ps1'   = @('Resolve-PythonExecutable', 'ConvertTo-TaskArgument', 'New-ComponentAction')
}
$result = @{}
foreach ($name in $targets.Keys) {
    $path = Join-Path $env:UA_WIN_DIR $name
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {
        throw "AST errors in ${name}: $($errors | ForEach-Object { $_.Message })"
    }
    $funcs = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
    $missing = @($targets[$name] | Where-Object { $funcs -notcontains $_ })
    $result[$name] = @{ functions = $funcs; missing = $missing }
}
$preErrors = $null
$preTokens = $null
$preAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $env:UA_WIN_DIR 'preinstall.ps1'), [ref]$preTokens, [ref]$preErrors)
if ($preErrors.Count -gt 0) { throw "AST errors in preinstall.ps1" }
$preCmds = @($preAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
$result['preinstall_calls'] = $preCmds
$result | ConvertTo-Json -Depth 4 -Compress
"""
    proc = _run_ps(script, env={"UA_WIN_DIR": str(WINDOWS)})
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout.strip())
    for name in ("UsbAnalyzerDeploy.psm1", "post_install.ps1", "install_service.ps1"):
        assert parsed[name]["missing"] == [], f"{name} missing functions: {parsed[name]['missing']}"
    assert "Save-UATaskXmlSnapshots" in parsed["preinstall_calls"]
    assert "Stop-UARuntime" in parsed["preinstall_calls"]


@requires_powershell
def test_write_ua_layout_file_exports_service_managed_in_isolation(tmp_path: Path) -> None:
    app_sched = tmp_path / "app_sched"
    app_inst = tmp_path / "app_inst"
    app_sched.mkdir()
    app_inst.mkdir()

    script = r"""
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $env:UA_WIN_DIR 'UsbAnalyzerDeploy.psm1') -Force
$f1 = Write-UALayoutFile -AppDir $env:UA_APP_SCHED -Mode 'scheduled-tasks' -DataMode 'localappdata' -ApiHost '::1' -ApiPort 8443
$f2 = Write-UALayoutFile -AppDir $env:UA_APP_INST -Mode 'installed' -DataMode 'explicit' -DataDir 'C:\Data\100%Test' -ApiHost '127.0.0.1' -ApiPort 8000
Write-Output "$f1|$f2"
"""
    proc = _run_ps(
        script,
        env={
            "UA_WIN_DIR": str(WINDOWS),
            "UA_APP_SCHED": str(app_sched),
            "UA_APP_INST": str(app_inst),
        },
    )
    assert proc.returncode == 0, proc.stderr
    sched_text = (app_sched / "usb_analyzer_layout.cmd").read_text(encoding="ascii")
    assert 'set "USB_ANALYZER_LAYOUT_MODE=scheduled-tasks"' in sched_text
    assert 'set "USB_ANALYZER_SERVICE_MANAGED=true"' in sched_text
    assert 'set "USB_ANALYZER_API_HOST=::1"' in sched_text
    assert 'set "USB_ANALYZER_API_PORT=8443"' in sched_text

    inst_text = (app_inst / "usb_analyzer_layout.cmd").read_text(encoding="ascii")
    assert 'set "USB_ANALYZER_LAYOUT_MODE=installed"' in inst_text
    assert 'set "USB_ANALYZER_SERVICE_MANAGED=false"' in inst_text
    assert 'set "USB_ANALYZER_LAYOUT_DATA_DIR=C:\\Data\\100%%Test"' in inst_text


@requires_powershell
def test_task_xml_snapshot_and_restore_isolated_with_mock_schtasks(tmp_path: Path) -> None:
    mock_state = tmp_path / "mock_tasks"
    mock_state.mkdir()
    snap_dir = tmp_path / "snapshot_tasks"
    log_path = tmp_path / "task_rollback.log"

    # Pre-existing task before upgrade: USBAnalyzerAPI exists; USBAnalyzerMonitor did not exist yet.
    original_api_xml = (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.4"><RegistrationInfo><Description>OLD-API-0.1.0</Description></RegistrationInfo></Task>'
    )
    (mock_state / "USBAnalyzerAPI.xml").write_bytes(original_api_xml.encode("utf-16"))

    # Mock schtasks.cmd implemented in Python via wrapper so /Query, /Create, and /Delete behave deterministically.
    mock_schtasks_py = tmp_path / "mock_schtasks.py"
    mock_schtasks_py.write_text(
        """import shutil, sys
from pathlib import Path

state = Path(sys.argv[1])
args = sys.argv[2:]
op = args[0].lower() if args else ""
tn = ""
xml_file = ""
for i, a in enumerate(args):
    if a.lower() == "/tn" and i + 1 < len(args):
        tn = args[i + 1]
    if a.lower() == "/xml" and i + 1 < len(args):
        xml_file = args[i + 1]

target = state / f"{tn}.xml"
if op == "/query":
    if not target.is_file():
        sys.exit(1)
    if "/xml" in [x.lower() for x in args]:
        sys.stdout.write(target.read_text(encoding="utf-16"))
    sys.exit(0)
if op == "/create":
    shutil.copyfile(xml_file, target)
    sys.exit(0)
if op == "/delete":
    if not target.is_file():
        sys.exit(1)
    target.unlink()
    sys.exit(0)
sys.exit(2)
""",
        encoding="utf-8",
    )
    mock_cmd = tmp_path / "schtasks.cmd"
    mock_cmd.write_text(
        f'@echo off\r\n"{sys.executable}" "{mock_schtasks_py}" "{mock_state}" %*\r\n',
        encoding="ascii",
    )

    ps = r"""
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $env:UA_WIN_DIR 'UsbAnalyzerDeploy.psm1') -Force
$saved = @(Save-UATaskXmlSnapshots -DestinationDir $env:UA_SNAP_DIR -LogPath $env:UA_LOG -SchtasksExe $env:UA_MOCK_SCHTASKS)
# Simulate failed upgrade mutating USBAnalyzerAPI and adding USBAnalyzerMonitor.
Set-Content -LiteralPath (Join-Path $env:UA_MOCK_STATE 'USBAnalyzerAPI.xml') -Value '<Task><NewBroken/></Task>' -Encoding Unicode
Set-Content -LiteralPath (Join-Path $env:UA_MOCK_STATE 'USBAnalyzerMonitor.xml') -Value '<Task><NewlyAdded/></Task>' -Encoding Unicode
$restored = @(Restore-UATaskXmlSnapshots -SnapshotDir $env:UA_SNAP_DIR -ExpectedTaskNames $saved -LogPath $env:UA_LOG -SchtasksExe $env:UA_MOCK_SCHTASKS)
[pscustomobject]@{ saved = $saved; restored = $restored } | ConvertTo-Json -Compress
"""
    proc = _run_ps(
        ps,
        env={
            "UA_WIN_DIR": str(WINDOWS),
            "UA_SNAP_DIR": str(snap_dir),
            "UA_LOG": str(log_path),
            "UA_MOCK_SCHTASKS": str(mock_cmd),
            "UA_MOCK_STATE": str(mock_state),
        },
    )
    assert proc.returncode == 0, proc.stderr
    res = json.loads(proc.stdout.strip().splitlines()[-1])
    assert res["saved"] == ["USBAnalyzerAPI"]
    assert res["restored"] == ["USBAnalyzerAPI"]
    assert (mock_state / "USBAnalyzerAPI.xml").read_text(encoding="utf-16").strip() == original_api_xml.strip()
    assert not (mock_state / "USBAnalyzerMonitor.xml").exists(), "newly added task must be deleted on rollback"


@requires_powershell
def test_preinstall_and_post_install_rollback_simulation_in_temp_dir(tmp_path: Path) -> None:
    """Exercise real preinstall.ps1 snapshot + post_install.ps1 Invoke-Rollback strictly inside tmp_path."""
    app_dir = tmp_path / "USB Analyzer"
    data_dir = tmp_path / "DataDir"
    pkg_dir = app_dir / "code" / "usb_analyzer"
    pkg_dir.mkdir(parents=True)
    (app_dir / "deploy" / "windows").mkdir(parents=True)
    (app_dir / "deploy" / "common").mkdir(parents=True)

    # Populate v0.1.0 files
    (pkg_dir / "__init__.py").write_text('__version__ = "0.1.0"\n', encoding="utf-8")
    (app_dir / "code" / "pyproject.toml").write_text('[project]\nname = "usb-analyzer"\nversion = "0.1.0"\n', encoding="utf-8")
    for bat in ("start_usb_analyzer.bat", "stop_usb_analyzer.bat"):
        (app_dir / bat).write_bytes(f"@echo {bat} 0.1.0\r\n".encode("ascii"))
    old_layout = b'@rem 0.1.0\r\nset "USB_ANALYZER_LAYOUT_MODE=installed"\r\nset "USB_ANALYZER_API_PORT=8000"\r\n'
    (app_dir / "usb_analyzer_layout.cmd").write_bytes(old_layout)
    for f in WINDOWS.glob("*.ps*"):
        shutil.copy2(f, app_dir / "deploy" / "windows" / f.name)
    for f in COMMON.glob("*.py"):
        shutil.copy2(f, app_dir / "deploy" / "common" / f.name)
    (app_dir / "MANIFEST.sha256").write_text(
        f"{hashlib.sha256(b'v1').hexdigest()}  code/pyproject.toml\n", encoding="ascii"
    )

    db_path = data_dir / "usb_analyzer.db"
    _make_db(db_path, version=3)

    pre_log = tmp_path / "preinstall.log"
    pre_proc = _run_ps(
        "& $env:UA_PRE -AppDir $env:UA_APP -DataDir $env:UA_DATA -PythonPath $env:UA_PY -LogPath $env:UA_LOG",
        env={
            "UA_PRE": str(app_dir / "deploy" / "windows" / "preinstall.ps1"),
            "UA_APP": str(app_dir),
            "UA_DATA": str(data_dir),
            "UA_PY": sys.executable,
            "UA_LOG": str(pre_log),
        },
    )
    assert pre_proc.returncode == 0, f"preinstall failed: {pre_proc.stderr}\n{pre_log.read_text(encoding='utf-8', errors='replace')}"

    state = json.loads((app_dir / ".rollback" / "upgrade_state.json").read_text(encoding="utf-8-sig"))
    assert state["from_version"] == "0.1.0"
    assert state["schema_before"] == 3
    assert state["layout_existed"] is True
    assert (app_dir / ".rollback" / "snapshot" / "usb_analyzer_layout.cmd").is_file()

    # Simulate [Files] overwriting with v0.2.0, mutating layout & DB schema, and leaving .venv.previous
    (pkg_dir / "__init__.py").write_text('__version__ = "0.2.0"\n', encoding="utf-8")
    (app_dir / "code" / "pyproject.toml").write_text('[project]\nname = "usb-analyzer"\nversion = "0.2.0"\n', encoding="utf-8")
    (app_dir / "usb_analyzer_layout.cmd").write_text('@rem 0.2.0 BROKEN\r\nset "USB_ANALYZER_API_PORT=9999"\r\n', encoding="ascii")
    (app_dir / "code" / ".venv.previous").mkdir(parents=True)
    (app_dir / "code" / ".venv.previous" / "marker.txt").write_text("old-venv", encoding="utf-8")
    (app_dir / "code" / ".venv").mkdir(parents=True)
    (app_dir / "code" / ".venv" / "marker.txt").write_text("broken-new-venv", encoding="utf-8")
    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA user_version=4")
        conn.commit()
    finally:
        conn.close()

    # Run post_install.ps1 without -SkipManifest -> fails MANIFEST.sha256 check and triggers Invoke-Rollback
    post_log = tmp_path / "postinstall.log"
    post_proc = _run_ps(
        "& $env:UA_POST -AppDir $env:UA_APP -LogPath $env:UA_LOG",
        env={
            "UA_POST": str(app_dir / "deploy" / "windows" / "post_install.ps1"),
            "UA_APP": str(app_dir),
            "UA_LOG": str(post_log),
        },
    )
    assert post_proc.returncode != 0, "post_install should fail on bad MANIFEST.sha256 and roll back"

    # Verify full rollback
    assert (pkg_dir / "__init__.py").read_text(encoding="utf-8") == '__version__ = "0.1.0"\n'
    assert (app_dir / "usb_analyzer_layout.cmd").read_bytes() == old_layout
    assert (app_dir / "code" / ".venv" / "marker.txt").read_text(encoding="utf-8") == "old-venv"
    assert not (app_dir / "code" / ".venv.previous").exists()

    conn = sqlite3.connect(db_path)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
    finally:
        conn.close()


@requires_powershell
def test_windows_ipv6_url_bracketing_and_loopback_validation(capsys: pytest.CaptureFixture[str]) -> None:
    ps = r"""
$ErrorActionPreference = 'Stop'
$cases = @('127.0.0.1', 'localhost', '::1', '[::1]')
$out = foreach ($ApiHost in $cases) {
    $urlHost = if ($ApiHost -match ':' -and -not ($ApiHost.StartsWith('[') -and $ApiHost.EndsWith(']'))) { "[$ApiHost]" } else { $ApiHost }
    "http://${urlHost}:8000"
}
$out | ConvertTo-Json -Compress
"""
    proc = _run_ps(ps)
    assert proc.returncode == 0, proc.stderr
    urls = json.loads(proc.stdout.strip())
    assert urls == [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://[::1]:8000",
        "http://[::1]:8000",
    ]

    # Verify deploy_helpers accepts http://[::1]:8000/api/v1/health as loopback (exits 10 timeout, not 2 rejected)
    helpers = _load_module("deploy_helpers", COMMON / "deploy_helpers.py")
    code = helpers.main(["check-health", "--url", "http://[::1]:59999/api/v1/health", "--timeout", "0.2"])
    capsys.readouterr()
    assert code == 10


def test_launcher_check_print_epoch() -> None:
    lc = _load_module("launcher_check", COMMON / "launcher_check.py")
    before = int(time.time())
    proc = subprocess.run(  # noqa: S603
        [sys.executable, str(COMMON / "launcher_check.py"), "--print-epoch"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    after = int(time.time())
    assert proc.returncode == 0, proc.stderr
    printed = int(proc.stdout.strip())
    assert before - 1 <= printed <= after + 1
    assert hasattr(lc, "main")


def test_linux_launch_url_env_parser_handles_spaces_quotes_and_globs(tmp_path: Path) -> None:
    """Extract the Python env-loading snippet from install.sh and verify safe key/value parsing."""
    install_text = (LINUX / "install.sh").read_text(encoding="utf-8")
    match = re.search(r"python -c '([^']+)'", install_text)
    assert match, "expected safe python env-loader snippet in install.sh"
    # Unescape the bash double-quoted echo escapes (\" -> ", \\x27 -> \x27, \\x22 -> \x22).
    snippet = match.group(1).replace('\\"', '"').replace("\\\\x27", "\\x27").replace("\\\\x22", "\\x22")

    env_file = tmp_path / "usb-analyzer.env"
    env_file.write_text(
        "# comment with spaces and * globs\n"
        "\n"
        'USB_ANALYZER_APP_NAME="USB Analyzer * Prod"\n'
        "USB_ANALYZER_POLICY_MODE='balanced'\n"
        "USB_ANALYZER_GLOB_TEST=a*b?c[123]\n"
        "USB_ANALYZER_SERVICE_MANAGED=true\n",
        encoding="utf-8",
    )

    probe_py = tmp_path / "probe_cli.py"
    probe_py.write_text(
        "import json, os, sys\n"
        "print(json.dumps({'argv': sys.argv[1:], 'env': {k: v for k, v in os.environ.items() if k.startswith('USB_ANALYZER_')}}))\n",
        encoding="utf-8",
    )
    # Run the extracted snippet, substituting [sys.argv[2],"launch-url"] -> [sys.executable, probe_py, "launch-url"]
    adapted = snippet.replace(
        'subprocess.call([sys.argv[2],"launch-url"],env=env)',
        f"subprocess.call([{sys.executable!r},{str(probe_py)!r},'launch-url'],env=env)",
    )
    assert adapted != snippet, "failed to adapt extracted launch-url invocation"
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-c", adapted, str(env_file), "unused-target"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout.strip())
    assert payload["argv"] == ["launch-url"]
    assert payload["env"]["USB_ANALYZER_APP_NAME"] == "USB Analyzer * Prod"
    assert payload["env"]["USB_ANALYZER_POLICY_MODE"] == "balanced"
    assert payload["env"]["USB_ANALYZER_GLOB_TEST"] == "a*b?c[123]"
    assert payload["env"]["USB_ANALYZER_SERVICE_MANAGED"] == "true"
