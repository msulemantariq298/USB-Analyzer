# 08 — Deployment and Packaging Report

Scope: NEW-08a/08b (Windows installer and launchers), NEW-08c (Linux installer and systemd), NEW-09 (environment
configuration). Owner: A8, with lifecycle changes by A12.

**Verification level for everything below: static analysis and unit tests only.** No Inno Setup compile, no real Windows
install / upgrade / rollback / uninstall, no Scheduled Task registration, no `systemd` or `udev` execution, and no
`install.sh` / `uninstall.sh` run happened. That is a limitation of the development host (Windows 11, no ISCC, no Linux
machine), not a result. These scripts must be exercised on clean target machines before release.

## 1. What was wrong and what changed

### Windows

| Problem | Root cause | Change |
| :--- | :--- | :--- |
| Start Menu shortcut used a different data directory; runtime wrote under Program Files | `code\pyproject.toml` sits inside the install dir, so the repo-root lookup resolved to `{app}`; without `USB_ANALYZER_DATA_DIR` data, PID file and token went to `{app}\data` while the tasks used `%LOCALAPPDATA%` | Installer writes `{app}\usb_analyzer_layout.cmd`; both `.bat` launchers read it and set `USB_ANALYZER_DATA_DIR=%LOCALAPPDATA%\USBAnalyzer`. Tasks run `run_component.ps1`, which exports every `USB_ANALYZER_*` path. `install_service.ps1` refuses a data dir under Program Files. A12 additionally stopped `get_repo_root()` treating an installed `{app}` as a source checkout. |
| UAC elevation under a different admin account used that account's profile and identity | Scripts used the elevated user's environment | `Resolve-UATargetUser` picks the owner of `explorer.exe` in the setup session (override `-TaskUser`), re-grants that user access via `icacls`, and warns if the target is not a local admin (blocking will then report `block_requires_elevation`). |
| Venv upgrade skipped | Bootstrap exited if `.venv` existed | Fingerprint (pyproject hash, wheel hashes, base Python, platform) stored in `usb_analyzer_venv.json`; a change rebuilds the venv, the old one is moved to `.venv.previous` and restored if the build fails; import smoke test after install. |
| Code replaced while processes ran | No stop step before copy | Inno `PrepareToInstall` runs `preinstall.ps1`: preflight, stop tasks and processes, code snapshot to `{app}\.rollback`, **verified DB backup**, `upgrade_state.json`. `CloseApplications=no`. |
| Uninstaller risk to user data | `[UninstallRun]` only | Uninstall runs from `[Code]`: stop and unregister tasks, kill matching processes, remove layout file. **User data is deleted only after an explicit Yes to a prompt whose default is No; silent uninstalls always keep data.** The purge path is validated (no drive roots, profile or system folders, or the app dir; must be named `USBAnalyzer` or contain the DB/token). Legacy `{app}\data` is reported, never deleted. |
| Python version mismatch | No preflight | 64-bit Python 3.11+ required; exact `MAJOR.MINOR` when a wheelhouse is bundled. |
| No post-install health check | — | `/api/v1/health` must report `database_ok` and a monitor heartbeat must appear after start. |
| `.bat` launchers broke on paths with spaces/parentheses; wrong log paths | Unquoted paths, stale `data\logs\api.log` | All paths from `%~dp0`, quoted; real log directory and file names printed; dashboard opened via `python -m usb_analyzer.service open` (one-time launch ticket), never a bare URL. In Scheduled-Task mode the launcher passes `open --no-start` so it can never spawn a second, unelevated service (orchestrator change). |

Upgrade sequence: stop writers → verified DB backup → copy files → verify `MANIFEST.sha256` → build venv → compile →
migrate → register and start tasks → health check. On failure: stop, restore the code snapshot and previous venv,
restore the database **only if the schema version changed** (the replaced file is kept as `*.failed-upgrade-*`), restart
the old tasks, show the log. The Windows "installed apps" version number is not rolled back; rerun the old installer.

### Linux

| Problem | Change |
| :--- | :--- |
| Hardcoded paths in systemd units; custom prefix unsupported | Units rendered from `.service.in` templates (`@INSTALL_DIR@`, `@DATA_DIR@`, `@LOG_DIR@`, `@CONFIG_DIR@`, service account). `--prefix`, `--install-dir`, `$PREFIX` honoured; paths restricted to `[A-Za-z0-9._/-]`; system directories refused. |
| Live code replaced in place; no rollback | Releases built under `releases/<ver>-<UTC>/{code,venv}` and smoke-tested while old services run; `current` switched atomically (`ln -sfn` + `mv -T`); two releases kept; a legacy layout is adopted as the rollback release. On failure the previous release and (if the schema changed) the database are restored. |
| Port drift between env file and units | Single `EnvironmentFile`; no inline settings; `API_BASE_URL` no longer written; `--api-port` writes back to the env file. |
| Offline wheelhouse unverified | `--wheelhouse` requires `SHA256SUMS` (unless `--allow-unverified-wheelhouse`) and checks the Python ABI; `build_wheelhouse.sh` writes `wheelhouse.json` and `SHA256SUMS`. |
| udev rules | `authorized` rule excludes root hubs (`KERNEL=="[0-9]*-[0-9]*"`); input rule keeps `GROUP="input"`, uses `setfacl` when available; `$$1` escaped; installer and uninstaller run `udevadm control --reload-rules`, `trigger --action=change`, `settle`. |
| Hardening | Both units: no `ReadWritePaths=/sys` (A4 finding), empty `CapabilityBoundingSet`/`AmbientCapabilities`, `NoNewPrivileges`, `Protect*`/`Restrict*` family, `UMask=0077`, `AF_NETLINK` for the monitor. No `MemoryDenyWriteExecute` because yara-x uses a JIT. |
| Unsafe uninstall | `safe_dir` uses `realpath -m` and refuses empty paths, `/`, system dirs, `$HOME`, `/home/*`; requires an installer marker before any `rm -rf`. |

**Linux blocking is described as post-enumeration** (it sets the device `authorized` attribute to 0 after the kernel has
enumerated it). It is not pre-driver unless `authorized_default=0`, which the installer deliberately does not set because
it would leave every new device dead until authorized. The capability text in `core/capabilities.py` was corrected to
match (A12).

### Configuration (NEW-09)

`code/.env.example` previously used relative path values that were anchored to `DATA_DIR`, producing
`DATA_DIR/data/quarantine`. Path variables are now commented out with the anchoring rules explained; every active line
equals the real default, and a test proves a verbatim copy reproduces the defaults. `API_BASE_URL` is commented out (it
pins the port). New settings are documented: `ALLOW_DEV_ORIGINS`, `SESSION_ABSOLUTE_TTL_SECONDS`,
`LAUNCH_TICKET_TTL_SECONDS`, `ENFORCEMENT_DRY_RUN`, `SERVICE_MANAGED`, `MONITOR_HEARTBEAT_MAX_AGE_SECONDS`,
`SERVICE_LOCK_TIMEOUT_SECONDS`, `DISABLE_NOTIFICATIONS` (now a real `Settings` field).

## 2. Verification actually performed

* `tests/test_deploy_static.py` — 24 tests, all passing: PowerShell AST parse of every `.ps1`/`.psm1`, `bash -n` of all
  `.sh`, env-example keys vs `Settings` fields, rendered-unit structure and hardening, udev token-level syntax, `rm -rf`
  guards, `.iss` review, `.bat` quoting, and the `deploy_helpers` backup / restore / manifest (tamper and path
  traversal) / heartbeat / loopback logic against temp databases.
* A9 added CI steps: `bash -n` over `deploy/linux/*.sh`, LF checks on shell, unit and rules files, a PowerShell AST step
  over `*.ps1` and `*.psm1`, and the deploy static tests. **The workflow was validated for YAML syntax only; GitHub
  Actions itself was not run.**
* A repo-root `.gitattributes` fixes shell/units/rules to LF and `.bat`/`.cmd` to CRLF, because with `core.autocrlf=true`
  a Windows working tree would otherwise carry CRLF into scripts destined for bash.

## 3. Not verified

* Inno Setup compile (`ExtractTemporaryFile` for `dontcopy` entries, ISPP `FileExists` with the absolute stage dir,
  `runasoriginaluser`).
* Real Windows install, upgrade, rollback, uninstall; Scheduled Task registration; interactive-user detection; the
  `icacls` re-grant; process kills in `Stop-UARuntime`; `build_bundle.ps1` was not run.
* Linux: `install.sh` / `uninstall.sh` never executed; `udevadm` reload/trigger/settle, `setfacl` on devtmpfs, mount
  propagation of udisks mounts under `/run/media` into the hardened units, and `systemd-analyze verify` were not run.
* PSScriptAnalyzer and shellcheck were not installed.
* The Windows service in Session 0 (`-RunAsSystem`) cannot see the interactive desktop; HID detection reports
  unavailable there. Documented, not tested.

## 4. Known limitations

* Authenticode signing of the installer is not performed; the signed installer is the real trust anchor for the manifest.
* The Windows relative-path anchoring inconsistency (`DATA_DIR` vs `DATABASE_PATH` vs sub-paths) was deliberately **not**
  changed because it would alter documented behaviour; it is explained in `.env.example`.
