# A10 Independent Security Review (adversarial)

Branch `claude/comprehensive-remediation` @ `1961635`, baseline `b86a4d9`. Reviewer did not write the code.
Method: real exploit attempts against an isolated in-process FastAPI app (TestClient, temp
`USB_ANALYZER_*` dirs, `ENFORCEMENT_DRY_RUN=1`, default production-like settings: no testserver, no dev origins),
plus source reading. No product file was modified. No hardware, no installer, no real data touched.

## 1. Verdict

**Can it ship as a local-first tool? Conditionally yes, after fixing A10-01 and A10-02 (one-line-class fixes).**
The authentication/session/Host/Origin/CSRF/WebSocket layer is genuinely solid: every bypass attempted failed
(section 4). The weaknesses are in the *authorisation of file operations behind the API*, which a holder of the
API token (or a same-user, non-elevated malware process that can read `.api_token`) can abuse, and on Windows the
service runs **elevated** (Scheduled Task, RunLevel Highest), so those weaknesses become a UAC-boundary problem:

1. **A10-01 (High)** restore `target_dir` protected-directory check is bypassed by `\\?\` and loopback admin-share UNC forms.
2. **A10-02 (Medium, chains with 01)** `POST /events` with `event_type=scan.completed` forges the "recorded scan" that authorises quarantine of arbitrary non-system files.
3. **A10-03 (Medium)** DB restore accepts backups carrying TRIGGER/VIEW objects; a trigger demonstrably wipes `audit_log`.
4. **A10-05 (Medium-Low)** unauthenticated local rate-limit exhaustion locks the operator out of dashboard login.
5. **A10-06 (Medium, pending/partial)** crafted tar header declaring a huge member size pins a scan worker (CPU) far beyond the per-file time budget (see section 2 for exact evidence).

Everything else is Low/Info. Keystroke privacy invariant: confirmed (hashed scancodes with ephemeral salt, nothing stored/sent).

## 2. Findings

### (a) CONFIRMED by executed exploit

#### A10-01 HIGH - Restore `target_dir` protected-location check bypass (`\\?\` prefix and UNC loopback admin share)
- File: `code/usb_analyzer/storage_scanner/quarantine.py:520-534` (`_is_protected`, `_is_within`, `_normcase`) used by `_validate_restore_dir` (`:~700`) and the target check in `restore_file` (`:~755`). API entry: `api/main.py:1550` (`QuarantineRestoreRequest.target_dir`, `schemas.py:138`).
- Cause: protection is a string-prefix test on `os.path.normcase(os.path.normpath(...))`. `Path.resolve()` leaves `\\?\C:\...` and `\\localhost\C$\...` unchanged, so they never start with the (resolved, `C:\`-form) protected roots.
- Repro (`scratchpad/a10/t5.py`, vault with a protected stand-in dir):
  ```
  plain protected dir:        REJECT ValueError Unsafe alternate restore directory...
  extended-length prefix:     RESTORED -> \\?\C:\Users\...\protected_stand_in\b.exe
  loopback admin-share UNC:   RESTORED -> \\localhost\C$\Users\...\protected_stand_in\c.exe
  ```
  Separately (`t4.py`) `target_dir=\\?\C:\Windows` passed validation and only failed at the OS write with "permission denied" (my process was not allowed to write there); `target_dir=\\127.0.0.1\c$\Users\Public` **actually wrote** `C:\Users\Public\good.exe` (I deleted that file afterwards).
- Impact: any API-token/session holder can write a quarantined file into `C:\Windows\System32`, `ProgramData`, All-Users Startup, the app data dir, etc. The Windows Scheduled Tasks run `RunLevel Highest` as the interactive user (`deploy/windows/install_service.ps1:178-181`), and `.api_token` is readable by the same unelevated user, so this is a standard-user-token -> elevated arbitrary-new-file-write primitive (chains with A10-02 to supply the payload). Also: no protection for per-user Startup folders / Run-key-adjacent locations even without the bypass; UNC targets cause outbound SMB (NTLM) to an attacker-named host.
- Fix: canonicalise before comparing: reject any `target_dir` that is not a plain local drive path (`re.match(r"^[A-Za-z]:\\")`, reject leading `\\`, `\\?\`, `\\.\`), then compare using `os.path.realpath` / `GetFinalPathNameByHandle` on both sides; add user Startup, `%ProgramData%`, `%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu` to the protected list. Same normalisation for the quarantine *source* check (source side was tested and rejects `\\?\` forms only because they resolve outside allowed roots; do not rely on that).

#### A10-02 MEDIUM - Forged `scan.completed` event authorises quarantine (move + delete) of arbitrary non-system files
- File: `api/main.py:273-284` (`_persist_scan_if_completed`), `:963-1020` (`POST /events`), `core/database.py:397-520` (`save_scan_results` upserts `file_scans.volume_path` / `file_analyses.path+sha256` from caller JSON), consumed by `quarantine.py:~470-540` (`_find_recorded_analysis`, contract C5).
- Repro (`t6.py`, output verbatim): forged event with `volume_path=<victim dir>`, `file_analyses=[{path, sha256}]` -> `forge scan event: 201`; `POST /quarantine` -> `201`, **`original still exists: False`**; `POST /quarantine/{id}/restore {"target_dir": <other dir>}` -> `200`, file now in attacker dir. Control (unforged path): `403 outside allowed removable roots`.
- Impact: defeats the C5 invariant "no arbitrary path / only mounted USB or a real recorded scan". Any API caller can relocate any user file outside the protected list (documents, SSH keys, ...). Content is recoverable from the vault, but it is an arbitrary file move/exfil-to-directory primitive and the payload source for A10-01.
- Fix (minimal): do not let the public `POST /events` persist scan rows; persist scans only from the internal scan sink. At minimum add a `provenance` column ('internal' vs 'api') and make `_find_recorded_analysis` require 'internal', and require `volume_path` to be a currently/previously verified removable root (store the verified root at scan time, not the one in the event body).

#### A10-03 MEDIUM - Database restore accepts TRIGGER / VIEW objects; hostile trigger executes after restore
- File: `core/database.py:1048-1099` (`inspect_candidate`), `:1280-1287` (`_verify_staged`), `core/migrations.py` `missing_schema_objects` (checks presence only, never absence of extras).
- Repro (`t7.py`, `t8.py`): backup `trig.db` containing `CREATE TRIGGER evil AFTER INSERT ON events BEGIN DELETE FROM audit_log; END` -> `restore 200`, `triggers in LIVE db after restore: [('evil','trigger'),('v','view')]`; then one `POST /events` -> `audit rows before event: 3`, `audit rows after event insert: 0`.
- Impact: a file dropped into `<data_dir>/backups` (needs write access to the data dir) turns "restore" into persistent silent audit/event tampering that survives restarts. Also a tampered-chain backup restores with 200 (`/events/integrity` then reports `valid: false`, so it is detectable, but restore does not refuse or warn).
- Fix: after staging, enumerate `sqlite_master` and reject any `trigger`/`view`/unexpected table/index not in the schema; optionally run `verify_chain` on the staged copy and surface the result in the restore response.

#### A10-05 MEDIUM-LOW - Unauthenticated rate-limit exhaustion locks the operator out of login
- File: `api/main.py:721` and `:753` (`rt.auth_rate_limiter.check(...)` runs before authentication, keyed on `request.client.host`, which is `127.0.0.1` for everyone); limiter `:224` = 30/60 s.
- Repro (`t13.py`): 35 unauthenticated `POST /auth/launch-ticket` with a wrong token -> `{401: 30, 429: 5}`; then the legitimate token holder: `legit launch-ticket after spam: 429 (Retry-After 60)`. Same for `/auth/session`: legit mint after spam -> `429`. Other API calls with the token keep working (`events 200`).
- Impact: any local process (browsers are blocked: forbidden Origin/Sec-Fetch requests are rejected before the limiter) can keep `usb-analyzer open` and dashboard bootstrap unusable indefinitely.
- Fix: rate-limit only failed credentials, or check the credential first and count failures; separate buckets for "valid token" callers.

#### A10-07 LOW - Windows reserved names / alternate-stream syntax accepted in backup filenames
- File: `api/main.py:408-437` (`_resolve_safe_backup_path`).
- Repro (`t8.py`): `POST /database/backup {"filename":"NUL"}` -> 200, directory contains `NUL.db`, `aux.db`, `com1.db`, `trail..db`; `{"filename":"good.db:hid"}` -> 500 and leaves a stray empty `.good.db`.
- Impact: junk/undeletable-by-Explorer files and stray ADS temp artefacts; no traversal. Fix: reject `:`, reserved device names, trailing dot/space, and restrict to `[A-Za-z0-9._-]`.

### (b) By inspection only

#### A10-06 MEDIUM (CONFIRMED by execution, availability) - Tar header with huge declared size is not bounded by the per-file time budget
- EXECUTED RESULT: product `scan_path` on a ~1.5 KB tar declaring 1 TiB (`t10.py`, default 300 s budget) was still running after more than 10 minutes (254 CPU-s) when I stopped watching; `t17.py` (declared 4 GiB, `file_time_budget_seconds=5`) printed nothing for over 3 minutes (69 CPU-s) before I stopped it. So the budget is not enforced inside the tar skip and the product path is far slower than stdlib alone. No clean verdict is produced (fail-safe holds); worker/scan mutex is pinned.
- File: `storage_scanner/signatures.py:1198-1262` (`_inspect_tar`, `tarfile.open(mode="r|*")`, `tf.next()` skips the declared member size by reading in 10 KiB blocks).
- Evidence: standalone micro-benchmark (`t15.py`, stdlib only): a ~1.5 KB tar declaring 16 GiB costs 0.96 s in `next()`; scaling is linear (ustar/GNU can declare up to 2^63). Product run (`t10.py`, case `tar_declares_1TB`, default `ScanLimits`, `file_time_budget_seconds=300`): see section 3 for the final measured result of that case. The sanity limits (`archive_max_members`, ratio, byte budget) are measured on *expanded bytes read*, which is ~0 here, so none trigger; `ctx.stopped()` is only polled between members.
- Impact: one ~1 KB file on a USB stick can pin a scan worker (`scan_max_workers=2`) and hold `rt.scan_mutex` for minutes to hours; scan never completes (not classified clean, so fail-safe holds, but availability suffers).
- Fix: before `tf.next()` skips, reject members whose declared `size` exceeds the remaining stream/ file size or `archive_max_member_bytes`; or wrap skipping in a deadline-checked reader.

#### A10-04 LOW/MEDIUM - Single authenticated request can disable the console keyboard (no confirmation)
- File: `api/main.py:1051-1160` (`block_device_manually` -> `eng.block_threat(..., operator_action=True)`), `policy/engine.py:1031-1039`. `DeviceBlockRequest` (`schemas.py:49`) has no confirm field. The response carries a warning but the action is already done.
- Impact: any compromised/forged-authenticated call (token holder, hijacked session with CSRF token) can lock the operator out of their only keyboard; requires pnputil success, so only when the monitor is elevated (it is, by default). Not automatic, so it does not violate the "no automatic lockout" invariant, but it weakens self-lockout safety.
- Fix: require `confirm_console_hid=true` in the body when `is_protected_console_hid`, and return 409 otherwise.

#### A10-08 LOW - WebSocket cookie auth needs no CSRF token; session cookie is not port-scoped
- File: `api/security.py:664-690` (`authenticate_websocket_connection`: cookie alone suffices); `set_session_cookie` (`:~525`) `Path=/` without port isolation (cookies ignore ports).
- Impact: a hostile server on another 127.0.0.1 port that the user's browser visits receives the HttpOnly cookie in its `Cookie` header (server side) and can open a WebSocket from a non-browser client with a forged `Origin`, receiving live telemetry (read-only; REST still needs the CSRF HMAC it cannot compute). Requires a malicious local listener + user browsing to it. Fix: bind the WS to a per-session token in the first frame, or require the CSRF value as first message.

#### A10-09 LOW - Sessions are not revocable; renewal does not invalidate the old cookie
- File: `api/security.py:431-460, 520-545`; no logout endpoint. Old cookie stays valid until its own expiry (<= `session_token_ttl_seconds`, bounded by the absolute cap). Only token-file rotation invalidates everything (verified working, section 4). Fix: add `POST /auth/logout` with an in-memory revocation set keyed by session id.

#### A10-10 LOW/INFO - Unauthenticated information exposure and test-awareness in product code
- `GET /api/v1/health` (version, schema version, DB integrity text, monitor state), `/docs`, `/redoc`, `/openapi.json` are unauthenticated (still Host-guarded, local only). `core/capabilities`/`policy/enforcement.py:83` `_probe_cfgmgr32_status` branches on `subprocess.run.__module__` ("skipped when monkeypatched in unit tests") - production behaviour depends on a test heuristic; remove.
- `security.py:_is_testserver_allowed` still honours legacy `USB_ANALYZER_ALLOW_TESTSERVER=1`. Risk assessment: only effect is accepting `Host: testserver` (no port) and `Origin: http://testserver`; reachable only if an operator sets that env var (no deploy file does: `deploy/linux/usb-analyzer.env.in:16`, `install_service.ps1:146`, `run_component.ps1:34` all force false/unset the new var, but none unset the *legacy* one, so an inherited machine-level env var would silently enable it). Exploitability needs an attacker-controlled DNS name `testserver` resolving to loopback (single-label LAN name). Low. Fix: drop the legacy alias or have the deploy scripts clear it.

#### A10-11 LOW - Host AV / external tool resolution via PATH
- `analyzer.py:871-935` `shutil.which("MpCmdRun.exe"/"clamscan")`; `service.py` `shutil.which("tasklist")`. On Windows `shutil.which` also consults the current directory. Service CWD is the install dir (not removable media) so not exploitable as deployed; resolve absolute system paths (as already done for `sc.exe`/`pnputil`).

#### A10-12 INFO - Reconcile trusts DB-resident paths
- `quarantine.py:_reconcile_restoring` unlinks `rec.quarantine_path` (from DB) without the vault-containment check used elsewhere (`delete_record`, `restore_file`). Reachable only via a hostile restored DB (A10-03 precondition) with matching hashes. Add `is_relative_to(vault)` to `_reconcile_*`.

#### A10-13 INFO - Misc
- `analyzer`/`scanner.py:364` contains a literal U+202E (bandit B613 "trojansource", HIGH). It is the intentional RTLO detector literal; replace with `"\u202e"` so the source file itself contains no bidi characters and the scanner stops flagging.
- Supply chain: non-wheelhouse install paths (`deploy/windows/bootstrap_venv.ps1:135`, `deploy/linux/install.sh:212`) run plain `pip install` without `--require-hashes`; wheelhouse mode verifies SHA-256 manifests. Acceptable for developer mode; document it.
- A launch URL with the ticket is passed to `webbrowser.open` (`service.py:238-243`), so the single-use ticket is visible in the browser's command line for up to `launch_ticket_ttl_seconds` (120 s). Same-user attacker already reads `.api_token`; informational.
- `GET` handlers audited: none mutate state (`_sync_policy_mode` only reads/syncs in-memory mode from the DB).

## 3. Executed attack log - exact commands

All from `D:\Study\Info sec\Project\USB-Analyzer\code` with `..\venv\Scripts\python.exe <script>`; scripts live in
`C:\Users\Usman\AppData\Local\Temp\claude\s\967528678069\scratchpad\a10\`. Helper `h.py` builds an isolated
`Settings()` (temp dirs for DATA_DIR, DATABASE_PATH, QUARANTINE_DIR, LOG_DIR, SPOOL_DIR, AUTH_TOKEN_PATH,
`ENFORCEMENT_DRY_RUN=1`) and a `TestClient(base_url="http://127.0.0.1:8000")`.

| Script | Purpose |
|---|---|
| `t1.py` | enumerate every route and probe unauthenticated |
| `t2.py` | session mint/ticket/cookie/CSRF/renewal/TTL attacks |
| `t3.py`, `t3b.py`, `t3c.py` | Host/Origin/Sec-Fetch/CORS/static traversal/WebSocket matrices, CSP headers |
| `csp.py` | recompute inline-script SHA-256 vs served CSP |
| `t4.py`, `t5.py` | quarantine/restore path attacks, protected-dir bypass |
| `t6.py` | forged scan -> arbitrary quarantine (A10-02) |
| `t7.py`, `t8.py` | hostile backups/filenames, trigger execution (A10-03, A10-07) |
| `t9.py` | `is_valid_windows_usb_device_id` injection payloads |
| `t10.py` | archive bombs, zip-slip names, spoofed central directory, 14 container cases |
| `t12.py` | 20 000-iteration CFB and OVBA mutation fuzz (hang/alloc check) |
| `t13.py` | rate-limit exhaustion (A10-05) |
| `t14.py` | storage-scan path guard; CSV formula injection; PDF export |
| `t15.py` | stdlib tar header skip-time benchmark |
| `t16.py` | token rotation invalidates cookies/tickets |
| `t11.py` | file ACLs (`icacls`) and token-in-log check |
| `bandit` | `PYTHONUTF8=1 ..\venv\Scripts\python.exe -m bandit -r usb_analyzer -q -f json -o bandit.json` (the plain text run crashes on cp1252 because of the U+202E literal) |

`t10.py` product results (default `ScanLimits`): zip 1 GiB zeros -> `suspicious` 5.5 s (`zip_bomb_blocked`); 5000-member zip -> `partially_scanned` 1.9 s; 10-deep nested zip -> `partially_scanned` 0.1 s; spoofed 200 MiB zip with falsified sizes -> `unable_to_scan` 0.1 s; gzip 2 GiB -> `partially_scanned` 1.5 s; bz2/xz 512 MiB -> `suspicious` < 1 s; tar with `../`, absolute, `C:\`, symlink/hardlink names -> `zip_slip_path_traversal` flag, `suspicious`. `tar_declares_1TB`: see A10-06 (still running when this file was written; result appended in the final message if it completed).

Bandit: 1 HIGH (B613, false positive, A10-13), 2 MEDIUM (B608 at `quarantine.py:494,586` - placeholder-only / whitelisted-column SQL, verified safe), 15 LOW (B404/B603 list-argv subprocess, B101, B105 header-name constant). No shell=True anywhere.

## 4. Attacks that FAILED (defences evidenced)

Auth / session
- Mint session with no credentials / empty body / garbage ticket / wrong token -> 401 every time (`t2`).
- Ticket replay -> 401; 16 concurrent redemptions of one ticket -> exactly one 200, fifteen 401 (atomic `pop` under lock).
- Ticket redeemed after token rotation -> 401 (bound to token fingerprint). Old cookie after rotation -> 401. Empty token file -> 401.
- Cookie tamper: signature stripped, empty signature, `v1` prefix, legacy 3-part, truncated, extended expiry, altered issue time, upper-cased signature -> all 401. Leading-space cookie accepted (harmless, same cookie).
- Absolute TTL: renewal of a session 30 s from its absolute limit returns `expires_at` = `absolute_expires_at` = +30 s (cap kept).
- Renewal without Origin, with `http://evil.com`, `null`, or `Sec-Fetch-Site: cross-site` -> 401/403/403/403.
- CSRF: cookie without token -> 401; cookie1 + CSRF of session2 -> 401; `X-HTTP-Method-Override`, `text/plain` body tricks -> 401 (no override middleware exists).
- API token variants: whitespace/case changed -> 401; token in query string -> 401. Comparison is `hmac.compare_digest`.
- Every one of the 41 route entries enumerated: all non-allowlisted routes returned 401 unauthenticated; only `/`, `/favicon.ico`, `/health`, GET `/auth/session` (probe, mints nothing), POST `/auth/*` (credential-checked), `/docs`, `/redoc`, `/openapi.json`, `/assets/*` are open. No state-changing GET found.

Network guards
- Host: trailing dot, IPv6 mapped/long forms, userinfo, `@`, port 80/5173/99999/empty, decimal/hex/short IPv4, `0.0.0.0`, `[::]`, `testserver`, comma double host, NUL-encoded -> 421 (only `127.0.0.1:8000`, `localhost:8000` (any case), `[::1]:8000`, and the cosmetic `127.0.0.1:08000` / trailing-space forms pass, all loopback). `X-Forwarded-Host: evil.com` ignored (200, not trusted).
- Origin: wrong port, path, userinfo tricks, `127.0.0.1.evil.com`, `null`, `file://`, dev ports 5173, omitted port, `testserver` -> 403. CORS preflight from evil origin -> 403, no `Access-Control-Allow-Origin` ever emitted.
- `Sec-Fetch-Site: cross-site` on API -> 403 (only top-level navigation to non-API exempt).
- WebSocket: no Origin, evil Origin, `null`, bad Host, cross-site -> close 1008 before accept; no auth / garbage / wrong token -> 4401; token in query string or `Sec-WebSocket-Protocol` ignored (auth timeout 4401); 5 MB first frame -> 4401.
- Static: `/assets/../`, encoded and backslash traversal, drive-letter paths, `::$DATA` -> 404.
- CSP: inline-script SHA-256 recomputed from built `dist/index.html` equals the served `sha256-oPzyyy7CGPgqTzbigscIKxV1qz/eTkzgGvGtYtZcO0Q=`; no `unsafe-eval`, no `unsafe-inline` for scripts (only `style-src 'unsafe-inline'`, low), `frame-ancestors 'none'`, `base-uri 'none'`, `object-src 'none'`, `X-Frame-Options: DENY`, `nosniff`, CORP/COOP same-origin, no-store.
- Token file and DB ACLs: SYSTEM/Administrators/current user only; token not present in logs after auth traffic.

Quarantine
- `..` in source, outside-roots file, directory junction escape (`mklink /J`), vault dir, DB file, app-data file, system dirs -> all rejected. ADS source path and trailing-dot names work as normal files (no escape). Restore over an existing file -> refused, original preserved byte-for-byte. Restore with relative / `..` / nonexistent / vault / appdata / `C:\Windows\System32` (any case) / `C:\` / junction target -> rejected (only the `\\?\` and UNC forms in A10-01 slip through). Double restore -> 409; delete of restored record -> refused; tampered vault file -> `QuarantineIntegrityError`, record stays `quarantined`. Vault copy is `R,W,D` for SYSTEM/Admins/user only. Vault copy retained until restored copy is verified and committed (reviewed `restore_file` ordering). Symlink creation requires privilege on this host so symlink members were not executable here (reparse-point path covered by junction test).
- `POST /storage/scan` with `C:\Windows`, `C:\`, `\\?\C:\Windows`, `\\localhost\C$\Windows`, `..`, temp dir -> 403/400; empty request scans only enumerated USB volumes.

Database
- `../x`, `..\x`, absolute paths, `C:\...`, `a/b`, `\\?\` in backup filename -> 400. Corrupt, non-SQLite, future schema (999) -> 422 and live DB untouched (events count unchanged). A 50 GiB sparse file with a valid header did not blow up (staging uses the SQLite backup API, not a file copy). WAL-header-flag trick -> restored fine, no sidecar damage. Safety backup taken before every replace.
- Retention purge keeps survivors' stored hashes and records anchors (code read); `verify_chain` flags a post-restore tampered row (`valid: False`).
- SQL: every query that takes user input is parameterised (search uses `LIKE ? ESCAPE`, severity is an Enum, ids bound). The only f-string SQL is placeholder lists / whitelisted column names / `PRAGMA user_version = {int()}` (bandit B608 triaged).

Enforcement / HID / injection
- `is_valid_windows_usb_device_id` rejected: spaces+flags, `;`, `|`, backtick, `$()`, CR/LF, NUL, `%`, `^`, `..`, `/flag`, root hubs, non-USB prefixes, 300-char ids, extra segments. All commands are list-argv, no `shell=True` anywhere in the package. `POST /quarantine` with `x; calc`, `$(calc)`, `-Force`, space, `../../x` device ids -> 400.
- Keystroke privacy: Raw Input/evdev backends hash the scancode with a per-process random salt immediately (`detector.py:187-190`, `tracker.py:147-150`); only counts/timing leave the tracker (`distinct_keys`, cps, IKI). Nothing persisted, logged, or broadcast. (Code + grep; no live keyboard session was run.)
- Sysfs path built from a regex-validated port (`extract_linux_usb_port`, `_LINUX_PORT_RE`), not from raw ids.

Scanner
- No archive case produced `clean`; every failure mode produced `suspicious`/`partially_scanned`/`unable_to_scan`. 20 000 random CFB mutations and 20 000 OVBA mutations: worst parse 0.033 s / 0.02 s, no hang, no unexpected exception type. VBA regexes are linear (no nested quantifiers).
- Host-AV argv is a fixed list; clamav call uses `--` before the path.

Frontend / exports
- No `dangerouslySetInnerHTML`/`innerHTML`/`eval`/`window.open` in `code/frontend/src`; ticket is read from the URL fragment and removed with `history.replaceState` before the POST (`client.ts:95-116`); `toast_action`/`device_id` deep links only select a device (no state change) and are stripped; only theme/sidebar/sound preferences in `localStorage` (no token/ticket).
- CSV: forged events with `=cmd|...`, `+HYPERLINK`, `-2+3`, `@SUM`, tab-led, space-led payloads in device id, source, event type, path, flags, sha -> all emitted with leading `'` (`reports/common.py:535-559`); all "FILE" row cells wrapped. PDF export renders (200).

Process lifecycle
- `stop_service` verifies command line AND recorded create-time before killing a stored PID (`service.py`, `process_lifecycle.py`); heartbeat liveness uses `(pid, create_time)`.

Deployment (read-only review)
- Uninstall purge requires explicit `-PurgeData`, typed confirmation (or `-Force`), refuses drive roots/profile/system/app dir and non-`USBAnalyzer` dirs without marker files; Linux uninstall has equivalent guards. No secrets committed (`code/.env` is git-ignored, contains no credential variables; `git grep` for key/secret/private-key patterns found only code identifiers). Linux units are hardened (`NoNewPrivileges`, `ProtectSystem=strict`, empty capability set). Windows tasks run elevated by design.

## 5. Limits of this review

- No real hardware: pnputil/sysfs enforcement, Raw Input capture, HID lockout behaviour, USB volume enumeration and the real `.quar` write under a SYSTEM/elevated token were not exercised (dry-run only; protected-dir bypass shown against a stand-in directory, not `C:\Windows`).
- Installers (Inno Setup, PowerShell, `install.sh`, systemd, udev) were read, not executed. Linux code paths were not run (Windows host).
- Symlink creation needs a privilege this account lacks, so symlink members/targets were tested via junctions and by reading `_is_reparse_point` handling.
- Browser-side behaviour (CSP enforcement, history, cookie behaviour across ports) was not driven in a real browser; frontend assessed by source grep and the built bundle; WS/Host/Origin logic exercised via ASGI.
- Timing side channels of token comparison not measured (constant-time primitive used; by inspection).
- YARA-X scan timeout and the OS-level Defender/ClamAV path were not exercised.
- A further stray process (`t10.py`, PID 16092/18876, the 1 TiB tar case) is still running; the harness denied my kill. End it manually.
- Two stray `python.exe -` processes (PIDs 5592, 16004) created by my first malformed command remain; the harness denied my attempt to kill them. They are mine (venv python, started 20:23) and can be ended safely. Temp dirs `a10_*` under `%TEMP%` also remain.
