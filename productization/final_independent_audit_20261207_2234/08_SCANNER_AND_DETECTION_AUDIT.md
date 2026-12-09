# 08 — Storage Scanner, YARA-X, IOCs, Archives, and Detection Audit

## 1. Engine Specifications & Exact Inventories (`HEAD c1f5693`)

- **YARA-X Rule Inventory (`SignatureEngine`, `signatures.py`, `rules/usb_malware.yar`):**
  - `usb_malware.yar`: **20** named rules (all 18 baseline rules preserved + `Credential_Dumping_Tool_Reference`, `Macro_AutoExec_Suspicious_Call`).
  - `_BUILTIN_YARA_SOURCE` (`signatures.py:111-149`): **3** built-in heuristics (`Double_Extension_Masquerade`, `RTLO_Character_Spoof`, `Disguised_PE_Executable`).
  - `_INDICATOR_YARA_SOURCE` (`153-171`): **1** internal indicator accumulator (`USB_Indicator_Tokens`, excluded from public `get_rule_inventory()`).
  - **Public `rule_count` / `rules_evaluated` = `23`**, total compiled YARA-X rules = **24**, `rule_set_version = 987e38ed3fd1be54f4f5b3dc094202616c5472779e80fb429924e9c2715d0a78`.
- **Hash IOC Inventory (`rules/malware_hashes.txt`):** **13 lines** (`6` comments/headers, **7** unique non-comment hashes: `5` SHA-256 + `2` MD5). `SignatureEngine.known_hashes` = **7**.
- **Default `ScanLimits` (`core/config.py:140-169`, `analyzer.py:180-203`):**
  `window_bytes = 1 MiB`, `overlap_bytes = 64 KiB`, `full_buffer_bytes = 16 MiB`, `max_file_bytes = 1 GiB`, `file_time_budget_seconds = 300.0`, `yara_timeout_seconds = 30`, `max_files = 100,000`, `analysis_limit = 1,000`, `archive_max_members = 512`, `archive_max_total_bytes = 128 MiB`, `archive_max_member_bytes = 32 MiB`, `archive_max_ratio = 100.0`, `archive_max_depth = 3`, `archive_max_central_directory_entries = 65,535`, `ads_max_streams = 16`, `scan_authenticode_check = True`, `host_av_scan_enabled = False`.

---

## 2. Verified Detection & Resource Hardening Gains (`ISS-DET-01`, `ISS-DET-02`)

1. **Large-File Sliding Window (`>5 MiB` blind spot fixed):** Files `> 16 MiB` stream in `1 MiB` windows with `64 KiB` overlap up to `1 GiB`, threading `scan_window_offset` and file-level `file_is_pe` across windows and accumulating cross-window PE indicators (`USB_Indicator_Tokens`). Multi-GB ISOs cap hashing/scanning at `1 GiB` and mark `coverage.complete = False` (`FLAG_CONTENT_PARTIAL` + `FLAG_DISK_IMAGE`, never `clean`).
2. **Pure-Python MS-OVBA Macro Inspection (`analyzer.py:1144-1465`):** Extracts and decompresses `vbaProject.bin` from OOXML (`.docm`/`.xlsm`) and MS-CFB/OLE streams (`8 MiB` decompression cap), scanning UTF-8 source with YARA-X and `inspect_vba_source()`.
3. **ZIP & Standalone Compression Protections (`signatures.py:1073-1196, 1272-1299`):** Preflights EOCD/Zip64 counts (`65,535`) and CD size (`64 MiB`), flags ZipSlip without extracting to disk, checks declared bomb ratios + `_GuardedReader`, marks encrypted/unsupported archives `unable_to_scan`, and streams `.gz`/`.bz2`/`.xz` boundedly.
4. **PE API False-Positive Calibration & Authenticode (`analyzer.py:75, 746, 957-1024`):** Non-confirmed heuristic/PE hits cap at `HEURISTIC_SCORE_CAP = 79` (`suspicious`, not `confirmed_malicious`); complete PE files invoke offline Windows `WinVerifyTrust` (`metadata["authenticode"]`, evidence-only).
5. **Bidi Safety (`A10-13`):** `scanner.py:364` uses named escape `"\N{RIGHT-TO-LEFT OVERRIDE}"`; zero literal Bidi chars remain (`bandit -ll` passes).

---

## 3. Critical & Medium Detection / Resource Vulnerabilities (`AUD-SCAN-001..003`)

### 3.1 `AUD-SCAN-001` (`A10-06`) — TAR Resource Exhaustion & Corrupt Header False-`clean`
- **Source (`signatures.py:1198-1270`):** `_inspect_tar` wraps input with `tarfile.open(..., mode="r|*")` and iterates `tf.next()`.
  1. **No Per-Chunk Deadline in Skip Path:** When a member stops at `archive_max_member_bytes` (`32 MiB`) or is skipped (`not member.isfile()`), `tf.next()` invokes CPython `tarfile._Stream.seek()` reading 10 KiB chunks with **no `time.monotonic()` `Deadline` check, no `CancelToken`, no budget check, and no `_GuardedReader` compression ratio limit**. **Reproduced (`probe_3`):** A bounded `64 MiB` `.tar.gz` with `file_time_budget_seconds=0.05` took **`12.179s` (~243x over budget)** inside `tf.next()`.
  2. **No Pre-Check of Declared `member.size` & Long/PAX Allocation:** `member.size` is not checked against limits before `tf.extractfile(member)` / `tf.next()`; CPython `_proc_gnulong`/`_proc_pax` allocate `self._block(self.size)` in RAM on large `L`/`K`/`x`/`g` headers before returning to caller. `_proc_gnusparse_10` `ValueError` is uncaught at line `1230`.
  3. **Trailing Corrupt TAR Header Classifies `clean`:** Because `tarfile` `mode="r|*"` uses `ignore_zeros=False`, `tf.next()` treats `InvalidHeaderError`/`TruncatedHeaderError` after `>=1` valid entry as EOF returning `None`. **Reproduced (`probe_3`):** `a.txt` + trailing `GARBAGE!` classified as **`"clean"`, `flags=[]`, `scan_notes=[]`**.

### 3.2 `AUD-SCAN-002` — `System Volume Information` Excluded-Dir Bypass & Error Accounting Gaps
- **`IGNORED_SYSTEM_DIRS` + `_SAFE_AGGREGATES` (`scanner.py:87-96, 597-600`, `service.py:44, 479, 498-511`):**
  - Creating a folder named `System Volume Information` (or `$RECYCLE.BIN`, `.Trashes`, etc.) at **any depth** on a USB drive skips its contents.
  - `ScanResult.classification` evaluates `"excluded"`, **yet `StorageScanService._SAFE_AGGREGATES` includes `ScanClassification.EXCLUDED`**, emitting **`verdict="SAFE"`, `severity=INFO`, `action_taken="Verified Clean"`** (`probe_7` reproduced).
- **Additional Coverage / Integrity Gaps:**
  - `scanner.py:604-607`: `OSError` on `entry.is_dir()`/`_is_reparse_point` omits `"kind":"directory"` & `WinError 225`, allowing `ScanResult.classification == "clean"`.
  - `_container_kind` (`signatures.py:467-495`) has no extension fallback for `.gz`/`.bz2`/`.xz`/`.docx` without magic bytes; `signatures.py:735-738` swallows `read(1)` error at cap (`complete=True`).
  - Nested 0-byte archives check `archive_max_members` per container (`512`), not globally across nested containers.
  - **ADS gaps (`scanner.py:779-813`):** Skips directory ADSs, ignores `WinError 225` (maps OS-blocked ADS to `suspicious` gap instead of `confirmed_malicious`), omits ADS `entropy` checking (`FLAG_HIGH_ENTROPY`), and uses `size_hint=0` (`full_mode=True`).
  - **Manifest & Volume Mount Split (`service.py:182-183, 217, 237, 345-353`, `scanner.py:922, 942-946`):** Process-local `_volume_manifests` (.casefold keys vs `_active_scans` `.resolve()` keys) diverges between API & Monitor; `check_and_reschedule` mutates `_volume_manifests` *before* verifying `schedule()` didn't drop the task; `_is_reparse_point` rejects Windows NTFS folder mounts.

### 3.3 `AUD-SCAN-003` (`A10-11`, `ISS-FUT-01`) — Host AV Binary Discovery
- `analyzer.py:913-918` `_find_windows_defender_cli` calls `shutil.which("MpCmdRun.exe")` **before** `%ProgramFiles%` / `%ProgramData%` (allowing local `PATH` binary planting when `host_av_scan_enabled=True`), and lines `869-903` have **0%** automated test coverage. (`clamscan` `--` arg IS fixed at line `883`.)
