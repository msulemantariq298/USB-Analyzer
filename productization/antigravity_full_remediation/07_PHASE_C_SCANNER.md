# 07 — Phase C Storage Scanner & Detection Integrity Report

## Issues Addressed
- **`AUD-SCAN-001` (`A10-06`) — `code/usb_analyzer/storage_scanner/signatures.py`:**
  - Added `_BoundedStreamReader` (`<= 64 KiB` chunk cap, `ctx.stopped()` per-chunk checks, cumulative stream byte tracking, ratio bomb enforcement) and `_BoundedTarInfo` (capping PAX header count/bytes, GNU longname/longlink sizes, and sparse headers).
  - Wrapped gzip/bzip2/xz and TAR streams so oversized member skipping / declared 1 TiB bombs abort within budget (`archive_limit_exceeded`, `< 0.5s` on `64 MiB` `.tar.gz` with `0.05s` deadline).
  - Added `_check_tar_trailing_bytes()` verifying post-EOF framing so trailing corrupt TAR headers and corrupt trailers emit `corrupt_container_unscannable` instead of `"clean"`.
- **`AUD-SCAN-002` — `code/usb_analyzer/storage_scanner/{service,scanner}.py`:**
  - Removed `ScanClassification.EXCLUDED.value` from `StorageScanService._SAFE_AGGREGATES`; excluded `System Volume Information` paths now emit `WARNING` (`Scan Incomplete — Not Verified Clean` when `files_scanned == 0`, or partial-coverage warning when `files_scanned > 0`). Preserved Wave 1 `scan_store` persistence.
  - Switched `scanner.py` to `os.scandir()` + `dir_entry.stat(follow_symlinks=False)` counting `OSError`/`PermissionError` in `result.errors`, added `max_dir_depth: int = 64` + cycle checks, recorded NTFS ADS enumeration/read failures into `coverage.gaps`, and coordinated removable volume mount points vs directory junctions.
- **`AUD-SCAN-003` (`A10-11`) — `code/usb_analyzer/storage_scanner/{analyzer,scanner}.py`:**
  - Updated `_find_windows_defender_cli()` to search only trusted Defender installation directories (`%PROGRAMDATA%\Microsoft\Windows Defender\Platform\<parsed-numeric-semver-desc>\MpCmdRun.exe`, `%PROGRAMFILES%\Windows Defender\MpCmdRun.exe`), removing arbitrary `PATH` `shutil.which("MpCmdRun.exe")` lookup.
  - Surfaced `run_host_antivirus_scan()` failures (`error`/`timeout`/`unavailable`) as explicit coverage gaps in `scanner.py`.

## Verification (`scanner-detection-engineer`)
- `85 passed, 2 skipped in 5.87s` (`test_scanner_streaming.py`, `test_scanner_macros.py`, `test_storage_scanner.py`, `test_storage_scan_service.py`, `test_host_antivirus.py`; 2 skips due to Windows symlink privilege).
- `37 passed in 19.44s` (`test_scanner_archives.py`, `test_scanner_traversal.py`, `test_signatures.py`, `test_scanner_api.py`, `test_monitor_scan_persistence.py`).
- `ruff` & targeted `mypy` clean.
