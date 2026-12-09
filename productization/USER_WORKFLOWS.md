# USB Analyzer v0.2.0 — Operator User Workflows

This guide documents end-to-end operator workflows supported by the React console (`http://127.0.0.1:8000/`) with exact UI labels matching `code/frontend/src/components/`.

---

## 1. First-Run Onboarding & Safe Default Posture
- On clean installations, USB Analyzer starts in **`balanced`** policy mode (`USB_ANALYZER_CONSOLE_HID_SELF_PROTECT=true`), protecting attached desktop keyboards/mice from self-lockout at startup.
- When `0` events and `0` discovered devices are present, **Hardware Security Overview** renders **Ready to Monitor USB Endpoints** with quick buttons for **Capability Matrix** and **Configure Policy**.
- The topbar policy status badge (`.topbar-posture-pill`) remains visible across desktop (`1440px`) and mobile (`390px`) viewports without horizontal overflow.

## 2. Inspecting Connected Devices, UASP Drives & Spoof Alerts
1. Click **Refresh** (`#refresh-btn`) or **Scan USB Files** (`#scan-storage-btn`)—or let the monitor stream telemetry over WebSockets.
2. In **Hardware & Files -> Devices**, click **Inspect** to open **Device Forensic Inspection** (`DeviceInspectionDialog`) showing canonical USB parent ID, VID/PID, serial state (`synthesized` vs factory serial vs `serial_omitted_or_placeholder`), and mounted child volumes (including UASP `SCSI\DISK` and `USBSTOR`).
3. If any device action fails on the backend, **Device Forensic Inspection** stays open with an inline error banner instead of silently dismissing context.
4. Click **Let It Run**, **Block Device** (uses `pnputil` + `cfgmgr32` verification on elevated Windows, or `sysfs` `authorized=0` on Linux), **Authorize & Whitelist** (pre-fills **Add Trusted Device** while keeping `"N/A"` serials empty), or **Rescan Volume**.

## 3. Scanning Removable Storage & Handling Unscannable Containers
1. Click **Scan USB Files** (`#scan-storage-btn`) to scan verified mounted non-reparse removable volumes outside `SYSTEMDRIVE`.
2. In **Hardware & Files -> Files**, click **Inspect** to open **File Forensic Inspection** (`FileForensicDialog`), showing `0–100` risk score, SHA-256/MD5, Shannon entropy, matched YARA-X rules (`21` rules), magic-byte detection, archive members (`.zip`/`.tar`/`.tgz`/OOXML), ISO-9660 `CD001`, NTFS ADS flags, and responsive `.table-responsive` factor tables.
3. Password-protected/corrupted `.zip`/`.tar` containers and `.iso`/`.img` images classify explicitly as **`unable_to_scan`** / **`partially_scanned`** instead of `0/100 SAFE`.

## 4. Isolating & Cross-Drive Restoring Quarantined Artifacts
1. Click **Isolate** in the Files table or **Isolate to Quarantine** inside **File Forensic Inspection** (`audit_only` mode refuses mutations cleanly with HTTP `403`). Once isolated, repeated **Isolate** actions for already-quarantined items are disabled.
2. In **Quarantine Vault**, click **Restore** to open **Restore Quarantined Artifact?**. Leave **Alternate Removable USB Directory (Optional Cross-Drive Restore)** blank to restore to the original path, OR enter a mounted removable USB directory path (`target_dir`) if the drive remounted on a new drive letter/mount point (symlinks/reparse points and host drives remain rejected). Click **Verify SHA-256 & Restore**, or use **Delete** (**Delete Quarantined Artifact? -> Permanently Delete**) to purge `.quar` artifacts.

## 5. Theme Accessibility, Backups, Retention & Forensic Exports
- **Dark / Light / System Theme**: Under **Settings -> Appearance & Color Scheme**, select **`System Default`**, **`Light`**, or **`Dark`**. Preference persists across tabs via `localStorage` and updates Chart.js axes/legends cleanly.
- **SQLite Backups & Retention**: Click **Backup DB** / **Verify Chain** on Overview, OR open **Settings -> Database Integrity, Retention & Recovery** to trigger **Verify Event Chain**, **Create SQLite Backup**, **Prune Events Older Than (Days):** -> **Purge Old Events**, or **Restore** an entry under **Available SQLite database backups**. Note: when stored events exceed `10,000`, Overview renders the **Telemetry Summary Window Active** notice explaining that KPI counters span full DB history via `get_summary_counts()`.
- **Authenticated Exports**: Click **Export -> CSV Export**, **JSON Export**, or **PDF Report** (or use export buttons in **Settings**) to execute authenticated `fetch()` + `X-CSRF-Token` Blob downloads cleanly.
