# 10 — Phase H Frontend Workflows, Contracts & Accessibility Report

## Issues Addressed (`frontend-ux-engineer`)
- **`AUD-FE-001` & `A11-01` (Contracts, Modal Dismissal & Workflows):**
  - Decoupled modal dismissal from background `refreshAll()` / `refreshCoreData()` across `App.tsx` mutation handlers.
  - Added `SummaryDevice.enforcement_status`, updated `status.ts`, removed unused `VolumePresence` (`types/api.ts`), removed phantom `device_class` (`WhitelistDialog`, `WhitelistPolicyCard`, `DeviceInspectionDialog`), and fixed `FileForensicDialog` footer close to clear `isolateError`.
  - Fixed `InspectionSection` `alreadyQuarantined` (requires strict 64-hex SHA-256 and excludes unreadable/empty hashes), disabled `Isolate` on unreadable/`unable_to_scan` rows, aligned C4 risk labels (`UNTRUSTED`/`SUSPICIOUS`/`HIGH`/`CRITICAL`), removed redundant mount `getStorageResults`, reset `eventsPage` on retention purge, added `AbortController` to `handleRangeChange`, prevented WS overwrite of open `threatDecision`, expanded Quarantine filter tabs (`pending`/`restoring`/`failed`), removed `countOpenModals`, and added `ResizeObserver` to `.seg-glider`.
- **UI Security Wiring (`AUD-SEC-002`, `AUD-SEC-003`, `AUD-SEC-004`, `AUD-DB-002`, `AUD-DB-003`):**
  - Updated `QuarantineConfirmDialog.tsx` & `quarantine-and-backup.test.ts` to reject all `\\` and `//` UNC/network/device paths and format `threat_classification`.
  - Wired `confirm_console_hid` (`409 console_hid_confirmation_required`) confirmation prompt in `DeviceInspectionDialog` & `ThreatAlertDecisionDialog`.
  - Wired WS first-frame `{ type: "auth", csrf_token }` handshake in `useTelemetryWebSocket.ts` and `Log Out` actions in `Topbar` / `SettingsDialog` (`POST /api/v1/auth/logout`).
  - Wired `DatabaseRestoreResponse` (`chain_valid`, `broken_event_ids`, `anchored_gaps`) into `BackupResultDialog` and synced backup filename validation (`format.ts`).
- **`A11-12` Copy & `AUD-FE-002` Accessibility:**
  - Replaced misleading `"Verified and authorized..."`, `"Real-Time Threat Decision"`, blanket `pushToast` titles, `OverviewSection` offline `<ShieldCheck />`, and `MitreMatrixDialog` capability overclaims.
  - Upgraded `console.css` contrast tokens to `>= 3:1` (light & dark), fixed WCAG 2.5.3 Label-in-Name in `InspectionSection` / `WhitelistPolicyCard`, added `inert` to `#app-main-wrap` when mobile drawer opens, wrapped raw `<pre>`/`WhitelistPolicyCard` in `ScrollRegion` (`tabIndex={0}`), restored `<fieldset>`+`<legend className="visually-hidden">` on `.time-range-switcher`, observed child buttons in `ResizeObserver`, and disabled motion (`false` / `"none"` / `0ms` transitions + `.toast-progress` animation) when `prefers-reduced-motion: reduce` matches (`ActivityTimelineCard`, `OverviewSection`, `console.css`).

## Verification (`code/frontend/`)
- `npx tsc --noEmit` -> Exit `0`
- `npx biome check src` -> Exit `0` (`39` files)
- `npx vitest run` -> Exit `0` (`8` files, **`123 passed`**)
- `npm run build` -> Exit `0` (`1,627` modules built into `code/usb_analyzer/api/static/dist/`, `74` files SHA-256 matched)
