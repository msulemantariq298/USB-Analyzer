# 09 — Frontend React Application, Workflows, UX, and Accessibility Audit

## 1. Frontend Build & Test Tooling Status

- Stack: React `19.x`, TypeScript `~5.7.3` (`5.9.3` installed), Vite `6.2.0` (`6.4.6` installed), Biome `1.9.4`, Chart.js `4.4.8`, Lucide `0.475.0`, bundled offline Fontsource Montserrat + JetBrains Mono (`0` external CDN requests).
- `npx biome check src` passed cleanly (`38` files, exit `0`).
- Offline `vite build --outDir <scratch>` succeeded (`1,626` modules, exit `0`), producing all `74` files matching tracked `code/usb_analyzer/api/static/dist/` (`71` exact SHA-256 + `3` LF-vs-CRLF git checkout text diffs on `index.html`/`.css`/`.js`).
- **Tooling Blocker (`AUD-TEST-001`):** `code/frontend/node_modules` lacks `vitest`, `@testing-library/react`, `@testing-library/dom`, and `jsdom` declared in `package.json`/`package-lock.json`, causing `npx tsc --noEmit` to fail (`exit 2`, `21` missing-module errors in test files) and `npx vitest run` to fail offline (`exit 1`).

---

## 2. Remediations Verified Present vs Open Functional Bugs (`AUD-FE-001`)

### What Was Genuinely Fixed (`VERIFIED_PASS`)
- **`NEW-06` 12s Input Reset, Async Race & Glider:** `WhitelistDialog.tsx` (`L67-77, 197-265`) tracks `wasOpenRef`, `loadSeqRef`, `dirtyRef`, and uses `requestAnimationFrame` + `ResizeObserver` so `12s` polls no longer wipe typed input or collapse `.seg-glider` to `opacity: 0`. *(Note: `InspectionSection.tsx:275-292` and `ActivityTimelineCard.tsx:163-180` still lack `ResizeObserver` on sidebar collapse/badge count changes.)*
- **`ModalDialog.tsx` & 5 Wrappers (`ISS-UI-03`):** `useRetainedValue` (`L65-72`) keeps `<dialog>` mounted during close so `dialog.close()` and `resolveFocusTarget` restore opener focus cleanly across chained modals.
- **`ToastStack.tsx`:** Uses `popover="manual"` + `showPopover()`/`hidePopover()` + `MODAL_LAYER_EVENT` so toasts render above `<dialog>` top layer without losing position. *(Caveat: modal `showModal()` makes background toasts non-interactive for pointer clicks; `ToastCard` pauses timer on hover only, not keyboard focus.)*
- **`FileForensicDialog` C4 Schema Bindings (`NEW-12` UI part):** `describeMatch` / `formatMatchedPatterns` (`L23-53, 328-354`) bind `tactic`, `severity`, `description`, `source`, `confidence`, and `matched_patterns` (`identifier`, hex `offset`, `length`), with legacy fallback.
- **Session / WS / Search Races (`ISS-UI-05`, `client.ts`, `useTelemetryWebSocket.ts`):** `WS 1008` stops in `"forbidden"` state; `4401` attempts single session renewal + reconnect backfill; single-flight `sessionPromise` + `csrfToken === tokenAtSend` guard prevents `401` stampedes across `runCoreRefresh`; monotonic `eventsSeqRef` + 180ms `AbortController` prevents search overwrite; `?toast_action=` strips query params via `replaceState` and never mutates without click; `ClearLogConfirmDialog`, `DeviceInspectionDialog`, `SettingsDialog`, and `BackupResultDialog` cleanly confirm actions (`ConfirmActionDialog`) and display errors/integrity badges.

### Open Functional & Contract Defects (`AUD-FE-001`, `AUD-SEC-002`, `AUD-DOC-001`)
1. **Modal Closure Awaits `refreshAll()` (`A11-01`):** Every modal handler in `App.tsx` (`716, 729, 806, 862, 887, 901, 912, 973, 1002`) awaits `refreshAll()` / `refreshCoreData()` (which triggers `11` parallel HTTP calls including full-table `verifyEventsIntegrity()`) *before* `onClose()`, stalling dialog dismissal and risking E2E 5s timeout failures.
2. **`QuarantineConfirmDialog` UNC Regex Mismatch (`A10-01`):** `QuarantineConfirmDialog.tsx:40` permits `^\\\\[^\\]+\\[^\\]+` (`\\server\share`, `\\localhost\C$`, `\\?\`, `\\.\`), whereas backend `quarantine.py:150-152` rejects ALL leading `\\` paths with `HTTP 400` (`target_dir_not_local`); dialog hint omits Windows local-drive-only requirement, and `:169` prints raw `threat_classification` (`"high_suspicious"`).
3. **Phantom `device_class` Input & Column (`WhitelistDialog`, `WhitelistPolicyCard`, `DeviceInspectionDialog`):** `#wl-device-class` is still collected, prefilled, displayed (`Class: ...`), and submitted (`WhitelistDialog.tsx:55,583-599`; `types/api.ts:438`), then silently dropped by backend `WhitelistEntry` (`policy/models.py:82-92`).
4. **`FileForensicDialog` Error State Leak (`L119, 129`):** Footer `Close` and `View Host USB Device` call prop `onClose()` directly instead of `ModalDialog`'s wrapper, preserving stale `isolateError` banners across reopen.
5. **Unreadable `"(unreadable)"` / Empty SHA-256 Bug (`InspectionSection.tsx:936-942, 1075-1092`, `App.tsx:1345-1355`):** `alreadyQuarantined` matches `f.sha256` without requiring 64-hex (`"(unreadable)"`, `"(locked by OS Antivirus)"`, or colliding empty-file SHA-256 `e3b0c442...`), and `"Isolate"` remains enabled for unreadable `score=20` entries (`"unable_to_scan"`).
6. **`/summary` Contract Drop & `"untrusted"` Badge Collapse:** Backend `/summary` (`api/main.py:864-878`) omits `enforcement_status` on `SummaryDevice`, forcing `status.ts:175-186` to map `"Isolated"`, `block_requires_reboot`, `block_pending`, and `unavailable` to **`"unverified"`**. On the Files tab (`InspectionSection.tsx:962-972`), `"untrusted"` (`score>=20`) renders as `"SUSPICIOUS"`, and `"suspicious"` >=50/>=80 renders `"HIGH"`/`"CRITICAL"` instead of matching C4 labels. `VolumePresence` (`types/api.ts:73`) is unused.
7. **Misleading Copy (`A11-12` / `AUD-DOC-001`):** `InspectionSection.tsx:152` (`"Verified and authorized peripherals"`), `App.tsx:1379` & `ThreatAlertDecisionDialog.tsx:109` (`"Real-Time Threat Decision"`), `pushToast` default titles (`App.tsx:260-266`: `"Verified Safe"`, `"Threat Intercepted"` on error toasts, `"Containment Alert"` on whitelist revocation/delete), `MitreMatrixDialog.tsx:17-24, 90` (`combineCapabilityStates` inflates `"Partial"` when primary control is `INACTIVE`/`UNAVAILABLE` & labels `T1027` rules as `"active YARA-X rules"` even when `yara_x_active=False`), and `OverviewSection.tsx:424-430, 626` (renders `<ShieldCheck />` on `"API Unreachable"`/`"Awaiting Data"` & leaves stale cached capability subtext when offline).

---

## 3. UI/UX, State & Accessibility Contrast Gaps (`AUD-FE-002`)

| Area | Exact Reference | Defect / Measurement |
| :--- | :--- | :--- |
| **WCAG 1.4.11 UI Contrast `<3:1`** | `console.css:2853-2880, 2771, 1038, 777, 2323-2351`; `OverviewSection.tsx:128` | Dark Settings checkbox checked fill & `:focus-visible` = **`2.07:1`**; unchecked borders = **`2.01-2.28:1`** (dark) / **`2.62:1`** (light); `.form-input`/`select` borders = **`2.23-2.62:1`**; `.search-input` = **`1.23-1.27:1`**; dark metric bars = **`1.77:1`** (`.fill-blue`) & **`2.24:1`** (`.fill-danger`); empty donut = **`2.21:1`**; `--purple` tokens un-themed in dark mode. |
| **WCAG 2.5.3 Label-in-Name** | `InspectionSection.tsx:456-470`; `WhitelistPolicyCard.tsx:51-70` | Visible `"Verdict: All"` / `"Policy: Enforce"` omitted/broken inside `"Filter by security verdict: All Verdicts"` / `"Security policy mode: Enforce Mode"` `aria-label`s. |
| **Mobile Focus Containment** | `App.tsx:1113`; `CommandSidebar.tsx:60-84` | Collapsed `<aside>` uses `inert`, **but `#app-main-wrap` is not `inert`** while mobile drawer overlay (`mobileOpen`) is open, letting Tab escape behind the backdrop. |
| **Keyboard Scroll Regions** | `WhitelistPolicyCard.tsx:84`; `DeviceInspectionDialog.tsx:511` | Do not use `ScrollRegion` / `tabIndex={0}` (while `InspectionSection` and `Dialog` tables do). |
| **Reduced Motion (`prefers-reduced-motion`)** | `ActivityTimelineCard.tsx:65-118` | Chart.js line chart omits `animation: false` under reduced motion (unlike `OverviewSection.tsx:140` & `console.css:3493`). |
| **Minor State / Request Bugs** | `App.tsx:519, 611-617, 1002, 1030-1038`; `ModalDialog.tsx:26` | Redundant `getStorageResults` on mount; `handlePurgeRetention` fails to reset `eventsPage=0`; `handleRangeChange` lacks abort/sequence guard; `handleWsFrame` overwrites open `threatDecision`; unused `countOpenModals` export; `Quarantine` filter omits `pending`/`restoring`/`failed`. |

---

## 4. Section 11 Operator Status Distinguishability Check

| Required State | Distinguishable Clearly? | Notes |
| :--- | :---: | :--- |
| Detected / Suspected / Verified | `PARTIAL` | Files tab overrides `"untrusted"` -> `"SUSPICIOUS"`, `"Safe"` subtitle still says `"Verified"`, toasts default `"Verified Safe"`. |
| Scanning / Completed / Incomplete / Failed | `VERIFIED_PASS` | Distinct `partially_scanned`, `unable_to_scan`, `cancelled`, `error` pills & coverage gaps (`InspectionSection`, `FileForensicDialog`, `status.ts`). *(Minor: empty-file/unreadable `Isolate` bug.)* |
| Quarantined / Quarantine Failed | `PARTIAL` | `QUARANTINED`/`RESTORED`/`DELETED` pills exist; filter tabs omit `pending`/`restoring`/`failed` (`All` shows them). |
| Blocked / Block Requested / Enforcement Confirmed / Unavailable | `PARTIAL` | `/devices/block` & Devices tab preserve `EnforcementStatus`; **`/summary` strips `enforcement_status`** collapsing statuses into `"unverified"`, PDF `"Ports isolated"` overclaims. |
| Device Disconnected / Identity Uncertain | `PARTIAL` | Disconnected/spoof statuses exist; `VolumePresence` contract unused (`contracts.py:184`). |
| Restore Pending / Completed / Failed | `VERIFIED_PASS` | `QuarantineState` transitions (`restoring` -> `restored` / `failed`) exist in `status.ts` & DB; visible under `All` filter. |
