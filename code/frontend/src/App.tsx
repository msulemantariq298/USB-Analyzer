import { AlertTriangle, RefreshCw, ShieldAlert, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  ApiError,
  type SessionStatus,
  apiClient,
  isAbortError,
  isConsoleHidConfirmationError,
} from "./api/client";
import { ActivityTimelineCard } from "./components/ActivityTimelineCard";
import { type ActiveNavSection, CommandSidebar } from "./components/CommandSidebar";
import {
  InspectionSection,
  type InspectionTab,
  type VerdictFilterValue,
} from "./components/InspectionSection";
import { OverviewSection } from "./components/OverviewSection";
import { ToastStack } from "./components/ToastStack";
import { Topbar } from "./components/Topbar";
import { WhitelistPolicyCard } from "./components/WhitelistPolicyCard";
import { BackupResultDialog } from "./components/dialogs/BackupResultDialog";
import { ClearLogConfirmDialog } from "./components/dialogs/ClearLogConfirmDialog";
import { DeviceInspectionDialog } from "./components/dialogs/DeviceInspectionDialog";
import { FileForensicDialog } from "./components/dialogs/FileForensicDialog";
import { MitreMatrixDialog } from "./components/dialogs/MitreMatrixDialog";
import { QuarantineConfirmDialog } from "./components/dialogs/QuarantineConfirmDialog";
import { SettingsDialog } from "./components/dialogs/SettingsDialog";
import { ThreatAlertDecisionDialog } from "./components/dialogs/ThreatAlertDecisionDialog";
import { WhitelistDialog, type WhitelistPrefill } from "./components/dialogs/WhitelistDialog";
import { useTelemetryWebSocket } from "./hooks/useTelemetryWebSocket";
import type {
  ActivityAnalyticsResponse,
  ActivityTimeRange,
  AuditLogRecord,
  DatabaseBackupResponse,
  DatabaseRestoreResponse,
  DeviceEvent,
  EventsIntegrityResponse,
  FileAnalysisRecord,
  FileScanSummary,
  HealthResponse,
  PolicyMode,
  PolicyStatusResponse,
  QuarantineRecord,
  QuarantineStatus,
  ScannerRulesResponse,
  SummaryResponse,
  SystemCapabilities,
  ThemePreference,
  ToastItem,
  WhitelistEntry,
  WsNotificationPayload,
  WsTelemetryFrame,
} from "./types/api";
import {
  getFileVolumePath,
  isFileAlreadyQuarantined,
  normalizePolicyMode,
  prefersReducedMotion,
  resolveFullSourcePath,
  soundEngine,
} from "./utils/format";
import {
  deviceActionOutcome,
  isConfirmedBlocked,
  resolveDeviceEnforcement,
  summarizeScanGaps,
} from "./utils/status";

const SIDEBAR_STORAGE_KEY = "usb_analyzer_sidebar_collapsed";
const SOUND_STORAGE_KEY = "usb_analyzer_sound_enabled";
const THEME_STORAGE_KEY = "usb_analyzer_theme";
const EVENTS_PAGE_SIZE = 50;

function readInitialThemePreference(): ThemePreference {
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === "light" || raw === "dark") return raw;
  } catch {
    // Ignore storage access failure
  }
  return "system";
}

function applyThemePreference(pref: ThemePreference, persist = true): void {
  try {
    if (persist) {
      if (pref === "system") {
        window.localStorage.removeItem(THEME_STORAGE_KEY);
      } else {
        window.localStorage.setItem(THEME_STORAGE_KEY, pref);
      }
    }
  } catch {
    // Ignore storage access failure
  }
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (pref === "light" || pref === "dark") {
    meta?.setAttribute("content", pref);
    document.documentElement.dataset.theme = pref;
  } else {
    meta?.setAttribute("content", "light dark");
    document.documentElement.removeAttribute("data-theme");
  }
}

/**
 * Notification deep links (`?toast_action=allow|block&device_id=...`) only identify a
 * device; they never perform the action (no state change from a GET/URL, contract C2).
 */
export interface NotificationDeepLink {
  action: "allow" | "block" | "inspect" | null;
  deviceId: string | null;
}

export function readNotificationDeepLink(search: string): NotificationDeepLink | null {
  const params = new URLSearchParams(search);
  const rawAction = params.get("toast_action");
  const deviceId = (params.get("device_id") || params.get("inspect_device") || "").trim() || null;
  if (!rawAction && !deviceId) return null;
  const action =
    rawAction === "allow" || rawAction === "block"
      ? rawAction
      : rawAction === "inspect" || (!rawAction && deviceId)
        ? "inspect"
        : null;
  return { action, deviceId };
}

function stripNotificationParams(): void {
  try {
    const url = new URL(window.location.href);
    for (const key of ["toast_action", "device_id", "inspect_device"]) {
      url.searchParams.delete(key);
    }
    const search = url.searchParams.toString();
    window.history.replaceState(
      window.history.state,
      document.title,
      `${url.pathname}${search ? `?${search}` : ""}${url.hash}`,
    );
  } catch {
    // History API unavailable
  }
}

function isMobileViewport(): boolean {
  return typeof window !== "undefined" && window.innerWidth <= 1024;
}

export function defaultToastTitle(severity: ToastItem["severity"]): string {
  switch (severity) {
    case "safe":
      return "Action Complete";
    case "danger":
      return "Error";
    case "warning":
      return "Warning";
    default:
      return "Notice";
  }
}

function formatApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

export function App() {
  const [sessionReady, setSessionReady] = useState(false);
  const [sessionStatus, setSessionStatus] = useState<SessionStatus>(() =>
    apiClient.getSessionStatus(),
  );
  const [apiOnline, setApiOnline] = useState(true);
  /** Last core refresh failure; a failed call must never render as "no data". */
  const [coreLoadError, setCoreLoadError] = useState<string | null>(null);
  const [eventsError, setEventsError] = useState<string | null>(null);

  // Core state backed 100% by FastAPI Wave 2 endpoints
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [summary, setSummary] = useState<SummaryResponse | null>(null);
  const [capabilities, setCapabilities] = useState<SystemCapabilities | null>(null);
  const [analytics, setAnalytics] = useState<ActivityAnalyticsResponse | null>(null);
  const [activeRange, setActiveRange] = useState<ActivityTimeRange>("1h");
  const [policyMode, setPolicyMode] = useState<PolicyMode>("enforce");
  const [policyStatus, setPolicyStatus] = useState<PolicyStatusResponse | null>(null);
  const [whitelist, setWhitelist] = useState<WhitelistEntry[]>([]);
  const [integrity, setIntegrity] = useState<EventsIntegrityResponse | null>(null);

  // Paginated Events (/api/v1/events)
  const [events, setEvents] = useState<DeviceEvent[]>([]);
  const [eventsTotalCount, setEventsTotalCount] = useState(0);
  const [eventsPage, setEventsPage] = useState(0);
  const [eventTypeFilter, setEventTypeFilter] = useState("");

  // Storage Scanner (/api/v1/storage/results + /api/v1/scanner/rules)
  const [fileScans, setFileScans] = useState<FileScanSummary[]>([]);
  const [fileAnalyses, setFileAnalyses] = useState<FileAnalysisRecord[]>([]);
  const [scannerRules, setScannerRules] = useState<ScannerRulesResponse | null>(null);

  // Quarantine Vault & Audit Trail
  const [quarantineRecords, setQuarantineRecords] = useState<QuarantineRecord[]>([]);
  const [quarantineStatusFilter, setQuarantineStatusFilter] = useState<"all" | QuarantineStatus>(
    "all",
  );
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);

  // Navigation, filters & UI state
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => {
    if (isMobileViewport()) return true;
    try {
      return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === "1";
    } catch {
      return false;
    }
  });
  const [mobileViewport, setMobileViewport] = useState<boolean>(() => isMobileViewport());
  const [activeSection, setActiveSection] = useState<ActiveNavSection>("overview");
  const [activeTab, setActiveTab] = useState<InspectionTab>("devices");
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilterValue>("all");
  const [searchTerm, setSearchTerm] = useState("");
  const [soundEnabled, setSoundEnabled] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SOUND_STORAGE_KEY) !== "0";
    } catch {
      return true;
    }
  });
  const [themePreference, setThemePreference] = useState<ThemePreference>(() =>
    readInitialThemePreference(),
  );
  const [dismissedBlockedSignature, setDismissedBlockedSignature] = useState<string | null>(null);

  // Busy flags
  const [scanningStorage, setScanningStorage] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [backupBusy, setBackupBusy] = useState(false);

  // Modals / Dialogs
  const [inspectDeviceId, setInspectDeviceId] = useState<string | null>(null);
  const [inspectFile, setInspectFile] = useState<FileAnalysisRecord | null>(null);
  const [quarantinePrompt, setQuarantinePrompt] = useState<{
    record: QuarantineRecord;
    action: "restore" | "delete";
  } | null>(null);
  const [clearLogOpen, setClearLogOpen] = useState(false);
  const [threatDecision, setThreatDecision] = useState<{
    deviceId: string;
    title: string;
    message: string;
    initialConsoleHidConfirm?: boolean;
  } | null>(null);
  const [whitelistModalOpen, setWhitelistModalOpen] = useState(false);
  const [whitelistPrefill, setWhitelistPrefill] = useState<WhitelistPrefill | null>(null);
  const [mitreOpen, setMitreOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [backupModalData, setBackupModalData] = useState<DatabaseBackupResponse | null>(null);
  const [restoreModalData, setRestoreModalData] = useState<DatabaseRestoreResponse | null>(null);
  const mainWrapRef = useRef<HTMLDivElement>(null);
  const latestStorageScansCountRef = useRef<number | null>(null);

  // Toasts
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const soundEnabledRef = useRef(soundEnabled);
  soundEnabledRef.current = soundEnabled;

  const pushToast = useCallback(
    (
      opts:
        | string
        | {
            title?: string;
            message: string;
            severity?: "info" | "safe" | "warning" | "danger" | "critical";
            deviceId?: string;
            durationMs?: number;
          },
      fallbackSeverity: "info" | "safe" | "warning" | "danger" = "info",
    ) => {
      const normalized =
        typeof opts === "string" ? { message: opts, severity: fallbackSeverity } : opts;
      const rawSev = (normalized.severity ?? fallbackSeverity).toLowerCase();
      const sev: ToastItem["severity"] =
        rawSev === "critical"
          ? "danger"
          : rawSev === "safe" || rawSev === "warning" || rawSev === "danger"
            ? rawSev
            : "info";

      const defaultTitle = defaultToastTitle(sev);

      const ttl = normalized.durationMs ?? (sev === "warning" || sev === "danger" ? 7500 : 4200);

      const newToast: ToastItem = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        title: normalized.title || defaultTitle,
        message: normalized.message,
        severity: sev,
        deviceId: normalized.deviceId,
        durationMs: ttl,
      };
      setToasts((prev) => [...prev.slice(-3), newToast]);
    },
    [],
  );

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  // --- Data Fetchers ---
  // Each events request gets a sequence number; only the newest request whose query
  // still matches the current filters may write results (stale search responses
  // arriving late are dropped).
  const eventsSeqRef = useRef(0);
  const eventsQueryKeyRef = useRef("");
  eventsQueryKeyRef.current = JSON.stringify([
    eventsPage,
    verdictFilter,
    searchTerm,
    eventTypeFilter,
  ]);

  const fetchPaginatedEvents = useCallback(
    async (
      page = eventsPage,
      sevFilter = verdictFilter,
      query = searchTerm,
      evType = eventTypeFilter,
      signal?: AbortSignal,
    ) => {
      const apiSeverity =
        sevFilter === "danger"
          ? "critical"
          : sevFilter === "warning"
            ? "warning"
            : sevFilter === "safe"
              ? "info"
              : undefined;
      const seq = ++eventsSeqRef.current;
      const key = JSON.stringify([page, sevFilter, query, evType]);
      try {
        const res = await apiClient.listEventsPaginated({
          limit: EVENTS_PAGE_SIZE,
          offset: page * EVENTS_PAGE_SIZE,
          severity: apiSeverity,
          search: query,
          eventType: evType,
          signal,
        });
        if (seq !== eventsSeqRef.current || key !== eventsQueryKeyRef.current) return;
        setEvents(res.events);
        setEventsTotalCount(res.totalCount);
        setEventsError(null);
      } catch (err) {
        if (isAbortError(err)) return;
        if (seq !== eventsSeqRef.current || key !== eventsQueryKeyRef.current) return;
        setEventsError(err instanceof Error ? err.message : "Failed to load events");
        throw err;
      }
    },
    [eventsPage, verdictFilter, searchTerm, eventTypeFilter],
  );

  const rangeSeqRef = useRef(0);
  const rangeAbortRef = useRef<AbortController | null>(null);
  const coreInFlightRef = useRef<Promise<void> | null>(null);
  const coreRerunRef = useRef(false);

  const runCoreRefresh = useCallback(async (targetRange: ActivityTimeRange) => {
    const rangeSeqAtStart = rangeSeqRef.current;
    // Each endpoint settles independently: one failing call no longer discards the
    // others, and failures are surfaced instead of being rendered as empty data.
    const results = await Promise.allSettled([
      apiClient.getSummary(),
      apiClient.getCapabilities(),
      apiClient.getHealth(),
      apiClient.getActivityAnalytics(targetRange),
      apiClient.getStorageResults(),
      apiClient.getScannerRules(),
      apiClient.listQuarantine(),
      apiClient.listWhitelist(),
      apiClient.getPolicyStatus(),
      apiClient.verifyEventsIntegrity(),
      apiClient.listAuditLog(100, 0),
    ] as const);
    const [
      summaryRes,
      capsRes,
      healthRes,
      analyticsRes,
      storageRes,
      rulesRes,
      quarantineRes,
      whitelistRes,
      policyRes,
      integrityRes,
      auditRes,
    ] = results;

    if (summaryRes.status === "fulfilled") setSummary(summaryRes.value);
    if (capsRes.status === "fulfilled") setCapabilities(capsRes.value);
    if (healthRes.status === "fulfilled") setHealth(healthRes.value);
    if (
      analyticsRes.status === "fulfilled" &&
      targetRange === activeRangeRef.current &&
      rangeSeqAtStart === rangeSeqRef.current
    ) {
      setAnalytics(analyticsRes.value);
    }
    if (storageRes.status === "fulfilled") {
      const scans = Array.isArray(storageRes.value.scans) ? storageRes.value.scans : [];
      latestStorageScansCountRef.current = scans.length;
      setFileScans(scans);
      setFileAnalyses(
        Array.isArray(storageRes.value.file_analyses) ? storageRes.value.file_analyses : [],
      );
    } else {
      latestStorageScansCountRef.current = null;
    }
    if (rulesRes.status === "fulfilled") setScannerRules(rulesRes.value);
    if (quarantineRes.status === "fulfilled") setQuarantineRecords(quarantineRes.value);
    if (whitelistRes.status === "fulfilled") setWhitelist(whitelistRes.value);
    if (policyRes.status === "fulfilled") setPolicyStatus(policyRes.value);
    if (policyRes.status === "fulfilled" || summaryRes.status === "fulfilled") {
      setPolicyMode(
        normalizePolicyMode(
          (policyRes.status === "fulfilled" ? policyRes.value.mode : undefined) ||
            (summaryRes.status === "fulfilled" ? summaryRes.value.policy_mode : undefined),
        ),
      );
    }
    if (integrityRes.status === "fulfilled") setIntegrity(integrityRes.value);
    if (auditRes.status === "fulfilled") setAuditLogs(auditRes.value);

    const failures = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
    const everythingFailed = failures.length === results.length;
    setApiOnline(!everythingFailed);
    if (failures.length > 0) {
      const first = failures[0]?.reason;
      const message =
        first instanceof Error && first.message ? first.message : "API request failed";
      setCoreLoadError(
        everythingFailed
          ? `API unreachable: ${message}`
          : `${failures.length} of ${results.length} data requests failed: ${message}`,
      );
    } else {
      setCoreLoadError(null);
    }
  }, []);

  const activeRangeRef = useRef(activeRange);
  activeRangeRef.current = activeRange;

  /** Coalesces concurrent refreshes (poll + WebSocket + operator) into one run + one rerun. */
  const refreshCoreData = useCallback(
    (rangeOverride?: ActivityTimeRange): Promise<void> => {
      if (coreInFlightRef.current) {
        coreRerunRef.current = true;
        return coreInFlightRef.current;
      }
      const run = (async () => {
        try {
          do {
            coreRerunRef.current = false;
            await runCoreRefresh(rangeOverride ?? activeRangeRef.current);
          } while (coreRerunRef.current);
        } finally {
          coreInFlightRef.current = null;
        }
      })();
      coreInFlightRef.current = run;
      return run;
    },
    [runCoreRefresh],
  );

  const refreshAll = useCallback(async () => {
    const [, eventsResult] = await Promise.allSettled([refreshCoreData(), fetchPaginatedEvents()]);
    if (eventsResult.status === "rejected" && !isAbortError(eventsResult.reason)) {
      // Already surfaced through eventsError; nothing else to do.
    }
  }, [refreshCoreData, fetchPaginatedEvents]);

  const refreshInBackground = useCallback(
    (pageOverride?: number) => {
      const task =
        pageOverride !== undefined
          ? Promise.allSettled([
              refreshCoreData(),
              fetchPaginatedEvents(pageOverride, verdictFilter, searchTerm, eventTypeFilter),
            ])
          : refreshAll();
      void task.catch((err: unknown) => {
        pushToast({
          title: "Refresh Warning",
          message: `Background refresh failed: ${formatApiError(err, "Network error")}`,
          severity: "warning",
        });
      });
    },
    [
      refreshAll,
      refreshCoreData,
      fetchPaginatedEvents,
      verdictFilter,
      searchTerm,
      eventTypeFilter,
      pushToast,
    ],
  );

  const refreshCoreInBackground = useCallback(() => {
    void refreshCoreData().catch((err: unknown) => {
      pushToast({
        title: "Refresh Warning",
        message: `Background refresh failed: ${formatApiError(err, "Network error")}`,
        severity: "warning",
      });
    });
  }, [refreshCoreData, pushToast]);

  // Debounced refresh for WebSocket telemetry bursts
  const wsRefreshTimerRef = useRef<number | null>(null);
  const scheduleWsRefresh = useCallback(() => {
    if (wsRefreshTimerRef.current !== null) return;
    wsRefreshTimerRef.current = window.setTimeout(() => {
      wsRefreshTimerRef.current = null;
      void refreshAll();
    }, 350);
  }, [refreshAll]);

  // Cross-tab theme sync + initial document metadata sync
  useEffect(() => {
    applyThemePreference(themePreference, false);
    const onStorage = (ev: StorageEvent) => {
      if (ev.key === THEME_STORAGE_KEY) {
        setThemePreference(readInitialThemePreference());
      } else if (ev.key === SOUND_STORAGE_KEY && ev.newValue !== null) {
        setSoundEnabled(ev.newValue !== "0");
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [themePreference]);

  // --- Initial Session Bootstrap & Telemetry Load ---
  const refreshAllRef = useRef(refreshAll);
  refreshAllRef.current = refreshAll;

  useEffect(() => {
    let cancelled = false;

    const deepLink = readNotificationDeepLink(window.location.search);
    if (deepLink) stripNotificationParams();

    const init = async () => {
      try {
        await apiClient.bootstrapSession();
      } catch (err) {
        if (cancelled) return;
        // 401/403 already switched the session status (session-required screen).
        if (!(err instanceof ApiError && (err.status === 401 || err.status === 403))) {
          setApiOnline(false);
          setCoreLoadError(
            `API unreachable: ${err instanceof Error ? err.message : "session bootstrap failed"}`,
          );
        }
        return;
      }
      if (cancelled) return;
      setSessionReady(true);

      let syncRes: { devices?: Array<{ volume_paths?: string[] }> } | null = null;
      try {
        syncRes = await apiClient.scanConnectedDevices();
      } catch {
        // Host may have no connected devices or unsupported scan mode
      }

      await refreshAllRef.current();

      const hasMountedVolume = Boolean(
        syncRes?.devices?.some((d) => Array.isArray(d.volume_paths) && d.volume_paths.length > 0),
      );
      if (hasMountedVolume && latestStorageScansCountRef.current === 0) {
        try {
          await apiClient.scanUsbStorage({});
          await refreshAllRef.current();
        } catch {
          // Non-blocking initial volume check
        }
      }
    };

    // Notification deep links open the existing decision dialog for an explicit
    // operator click; the URL itself never allows or blocks anything (NEW-10).
    if (deepLink?.deviceId) {
      if (deepLink.action === "allow" || deepLink.action === "block") {
        setThreatDecision({
          deviceId: deepLink.deviceId,
          title: "Notification Decision Required",
          message: `A desktop notification requested to ${
            deepLink.action === "allow" ? "allow" : "block"
          } this device. Review the device, then confirm the action explicitly.`,
        });
      } else {
        setInspectDeviceId(deepLink.deviceId);
      }
    }

    void init();

    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => apiClient.subscribeSession(setSessionStatus), []);

  // Debounced re-fetch of paginated events with AbortController to avoid search races
  useEffect(() => {
    if (!sessionReady) return;
    const controller = new AbortController();
    const timer = window.setTimeout(
      () => {
        fetchPaginatedEvents(
          eventsPage,
          verdictFilter,
          searchTerm,
          eventTypeFilter,
          controller.signal,
        ).catch(() => {
          // Aborts are expected; other failures are shown via eventsError.
        });
      },
      searchTerm.trim() ? 180 : 0,
    );

    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [sessionReady, eventsPage, verdictFilter, searchTerm, eventTypeFilter, fetchPaginatedEvents]);

  // Periodic fallback sync (12s) in case WS is disconnected
  useEffect(() => {
    if (!sessionReady || sessionStatus === "required" || sessionStatus === "forbidden") return;
    const timer = window.setInterval(() => {
      void refreshAll();
    }, 12000);
    return () => window.clearInterval(timer);
  }, [sessionReady, sessionStatus, refreshAll]);

  // --- WebSocket Stream Handler ---
  const handleWsFrame = useCallback(
    (frame: WsTelemetryFrame) => {
      setApiOnline(true);

      if (frame.type === "notification" && frame.payload && typeof frame.payload === "object") {
        const p = frame.payload as WsNotificationPayload;
        const sev = (p.severity ?? "info").toLowerCase();
        pushToast({
          title: p.title,
          message: p.message ?? "Hardware telemetry alert",
          severity:
            sev === "critical"
              ? "danger"
              : sev === "warning"
                ? "warning"
                : sev === "safe"
                  ? "safe"
                  : "info",
          deviceId: p.device_id,
        });
        if (sev === "critical") {
          soundEngine.playThreatAlert(soundEnabledRef.current);
          if (p.device_id) {
            const targetId = p.device_id;
            setThreatDecision(
              (prev) =>
                prev ?? {
                  deviceId: targetId,
                  title: p.title || "Critical Hardware Threat Detected",
                  message: p.message || "Unauthorized or malicious USB activity intercepted.",
                },
            );
          }
        } else if (sev === "safe") {
          soundEngine.playSuccessChime(soundEnabledRef.current);
        }
      } else if (frame.type === "device_blocked") {
        soundEngine.playThreatAlert(soundEnabledRef.current);
      } else if (frame.type === "device_allowed") {
        soundEngine.playSuccessChime(soundEnabledRef.current);
      } else if (
        frame.type === "policy_updated" &&
        frame.payload &&
        typeof frame.payload === "object" &&
        "mode" in frame.payload
      ) {
        const modeVal = (frame.payload as { mode: string }).mode;
        setPolicyMode(normalizePolicyMode(modeVal));
      } else if (
        frame.type === "event_added" &&
        frame.payload &&
        typeof frame.payload === "object"
      ) {
        const ev = frame.payload as DeviceEvent;
        if (ev.severity === "critical") {
          soundEngine.playThreatAlert(soundEnabledRef.current);
        }
      }

      if (frame.type !== "connected") {
        scheduleWsRefresh();
      }
    },
    [pushToast, scheduleWsRefresh],
  );

  const { wsConnected, wsState } = useTelemetryWebSocket({
    enabled: sessionReady && sessionStatus !== "required" && sessionStatus !== "forbidden",
    onFrame: handleWsFrame,
    getCsrfToken: () => apiClient.getCsrfToken(),
    renewSession: () =>
      apiClient.refreshSession().then(
        () => true,
        () => false,
      ),
    // Backfill anything missed while the socket was down.
    onReconnected: () => {
      void refreshAllRef.current();
    },
    onStopped: (reason) => {
      apiClient.markSessionStatus(reason === "forbidden" ? "forbidden" : "required");
    },
  });

  const retryLoad = useCallback(() => {
    if (apiClient.getSessionStatus() !== "active") {
      apiClient
        .bootstrapSession()
        .then(() => {
          setSessionReady(true);
          return refreshAllRef.current();
        })
        .catch((err: unknown) => {
          setCoreLoadError(err instanceof Error ? err.message : "Session bootstrap failed");
        });
      return;
    }
    void refreshAllRef.current();
  }, []);

  // --- Responsive Sidebar Resize Listener ---
  useEffect(() => {
    const onResize = () => {
      const mobile = isMobileViewport();
      setMobileViewport(mobile);
      if (mobile) {
        setSidebarCollapsed(true);
      }
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const mobileDrawerOpen = !sidebarCollapsed && mobileViewport;
  useEffect(() => {
    const el = mainWrapRef.current as (HTMLDivElement & { inert: boolean }) | null;
    if (el) {
      el.inert = mobileDrawerOpen;
    }
  }, [mobileDrawerOpen]);

  const toggleSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      if (!isMobileViewport()) {
        try {
          window.localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? "1" : "0");
        } catch {
          // Storage unavailable
        }
      }
      return next;
    });
  };

  const handleLogout = useCallback(async () => {
    try {
      await apiClient.logout();
      setSessionReady(false);
      setInspectDeviceId(null);
      setInspectFile(null);
      setQuarantinePrompt(null);
      setClearLogOpen(false);
      setThreatDecision(null);
      setWhitelistModalOpen(false);
      setMitreOpen(false);
      setSettingsOpen(false);
      setBackupModalData(null);
      setRestoreModalData(null);
      setCoreLoadError(null);
      setEventsError(null);
      pushToast({
        title: "Signed Out",
        message: "Your dashboard session has been closed.",
        severity: "info",
      });
    } catch (err) {
      pushToast({
        title: "Sign Out Failed",
        message: `Failed to sign out: ${formatApiError(err, "Request failed")}`,
        severity: "danger",
      });
      throw err;
    }
  }, [pushToast]);

  // --- Operator Action Handlers ---
  const handleBlockDevice = async (
    deviceId: string,
    rethrow = false,
    confirmConsoleHid = false,
  ) => {
    try {
      const res = await apiClient.blockDevice(deviceId, "Manual containment by security officer", {
        confirmConsoleHid,
      });
      const outcome = deviceActionOutcome("block", res);
      if (outcome.confirmed) soundEngine.playThreatAlert(soundEnabled);
      pushToast({ title: outcome.title, message: outcome.message, severity: outcome.severity });
      refreshInBackground();
    } catch (err) {
      if (isConsoleHidConfirmationError(err)) {
        if (rethrow) throw err;
        setThreatDecision({
          deviceId,
          title: "Confirm Console Input Device Block",
          message: err.message,
          initialConsoleHidConfirm: true,
        });
        return;
      }
      pushToast(`Failed to block device: ${formatApiError(err, "Request failed")}`, "danger");
      if (rethrow) throw err;
    }
  };

  const handleAllowDevice = async (deviceId: string, rethrow = false) => {
    try {
      const res = await apiClient.allowDevice(deviceId, "Approved by security officer");
      const outcome = deviceActionOutcome("allow", res);
      if (outcome.severity === "safe") soundEngine.playSuccessChime(soundEnabled);
      pushToast({ title: outcome.title, message: outcome.message, severity: outcome.severity });
      refreshInBackground();
    } catch (err) {
      pushToast(`Failed to allow device: ${formatApiError(err, "Request failed")}`, "danger");
      if (rethrow) throw err;
    }
  };

  const handleScanStorage = async () => {
    setScanningStorage(true);
    try {
      await apiClient.scanConnectedDevices().catch(() => null);
      const res = await apiClient.scanUsbStorage({});
      await refreshAll();
      setActiveTab("files");

      if (!res || res.volumes_scanned === 0) {
        pushToast("No mounted removable USB storage volumes detected to scan.", "info");
      } else {
        const newNote = res.new_files_count > 0 ? ` (${res.new_files_count} new/modified)` : "";
        const gaps = summarizeScanGaps([res, ...(Array.isArray(res.results) ? res.results : [])]);
        const msg = `Scanned ${res.files_scanned} file(s) across ${res.volumes_scanned} USB volume(s)${newNote} — Max Risk Score: ${res.max_risk_score}/100.${gaps.incomplete ? ` Coverage incomplete: ${gaps.messages.join(" ")}` : ""}`;
        const sev =
          res.max_risk_score >= 50
            ? "danger"
            : res.max_risk_score >= 20 || gaps.incomplete
              ? "warning"
              : "safe";
        pushToast(
          gaps.incomplete && sev === "warning"
            ? { title: "Scan Incomplete", message: msg, severity: sev }
            : { message: msg, severity: sev },
        );
      }
    } catch (err) {
      pushToast(`USB storage scan failed: ${formatApiError(err, "Scan error")}`, "danger");
    } finally {
      setScanningStorage(false);
    }
  };

  const handleRescanVolume = async (volumePath: string, deviceId: string, rethrow = false) => {
    try {
      const res = await apiClient.scanUsbStorage({
        volume_path: volumePath,
        device_id: deviceId,
      });
      await refreshAll();
      pushToast(
        `Volume ${volumePath} rescanned: ${res.files_scanned} file(s), Max Risk ${res.max_risk_score}/100.`,
        res.max_risk_score >= 50 ? "danger" : res.max_risk_score >= 20 ? "warning" : "safe",
      );
    } catch (err) {
      pushToast(`Volume rescan failed: ${formatApiError(err, "Rescan error")}`, "danger");
      if (rethrow) throw err;
    }
  };

  const handleRefreshAll = async () => {
    setRefreshing(true);
    try {
      await apiClient.scanConnectedDevices().catch(() => null);
      await refreshAll();
      pushToast("Hardware inventory, capabilities, and telemetry synchronized.", "info");
    } catch (err) {
      pushToast(`Telemetry refresh failed: ${formatApiError(err, "Network error")}`, "danger");
    } finally {
      setRefreshing(false);
    }
  };

  const handleConfirmedClearLog = async () => {
    try {
      const res = await apiClient.clearEventsConfirmed();
      setEvents([]);
      setEventsTotalCount(0);
      setEventsPage(0);
      setDismissedBlockedSignature(null);
      pushToast(`Cleared ${res.deleted} telemetry event(s) from database.`, "safe");
      refreshInBackground(0);
    } catch (err) {
      pushToast(`Clear log failed: ${formatApiError(err, "Clear error")}`, "danger");
      throw err;
    }
  };

  const handleIsolateFile = async (file: FileAnalysisRecord, rethrow = false) => {
    const fullPath = resolveFullSourcePath(file, fileScans);
    if (!fullPath || !file.device_id) {
      const errMsg =
        "Cannot isolate file: resolved USB source path or parent device ID is unavailable.";
      pushToast(errMsg, "warning");
      if (rethrow) throw new Error(errMsg);
      return;
    }

    const score = Number(file.risk_score ?? 0);
    const classification =
      file.classification ||
      (score >= 80 ? "confirmed_malicious" : score >= 50 ? "high_suspicious" : "suspicious");

    try {
      const rec = await apiClient.isolateToQuarantine({
        source_path: fullPath,
        device_id: file.device_id,
        reason:
          file.flags && file.flags.length > 0
            ? `Flagged (${file.flags.join(", ")})`
            : `Risk score ${score}/100 on ${getFileVolumePath(file, fileScans)}`,
        classification,
        confidence: file.confidence || (score >= 50 ? "high" : "medium"),
        evidence: Array.isArray(file.risk_factors)
          ? (file.risk_factors as Array<Record<string, unknown>>)
          : [],
        // Lets the backend verify against the recorded analysis even after the
        // device port was blocked (A2 / C5).
        ...(file.scan_id ? { scan_id: file.scan_id } : {}),
        ...(file.id ? { file_analysis_id: file.id } : {}),
      });
      if (rec.source_removed === false || rec.warning) {
        pushToast({
          title: "Isolated With Warning",
          message: `'${rec.original_filename}' was copied to the vault, but ${
            rec.warning || "the original file could not be removed from the USB volume"
          }.`,
          severity: "warning",
        });
      } else {
        soundEngine.playSuccessChime(soundEnabled);
        pushToast(
          `Isolated '${rec.original_filename}' to Quarantine Vault (SHA-256 verified).`,
          "safe",
        );
      }
      refreshInBackground();
    } catch (err) {
      const message =
        err instanceof ApiError && err.status === 409
          ? `The file changed since it was scanned — rescan the volume before isolating. (${err.message})`
          : formatApiError(err, "Error");
      pushToast(`Quarantine isolation failed: ${message}`, "danger");
      if (rethrow) throw err;
    }
  };

  const handleQuarantineConfirm = async (
    record: QuarantineRecord,
    action: "restore" | "delete",
    targetDir?: string,
  ) => {
    try {
      if (action === "restore") {
        await apiClient.restoreQuarantine(record.id, targetDir);
        soundEngine.playSuccessChime(soundEnabled);
        pushToast(`Restored '${record.original_filename}' after SHA-256 verification.`, "safe");
      } else {
        await apiClient.deleteQuarantine(record.id);
        pushToast(`Permanently deleted '${record.original_filename}' from vault.`, "warning");
      }
      refreshInBackground();
    } catch (err) {
      pushToast(`Quarantine ${action} failed: ${formatApiError(err, "Action failed")}`, "danger");
      throw err;
    }
  };

  const handlePolicyModeChange = async (mode: PolicyMode, rethrow = false) => {
    try {
      const res = await apiClient.updatePolicyMode(mode);
      const updated = normalizePolicyMode(res.mode);
      setPolicyMode(updated);
      soundEngine.playSuccessChime(soundEnabled);
      pushToast(`Security policy updated to '${updated.toUpperCase()}'.`, "safe");
      refreshCoreInBackground();
    } catch (err) {
      pushToast(`Failed to update policy: ${formatApiError(err, "Error")}`, "danger");
      if (rethrow) throw err;
    }
  };

  const handleSubmitWhitelist = async (entry: WhitelistEntry) => {
    await apiClient.addWhitelistEntry(entry);
    soundEngine.playSuccessChime(soundEnabled);
    pushToast(`Whitelisted device '${entry.name}'.`, "safe");
    refreshInBackground();
  };

  const handleRevokeWhitelist = async (entry: WhitelistEntry) => {
    if (!entry.id) return;
    try {
      await apiClient.deleteWhitelistEntry(entry.id);
      pushToast(`Revoked whitelist rule for '${entry.name}'.`, "warning");
      refreshInBackground();
    } catch (err) {
      pushToast(`Revocation failed: ${formatApiError(err, "Error")}`, "danger");
    }
  };

  const handleVerifyIntegrity = async () => {
    try {
      const res = await apiClient.verifyEventsIntegrity();
      setIntegrity(res);
      if (res.valid) {
        const gapNote = res.anchored_gaps
          ? ` (${res.anchored_gaps} anchored retention gap(s))`
          : "";
        pushToast(
          `SHA-256 event hash chain verified (${res.checked_count} event(s) intact)${gapNote}.`,
          "safe",
        );
      } else {
        const details: string[] = [];
        if (res.first_broken_id) details.push(`first broken ${res.first_broken_id}`);
        if (res.errors?.length) details.push(`${res.errors.length} error(s)`);
        const detailSuffix = details.length ? ` (${details.join(", ")})` : "";
        pushToast(
          `Event hash chain integrity warning: ${res.broken_ids.length} broken record(s)${detailSuffix}!`,
          "danger",
        );
      }
    } catch (err) {
      pushToast(`Integrity check failed: ${formatApiError(err, "Error")}`, "danger");
    }
  };

  const handleCreateBackup = async (rethrow = false, filename?: string) => {
    setBackupBusy(true);
    try {
      const res = await apiClient.createDatabaseBackup(filename);
      setRestoreModalData(null);
      setBackupModalData(res);
      const integrityOk =
        String(res.integrity ?? "")
          .trim()
          .toLowerCase() === "ok";
      pushToast(
        integrityOk
          ? `Verified SQLite backup created: ${res.backup_file}`
          : `Backup created but integrity is ${String(res.integrity ?? "not reported").toUpperCase()}: ${res.backup_file}`,
        integrityOk ? "safe" : "warning",
      );
      refreshCoreInBackground();
    } catch (err) {
      pushToast(`Database backup failed: ${formatApiError(err, "Error")}`, "danger");
      if (rethrow) throw err;
    } finally {
      setBackupBusy(false);
    }
  };

  const handleRestoreBackup = async (filename: string) => {
    try {
      const res = await apiClient.restoreDatabaseBackup(filename);
      setBackupModalData(null);
      setRestoreModalData(res);
      refreshInBackground();
      const extras = [
        res.safety_backup ? `safety backup: ${res.safety_backup}` : "",
        res.migrated ? `migrated from schema v${res.source_schema_version ?? "?"}` : "",
        res.chain_valid === false
          ? `chain broken (${res.broken_event_ids?.length ?? 0} event(s))`
          : typeof res.anchored_gaps === "number" && res.anchored_gaps > 0
            ? `${res.anchored_gaps} anchored gap(s)`
            : "",
      ].filter(Boolean);
      pushToast(
        `Restored SQLite database from '${res.restored_from}' (${res.event_count} events verified)${
          extras.length > 0 ? `; ${extras.join("; ")}` : ""
        }.`,
        res.chain_valid === false ? "warning" : "safe",
      );
    } catch (err) {
      const hints: Record<number, string> = {
        422: "Invalid backup",
        423: "Database locked — retry shortly",
        500: "Restore failed and was rolled back; the live database is unchanged",
        507: "Not enough disk space",
      };
      const hint = err instanceof ApiError ? hints[err.status] : undefined;
      const detail = formatApiError(err, "Restore error");
      const message = hint ? `${hint}: ${detail}` : detail;
      pushToast(`Database restore failed: ${message}`, "danger");
      throw new Error(message);
    }
  };

  const handlePurgeRetention = async (days: number) => {
    try {
      const res = await apiClient.purgeRetention(days);
      setEventsPage(0);
      refreshInBackground(0);
      pushToast(
        `Retention cleanup pruned ${res.deleted_events} event(s) older than ${res.retention_days} day(s).`,
        "safe",
      );
    } catch (err) {
      pushToast(`Retention cleanup failed: ${formatApiError(err, "Purge error")}`, "danger");
      throw err;
    }
  };

  const handleDownloadReport = (url: string, label: string) => {
    const defaultName = url.endsWith(".csv")
      ? "usb_forensic_audit_events.csv"
      : url.endsWith(".json")
        ? "usb_forensic_audit_events.json"
        : "usb_analyzer_incident_report.pdf";
    pushToast(`Preparing ${label}...`, "info");
    void apiClient
      .downloadReport(url, defaultName)
      .then((downloadedName) => {
        pushToast(`Downloaded ${downloadedName}.`, "safe");
      })
      .catch((err) => {
        pushToast(`Download failed: ${formatApiError(err, "Report error")}`, "danger");
      });
  };

  useEffect(() => {
    return () => {
      rangeAbortRef.current?.abort();
    };
  }, []);

  const handleRangeChange = async (range: ActivityTimeRange) => {
    setActiveRange(range);
    activeRangeRef.current = range;
    rangeAbortRef.current?.abort();
    const controller = new AbortController();
    rangeAbortRef.current = controller;
    const seq = ++rangeSeqRef.current;
    try {
      const res = await apiClient.getActivityAnalytics(range, controller.signal);
      if (seq !== rangeSeqRef.current || controller.signal.aborted) return;
      setAnalytics(res);
    } catch (err) {
      if (isAbortError(err)) return;
      // Non-blocking chart update
    }
  };

  const handleNavigateSection = (section: ActiveNavSection, targetTab?: InspectionTab) => {
    setActiveSection(section);
    if (targetTab) {
      setActiveTab(targetTab);
    }
    const targetId =
      section === "overview"
        ? "section-overview"
        : section === "analytics"
          ? "section-analytics"
          : section === "whitelist"
            ? "section-whitelist"
            : "section-monitor";
    document
      .getElementById(targetId)
      ?.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth", block: "start" });
    if (isMobileViewport()) {
      setSidebarCollapsed(true);
    }
  };

  // Urgent Banner Calculation from Authoritative Summary Devices
  const blockedSummaryDevice = summary?.devices.find((d) => d.verdict === "BLOCKED") ?? null;
  const blockedSummaryConfirmed = blockedSummaryDevice
    ? isConfirmedBlocked(resolveDeviceEnforcement(blockedSummaryDevice))
    : false;
  const scanGaps = summarizeScanGaps(fileScans);
  const sessionBlocked = sessionStatus === "required" || sessionStatus === "forbidden";
  const blockedSignature = blockedSummaryDevice
    ? `${blockedSummaryDevice.device_id}::${blockedSummaryDevice.latest_time}`
    : null;
  const showAlertBanner = Boolean(
    blockedSummaryDevice && blockedSignature && blockedSignature !== dismissedBlockedSignature,
  );

  const inspectSummaryDevice = inspectDeviceId
    ? (summary?.devices.find((d) => d.device_id.toLowerCase() === inspectDeviceId.toLowerCase()) ??
      null)
    : null;

  return (
    <div
      className={`app-shell ${sidebarCollapsed ? "sidebar-collapsed" : ""}`.trim()}
      id="app-shell"
    >
      <a href="#main-content" className="skip-link visually-hidden">
        Skip to main console
      </a>

      <CommandSidebar
        collapsed={sidebarCollapsed}
        mobileOpen={mobileDrawerOpen}
        activeSection={activeSection}
        connectedDevicesCount={summary?.connected_devices ?? 0}
        quarantinedCount={summary?.quarantined_count ?? 0}
        wsConnected={wsConnected}
        wsState={wsState}
        sessionStatus={sessionStatus}
        apiOnline={apiOnline}
        capabilities={capabilities}
        appVersion={health?.app_version ?? capabilities?.app_version ?? "0.2.0"}
        onCollapse={() => setSidebarCollapsed(true)}
        onNavigateSection={handleNavigateSection}
        onOpenMitre={() => {
          setMitreOpen(true);
          if (isMobileViewport()) setSidebarCollapsed(true);
        }}
        onOpenSettings={() => {
          setSettingsOpen(true);
          if (isMobileViewport()) setSidebarCollapsed(true);
        }}
      />

      <div ref={mainWrapRef} id="app-main-wrap" className="app-main-wrap">
        <Topbar
          sidebarCollapsed={sidebarCollapsed}
          searchTerm={searchTerm}
          soundEnabled={soundEnabled}
          policyMode={policyMode}
          capabilities={capabilities}
          canLogout={!sessionBlocked && sessionReady}
          onToggleSidebar={toggleSidebar}
          onSearchChange={(val) => {
            setSearchTerm(val);
            setEventsPage(0);
          }}
          onToggleSound={() => {
            setSoundEnabled((prev) => {
              const next = !prev;
              try {
                window.localStorage.setItem(SOUND_STORAGE_KEY, next ? "1" : "0");
              } catch {
                // Storage unavailable
              }
              pushToast(`Audio alerts ${next ? "enabled" : "muted"}.`, "info");
              return next;
            });
          }}
          onOpenSettings={() => setSettingsOpen(true)}
          onLogout={() => void handleLogout()}
        />

        <main className="app-main" id="main-content" tabIndex={-1}>
          {sessionBlocked ? (
            <section
              className="onboarding-card"
              aria-labelledby="session-required-title"
              id="session-required-card"
            >
              <div className="onboarding-copy">
                <strong id="session-required-title">
                  {sessionStatus === "forbidden" ? "Access Forbidden" : "Session Required"}
                </strong>
                <span>
                  {sessionStatus === "forbidden"
                    ? "This page's address or origin is not permitted by the local API. Open USB Analyzer from its launcher (or run usb-analyzer open) so it loads from the trusted local address."
                    : "Your dashboard session is missing or has expired. Open USB Analyzer from its launcher, or run usb-analyzer open, to start a new authenticated session."}
                </span>
              </div>
              <div className="onboarding-actions">
                <button type="button" className="btn-secondary btn-sm" onClick={retryLoad}>
                  <RefreshCw size={13} aria-hidden="true" />
                  <span>Retry</span>
                </button>
              </div>
            </section>
          ) : null}

          {!sessionBlocked && coreLoadError ? (
            <div className="inline-danger-banner" role="alert" id="core-load-error">
              <AlertTriangle size={16} aria-hidden="true" />
              <div className="inline-banner-copy">
                <strong>{apiOnline ? "Some Data Failed to Load" : "API Unreachable"}</strong>
                <span>{coreLoadError}</span>
              </div>
              <button type="button" className="btn-secondary btn-sm" onClick={retryLoad}>
                <RefreshCw size={13} aria-hidden="true" />
                <span>Retry</span>
              </button>
            </div>
          ) : null}

          {!sessionBlocked && showAlertBanner && blockedSummaryDevice ? (
            <section id="security-alert-banner" className="alert-banner" role="alert">
              <div className="alert-banner-left">
                <div className="alert-banner-icon" aria-hidden="true">
                  <ShieldAlert size={18} />
                </div>
                <div className="alert-banner-copy">
                  <div id="alert-banner-title" className="alert-banner-title">
                    {blockedSummaryConfirmed
                      ? "CRITICAL HARDWARE THREAT BLOCKED"
                      : "CRITICAL HARDWARE THREAT DETECTED — NOT BLOCKED"}
                  </div>
                  <div id="alert-banner-msg" className="alert-banner-msg">
                    {blockedSummaryDevice.name} — {blockedSummaryDevice.reason}
                  </div>
                </div>
              </div>
              <div className="alert-banner-actions">
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  onClick={() =>
                    setThreatDecision({
                      deviceId: blockedSummaryDevice.device_id,
                      title: `Threat Decision: ${blockedSummaryDevice.name}`,
                      message: blockedSummaryDevice.reason,
                    })
                  }
                >
                  Decide
                </button>
                <button
                  type="button"
                  className="btn-danger btn-sm"
                  id="alert-banner-inspect-btn"
                  onClick={() => setInspectDeviceId(blockedSummaryDevice.device_id)}
                >
                  Investigate
                </button>
                <button
                  type="button"
                  className="btn-ghost-icon"
                  id="alert-banner-dismiss-btn"
                  aria-label="Dismiss alert banner"
                  onClick={() => setDismissedBlockedSignature(blockedSignature)}
                >
                  <X size={16} aria-hidden="true" />
                </button>
              </div>
            </section>
          ) : null}

          {sessionBlocked ? null : (
            <>
              <OverviewSection
                apiOnline={apiOnline}
                scanGaps={scanGaps}
                yaraActive={scannerRules ? Boolean(scannerRules.yara_x_active) : null}
                summary={summary}
                capabilities={capabilities}
                integrity={integrity}
                policyMode={policyMode}
                onOpenCapabilitiesMatrix={() => setMitreOpen(true)}
                onOpenSettings={() => setSettingsOpen(true)}
                onVerifyIntegrity={() => void handleVerifyIntegrity()}
                onCreateBackup={() => void handleCreateBackup()}
                backupBusy={backupBusy}
              />

              <InspectionSection
                activeTab={activeTab}
                onTabChange={setActiveTab}
                verdictFilter={verdictFilter}
                onVerdictFilterChange={(val) => {
                  setVerdictFilter(val);
                  setEventsPage(0);
                }}
                searchTerm={searchTerm}
                policyMode={policyMode}
                devices={summary?.devices ?? []}
                events={events}
                eventsTotalCount={eventsTotalCount}
                eventsPage={eventsPage}
                eventsPageSize={EVENTS_PAGE_SIZE}
                eventTypeFilter={eventTypeFilter}
                onEventTypeFilterChange={(val) => {
                  setEventTypeFilter(val);
                  setEventsPage(0);
                }}
                onEventsPageChange={setEventsPage}
                fileScans={fileScans}
                fileAnalyses={fileAnalyses}
                scannerRules={scannerRules}
                quarantineRecords={quarantineRecords}
                quarantineStatusFilter={quarantineStatusFilter}
                onQuarantineStatusFilterChange={setQuarantineStatusFilter}
                auditLogs={auditLogs}
                integrity={integrity}
                scanningStorage={scanningStorage}
                refreshing={refreshing}
                onScanStorage={() => void handleScanStorage()}
                onRefreshAll={() => void handleRefreshAll()}
                onOpenClearLogDialog={() => setClearLogOpen(true)}
                onInspectDevice={(devId) => setInspectDeviceId(devId)}
                onInspectFile={(f) => setInspectFile(f)}
                onIsolateFile={(f) => void handleIsolateFile(f)}
                onConfirmQuarantineAction={(record, action) =>
                  setQuarantinePrompt({ record, action })
                }
                onVerifyIntegrity={() => void handleVerifyIntegrity()}
                onCreateBackup={() => void handleCreateBackup()}
                onDownloadReport={handleDownloadReport}
                loadError={coreLoadError}
                eventsError={eventsError}
                onRetryLoad={retryLoad}
              />

              <div className="bento-bottom-grid">
                <ActivityTimelineCard
                  analytics={analytics}
                  activeRange={activeRange}
                  onRangeChange={(range) => void handleRangeChange(range)}
                />

                <WhitelistPolicyCard
                  policyMode={policyMode}
                  whitelist={whitelist}
                  onPolicyModeChange={(mode) => void handlePolicyModeChange(mode)}
                  onOpenAddWhitelist={() => {
                    setWhitelistPrefill(null);
                    setWhitelistModalOpen(true);
                  }}
                  onRevokeWhitelist={(entry) => void handleRevokeWhitelist(entry)}
                />
              </div>
            </>
          )}
        </main>
      </div>

      {/* Native <dialog> Modals */}
      <DeviceInspectionDialog
        open={inspectDeviceId !== null}
        deviceId={inspectDeviceId}
        summaryDevice={inspectSummaryDevice}
        allScans={fileScans}
        onClose={() => setInspectDeviceId(null)}
        onBlockDevice={(devId, confirmConsoleHid) =>
          handleBlockDevice(devId, true, Boolean(confirmConsoleHid))
        }
        onAllowDevice={(devId) => handleAllowDevice(devId, true)}
        onOpenWhitelistPrefill={(prefill) => {
          setWhitelistPrefill(prefill);
          setWhitelistModalOpen(true);
        }}
        onRescanVolume={(volPath, devId) => handleRescanVolume(volPath, devId, true)}
        onInspectFile={(f) => {
          setInspectDeviceId(null);
          setInspectFile(f);
        }}
      />

      <FileForensicDialog
        open={inspectFile !== null}
        file={inspectFile}
        scans={fileScans}
        policyMode={policyMode}
        alreadyQuarantined={Boolean(
          inspectFile && isFileAlreadyQuarantined(inspectFile, fileScans, quarantineRecords),
        )}
        onClose={() => setInspectFile(null)}
        onInspectParentDevice={(devId) => setInspectDeviceId(devId)}
        onIsolateFile={(f) => handleIsolateFile(f, true)}
      />

      <QuarantineConfirmDialog
        open={quarantinePrompt !== null}
        record={quarantinePrompt?.record ?? null}
        action={quarantinePrompt?.action ?? null}
        onClose={() => setQuarantinePrompt(null)}
        onConfirm={handleQuarantineConfirm}
      />

      <ClearLogConfirmDialog
        open={clearLogOpen}
        totalEvents={summary?.total_events ?? eventsTotalCount}
        onClose={() => setClearLogOpen(false)}
        onConfirmedClear={handleConfirmedClearLog}
      />

      <ThreatAlertDecisionDialog
        open={threatDecision !== null}
        deviceId={threatDecision?.deviceId ?? null}
        title={threatDecision?.title ?? "Post-Detection Threat Decision"}
        message={threatDecision?.message ?? ""}
        initialConsoleHidConfirm={Boolean(threatDecision?.initialConsoleHidConfirm)}
        policyMode={policyMode}
        canBlockPorts={Boolean(capabilities?.enforcement.can_block_ports)}
        onClose={() => setThreatDecision(null)}
        onBlockDevice={(devId, confirmConsoleHid) =>
          handleBlockDevice(devId, true, Boolean(confirmConsoleHid))
        }
        onAllowDevice={(devId) => handleAllowDevice(devId, true)}
        onInspectDevice={(devId) => setInspectDeviceId(devId)}
      />

      <WhitelistDialog
        open={whitelistModalOpen}
        prefill={whitelistPrefill}
        whitelist={whitelist}
        summaryDevices={summary?.devices ?? []}
        onClose={() => setWhitelistModalOpen(false)}
        onSubmitWhitelist={handleSubmitWhitelist}
      />

      <MitreMatrixDialog
        open={mitreOpen}
        capabilities={capabilities}
        onClose={() => setMitreOpen(false)}
      />

      <SettingsDialog
        open={settingsOpen}
        policyMode={policyMode}
        policyStatus={policyStatus}
        soundEnabled={soundEnabled}
        themePreference={themePreference}
        capabilities={capabilities}
        integrity={integrity}
        onClose={() => setSettingsOpen(false)}
        onSaveSettings={async (nextMode, nextSound) => {
          setSoundEnabled(nextSound);
          try {
            window.localStorage.setItem(SOUND_STORAGE_KEY, nextSound ? "1" : "0");
          } catch {
            // Storage unavailable
          }
          if (nextMode !== policyMode) {
            await handlePolicyModeChange(nextMode, true);
          } else {
            pushToast("Preferences updated.", "safe");
          }
        }}
        onThemeChange={(nextTheme) => {
          setThemePreference(nextTheme);
          applyThemePreference(nextTheme, true);
        }}
        onVerifyIntegrity={handleVerifyIntegrity}
        onCreateBackup={(filename) => handleCreateBackup(true, filename)}
        onRestoreBackup={handleRestoreBackup}
        onPurgeRetention={handlePurgeRetention}
        onDownloadReport={handleDownloadReport}
        onLogout={handleLogout}
      />

      <BackupResultDialog
        open={backupModalData !== null || restoreModalData !== null}
        backup={backupModalData}
        restore={restoreModalData}
        onClose={() => {
          setBackupModalData(null);
          setRestoreModalData(null);
        }}
      />

      <ToastStack
        toasts={toasts}
        onDismiss={dismissToast}
        onInspect={(devId) => setInspectDeviceId(devId)}
        onAllow={(devId) => void handleAllowDevice(devId)}
        onBlock={(devId) => void handleBlockDevice(devId)}
      />
    </div>
  );
}

export default App;
