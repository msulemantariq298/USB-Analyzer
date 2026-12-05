import { ShieldAlert, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, apiClient } from "./api/client";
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
  DeviceEvent,
  EventsIntegrityResponse,
  FileAnalysisRecord,
  FileScanSummary,
  HealthResponse,
  PolicyMode,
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
  normalizePolicyMode,
  resolveFullSourcePath,
  soundEngine,
} from "./utils/format";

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

function isMobileViewport(): boolean {
  return typeof window !== "undefined" && window.innerWidth <= 1024;
}

export function App() {
  const [sessionReady, setSessionReady] = useState(false);
  const [apiOnline, setApiOnline] = useState(true);

  // Core state backed 100% by FastAPI Wave 2 endpoints
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [summary, setSummary] = useState<SummaryResponse | null>(null);
  const [capabilities, setCapabilities] = useState<SystemCapabilities | null>(null);
  const [analytics, setAnalytics] = useState<ActivityAnalyticsResponse | null>(null);
  const [activeRange, setActiveRange] = useState<ActivityTimeRange>("1h");
  const [policyMode, setPolicyMode] = useState<PolicyMode>("enforce");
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
  } | null>(null);
  const [whitelistModalOpen, setWhitelistModalOpen] = useState(false);
  const [whitelistPrefill, setWhitelistPrefill] = useState<WhitelistPrefill | null>(null);
  const [mitreOpen, setMitreOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [backupModalData, setBackupModalData] = useState<DatabaseBackupResponse | null>(null);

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

      const defaultTitle =
        sev === "safe"
          ? "Verified Safe"
          : sev === "danger"
            ? "Threat Intercepted"
            : sev === "warning"
              ? "Containment Alert"
              : "System Notice";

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

  const formatApiError = (err: unknown, fallback: string): string => {
    if (err instanceof ApiError) return err.message;
    if (err instanceof Error && err.message) return err.message;
    return fallback;
  };

  // --- Data Fetchers ---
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
      const res = await apiClient.listEventsPaginated({
        limit: EVENTS_PAGE_SIZE,
        offset: page * EVENTS_PAGE_SIZE,
        severity: apiSeverity,
        search: query,
        eventType: evType,
        signal,
      });
      setEvents(res.events);
      setEventsTotalCount(res.totalCount);
    },
    [eventsPage, verdictFilter, searchTerm, eventTypeFilter],
  );

  const refreshCoreData = useCallback(
    async (rangeOverride?: ActivityTimeRange) => {
      const targetRange = rangeOverride ?? activeRange;
      try {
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
        ] = await Promise.all([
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
        ]);

        setSummary(summaryRes);
        setCapabilities(capsRes);
        setHealth(healthRes);
        setAnalytics(analyticsRes);
        setFileScans(storageRes.scans);
        setFileAnalyses(storageRes.file_analyses);
        setScannerRules(rulesRes);
        setQuarantineRecords(quarantineRes);
        setWhitelist(whitelistRes);
        setPolicyMode(normalizePolicyMode(policyRes.mode || summaryRes.policy_mode));
        setIntegrity(integrityRes);
        setAuditLogs(auditRes);
        setApiOnline(true);
      } catch {
        setApiOnline(false);
      }
    },
    [activeRange],
  );

  const refreshAll = useCallback(async () => {
    await Promise.all([refreshCoreData(), fetchPaginatedEvents()]);
  }, [refreshCoreData, fetchPaginatedEvents]);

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

    const init = async () => {
      try {
        await apiClient.bootstrapSession();
      } catch {
        // Retry gracefully via request layer if needed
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
      try {
        const existingStorage = await apiClient.getStorageResults({ scansLimit: 1, filesLimit: 1 });
        if (hasMountedVolume && existingStorage.scans.length === 0) {
          await apiClient.scanUsbStorage({});
          await refreshAllRef.current();
        }
      } catch {
        // Non-blocking initial volume check
      }

      // Handle Windows notification URL params (?toast_action=...&device_id=...)
      const urlParams = new URLSearchParams(window.location.search);
      const toastAction = urlParams.get("toast_action");
      const inspectDev = urlParams.get("inspect_device") || urlParams.get("device_id");
      if (toastAction || inspectDev) {
        try {
          window.history.replaceState({}, document.title, window.location.pathname);
        } catch {
          // Ignore history restriction
        }
        try {
          if (toastAction === "allow" && inspectDev) {
            await apiClient.allowDevice(inspectDev, "User clicked Let It Run");
            await refreshAllRef.current();
            pushToast(`Device ${inspectDev} permitted via notification action.`, "safe");
          } else if (toastAction === "block" && inspectDev) {
            await apiClient.blockDevice(inspectDev, "Blocked via notification action");
            await refreshAllRef.current();
            pushToast(`Device ${inspectDev} blocked via notification action.`, "warning");
          } else if (inspectDev) {
            setInspectDeviceId(inspectDev);
          }
        } catch (err) {
          pushToast(
            `Notification action failed: ${err instanceof Error ? err.message : "Request failed"}`,
            "danger",
          );
        }
      }
    };

    void init();

    return () => {
      cancelled = true;
    };
  }, [pushToast]);

  // Debounced re-fetch of paginated events with AbortController to avoid search races
  useEffect(() => {
    if (!sessionReady) return;
    const controller = new AbortController();
    const timer = window.setTimeout(
      () => {
        void fetchPaginatedEvents(
          eventsPage,
          verdictFilter,
          searchTerm,
          eventTypeFilter,
          controller.signal,
        ).catch((err) => {
          if (err instanceof DOMException && err.name === "AbortError") return;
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
    if (!sessionReady) return;
    const timer = window.setInterval(() => {
      void refreshAll();
    }, 12000);
    return () => window.clearInterval(timer);
  }, [sessionReady, refreshAll]);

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
            setThreatDecision({
              deviceId: p.device_id,
              title: p.title || "Critical Hardware Threat Detected",
              message: p.message || "Unauthorized or malicious USB activity intercepted.",
            });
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

  const { wsConnected } = useTelemetryWebSocket({
    enabled: sessionReady,
    onFrame: handleWsFrame,
  });

  // --- Responsive Sidebar Resize Listener ---
  useEffect(() => {
    const onResize = () => {
      if (isMobileViewport()) {
        setSidebarCollapsed(true);
      }
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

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

  // --- Operator Action Handlers ---
  const handleBlockDevice = async (deviceId: string, rethrow = false) => {
    try {
      const res = await apiClient.blockDevice(deviceId, "Manual containment by security officer");
      soundEngine.playThreatAlert(soundEnabled);
      pushToast(res.summary || `Device ${deviceId} blocked.`, res.blocked ? "danger" : "warning");
      await refreshAll();
    } catch (err) {
      pushToast(`Failed to block device: ${formatApiError(err, "Request failed")}`, "danger");
      if (rethrow) throw err;
    }
  };

  const handleAllowDevice = async (deviceId: string, rethrow = false) => {
    try {
      const res = await apiClient.allowDevice(deviceId, "Approved by security officer");
      soundEngine.playSuccessChime(soundEnabled);
      const msg =
        res.port_enabled === false
          ? "Device marked SAFE in policy (Admin/root privileges required to re-enable hardware port)."
          : "Device permitted to run and marked SAFE.";
      pushToast(msg, "safe");
      await refreshAll();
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
        const msg = `Scanned ${res.files_scanned} file(s) across ${res.volumes_scanned} USB volume(s)${newNote} — Max Risk Score: ${res.max_risk_score}/100.`;
        const sev =
          res.max_risk_score >= 50 ? "danger" : res.max_risk_score >= 20 ? "warning" : "safe";
        pushToast(msg, sev);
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
      await refreshAll();
      pushToast(`Cleared ${res.deleted} telemetry event(s) from database.`, "safe");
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
      });
      soundEngine.playSuccessChime(soundEnabled);
      pushToast(
        `Isolated '${rec.original_filename}' to Quarantine Vault (SHA-256 verified).`,
        "safe",
      );
      await refreshAll();
    } catch (err) {
      pushToast(`Quarantine isolation failed: ${formatApiError(err, "Error")}`, "danger");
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
      await refreshAll();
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
      await refreshCoreData();
    } catch (err) {
      pushToast(`Failed to update policy: ${formatApiError(err, "Error")}`, "danger");
      if (rethrow) throw err;
    }
  };

  const handleSubmitWhitelist = async (entry: WhitelistEntry) => {
    await apiClient.addWhitelistEntry(entry);
    soundEngine.playSuccessChime(soundEnabled);
    pushToast(`Whitelisted device '${entry.name}'.`, "safe");
    await refreshAll();
  };

  const handleRevokeWhitelist = async (entry: WhitelistEntry) => {
    if (!entry.id) return;
    try {
      await apiClient.deleteWhitelistEntry(entry.id);
      pushToast(`Revoked whitelist rule for '${entry.name}'.`, "warning");
      await refreshAll();
    } catch (err) {
      pushToast(`Revocation failed: ${formatApiError(err, "Error")}`, "danger");
    }
  };

  const handleVerifyIntegrity = async () => {
    try {
      const res = await apiClient.verifyEventsIntegrity();
      setIntegrity(res);
      if (res.valid) {
        pushToast(
          `SHA-256 event hash chain verified (${res.checked_count} event(s) intact).`,
          "safe",
        );
      } else {
        pushToast(
          `Event hash chain integrity warning: ${res.broken_ids.length} broken record(s)!`,
          "danger",
        );
      }
    } catch (err) {
      pushToast(`Integrity check failed: ${formatApiError(err, "Error")}`, "danger");
    }
  };

  const handleCreateBackup = async (rethrow = false) => {
    setBackupBusy(true);
    try {
      const res = await apiClient.createDatabaseBackup();
      setBackupModalData(res);
      pushToast(`Verified SQLite backup created: ${res.backup_file}`, "safe");
      await refreshCoreData();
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
      await refreshAll();
      pushToast(
        `Restored SQLite database from '${res.restored_from}' (${res.event_count} events verified).`,
        "safe",
      );
    } catch (err) {
      pushToast(`Database restore failed: ${formatApiError(err, "Restore error")}`, "danger");
      throw err;
    }
  };

  const handlePurgeRetention = async (days: number) => {
    try {
      const res = await apiClient.purgeRetention(days);
      await refreshAll();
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

  const handleRangeChange = async (range: ActivityTimeRange) => {
    setActiveRange(range);
    try {
      const res = await apiClient.getActivityAnalytics(range);
      setAnalytics(res);
    } catch {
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
    document.getElementById(targetId)?.scrollIntoView({ behavior: "smooth", block: "start" });
    if (isMobileViewport()) {
      setSidebarCollapsed(true);
    }
  };

  // Urgent Banner Calculation from Authoritative Summary Devices
  const blockedSummaryDevice = summary?.devices.find((d) => d.verdict === "BLOCKED") ?? null;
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
        mobileOpen={!sidebarCollapsed && isMobileViewport()}
        activeSection={activeSection}
        connectedDevicesCount={summary?.connected_devices ?? 0}
        quarantinedCount={summary?.quarantined_count ?? 0}
        wsConnected={wsConnected}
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

      <div className="app-main-wrap">
        <Topbar
          sidebarCollapsed={sidebarCollapsed}
          searchTerm={searchTerm}
          soundEnabled={soundEnabled}
          policyMode={policyMode}
          capabilities={capabilities}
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
        />

        <main className="app-main" id="main-content" tabIndex={-1}>
          {showAlertBanner && blockedSummaryDevice ? (
            <section id="security-alert-banner" className="alert-banner" role="alert">
              <div className="alert-banner-left">
                <div className="alert-banner-icon" aria-hidden="true">
                  <ShieldAlert size={18} />
                </div>
                <div className="alert-banner-copy">
                  <div id="alert-banner-title" className="alert-banner-title">
                    CRITICAL HARDWARE THREAT INTERCEPTED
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

          <OverviewSection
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
            onConfirmQuarantineAction={(record, action) => setQuarantinePrompt({ record, action })}
            onVerifyIntegrity={() => void handleVerifyIntegrity()}
            onCreateBackup={() => void handleCreateBackup()}
            onDownloadReport={handleDownloadReport}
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
        </main>
      </div>

      {/* Native <dialog> Modals */}
      <DeviceInspectionDialog
        open={inspectDeviceId !== null}
        deviceId={inspectDeviceId}
        summaryDevice={inspectSummaryDevice}
        allScans={fileScans}
        onClose={() => setInspectDeviceId(null)}
        onBlockDevice={(devId) => handleBlockDevice(devId, true)}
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
          inspectFile &&
            quarantineRecords.some((rec) => {
              if (rec.status !== "quarantined") return false;
              const fullSrc = resolveFullSourcePath(inspectFile, fileScans);
              return (
                (fullSrc !== null && rec.original_path.toLowerCase() === fullSrc.toLowerCase()) ||
                (Boolean(inspectFile.sha256) && rec.sha256 === inspectFile.sha256)
              );
            }),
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
        title={threatDecision?.title ?? "Real-Time Threat Decision"}
        message={threatDecision?.message ?? ""}
        policyMode={policyMode}
        canBlockPorts={Boolean(capabilities?.enforcement.can_block_ports)}
        onClose={() => setThreatDecision(null)}
        onBlockDevice={(devId) => handleBlockDevice(devId, true)}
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
        onCreateBackup={() => handleCreateBackup(true)}
        onRestoreBackup={handleRestoreBackup}
        onPurgeRetention={handlePurgeRetention}
        onDownloadReport={handleDownloadReport}
      />

      <BackupResultDialog
        open={backupModalData !== null}
        backup={backupModalData}
        onClose={() => setBackupModalData(null)}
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
