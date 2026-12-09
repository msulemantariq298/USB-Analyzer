import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  DatabaseBackup,
  Download,
  FileJson,
  FileText,
  Filter,
  ListFilter,
  RefreshCw,
  RotateCcw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Table,
  Trash2,
  Usb,
} from "lucide-react";
import { useId, useLayoutEffect, useRef } from "react";
import { REPORT_DOWNLOAD_URLS } from "../api/client";
import type {
  AuditLogRecord,
  DeviceEvent,
  EventsIntegrityResponse,
  FileAnalysisRecord,
  FileScanSummary,
  PolicyMode,
  QuarantineRecord,
  QuarantineStatus,
  ScannerRulesResponse,
  SummaryDeviceItem,
  VerdictCategory,
} from "../types/api";
import {
  classifyEventVerdict,
  extractParam,
  extractSerial,
  formatBytes,
  formatDateTime,
  formatDeviceReason,
  formatEventReason,
  formatHex,
  formatTimestamp,
  getFileSizeBytes,
  getFileVolumePath,
  getVerdictCategory,
  isFileAlreadyQuarantined,
  isValidSha256Hex,
  resolveDeviceCategory,
  resolveFullSourcePath,
} from "../utils/format";
import {
  type EnforcementPresentation,
  enforcementPresentation,
  eventActionText,
  resolveDeviceEnforcement,
  resolveFileClassification,
  scanClassificationPresentation,
  summarizeScanGaps,
} from "../utils/status";
import { CustomMenu, type MenuOptionItem } from "./CustomMenu";
import { DeviceIcon } from "./DeviceIcon";
import { ScrollRegion } from "./ScrollRegion";

export type InspectionTab = "devices" | "events" | "files" | "quarantine" | "audit";
export type VerdictFilterValue = "all" | VerdictCategory;

interface InspectionSectionProps {
  activeTab: InspectionTab;
  onTabChange: (tab: InspectionTab) => void;
  verdictFilter: VerdictFilterValue;
  onVerdictFilterChange: (val: VerdictFilterValue) => void;
  searchTerm: string;
  policyMode: PolicyMode;
  devices: SummaryDeviceItem[];
  events: DeviceEvent[];
  eventsTotalCount: number;
  eventsPage: number;
  eventsPageSize: number;
  eventTypeFilter: string;
  onEventTypeFilterChange: (val: string) => void;
  onEventsPageChange: (nextPage: number) => void;
  fileScans: FileScanSummary[];
  fileAnalyses: FileAnalysisRecord[];
  scannerRules: ScannerRulesResponse | null;
  quarantineRecords: QuarantineRecord[];
  quarantineStatusFilter: "all" | QuarantineStatus;
  onQuarantineStatusFilterChange: (status: "all" | QuarantineStatus) => void;
  auditLogs: AuditLogRecord[];
  integrity: EventsIntegrityResponse | null;
  scanningStorage: boolean;
  refreshing: boolean;
  onScanStorage: () => void;
  onRefreshAll: () => void;
  onOpenClearLogDialog: () => void;
  onInspectDevice: (deviceId: string, eventId?: string) => void;
  onInspectFile: (file: FileAnalysisRecord) => void;
  onIsolateFile: (file: FileAnalysisRecord) => void;
  onConfirmQuarantineAction: (record: QuarantineRecord, action: "restore" | "delete") => void;
  onVerifyIntegrity: () => void;
  onCreateBackup: () => void;
  onDownloadReport: (url: string, label: string) => void;
  /** Last core-data refresh failed; empty tables must show an error, not "no data". */
  loadError?: string | null;
  eventsError?: string | null;
  onRetryLoad?: () => void;
}

function LoadErrorState({
  title,
  message,
  onRetry,
}: {
  title: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="empty-state-wrap" role="alert">
      <AlertTriangle size={26} className="empty-icon-shield" aria-hidden="true" />
      <strong className="empty-title">{title}</strong>
      <span className="empty-desc">{message}</span>
      {onRetry ? (
        <button type="button" className="btn-secondary btn-sm" onClick={onRetry}>
          <RefreshCw size={13} aria-hidden="true" />
          <span>Retry</span>
        </button>
      ) : null}
    </div>
  );
}

const TABS: Array<{ id: InspectionTab; label: string }> = [
  { id: "devices", label: "Devices" },
  { id: "events", label: "Event Log" },
  { id: "files", label: "Files" },
  { id: "quarantine", label: "Quarantine Vault" },
  { id: "audit", label: "Audit Trail" },
];

const VERDICT_FILTER_ITEMS: MenuOptionItem[] = [
  {
    value: "all",
    title: "All Verdicts",
    subtitle: "Show every recorded hardware entry",
    icon: <ListFilter size={14} aria-hidden="true" />,
  },
  {
    value: "safe",
    title: "Safe Only",
    subtitle: "No active threat indicators",
    icon: <ShieldCheck size={14} aria-hidden="true" />,
  },
  {
    value: "warning",
    title: "Warnings / Held",
    subtitle: "Zero-trust held or flagged activity (port not confirmed disabled)",
    icon: <AlertTriangle size={14} aria-hidden="true" />,
  },
  {
    value: "danger",
    title: "Threats",
    subtitle: "Malicious hardware; BLOCKED only when the port is confirmed disabled",
    icon: <ShieldAlert size={14} aria-hidden="true" />,
  },
];

const EXPORT_ITEMS: MenuOptionItem[] = [
  {
    value: "csv",
    title: "CSV Export",
    subtitle: "Events, devices & file hashes",
    icon: <Table size={14} aria-hidden="true" />,
  },
  {
    value: "json",
    title: "JSON Export",
    subtitle: "Structured telemetry event archive",
    icon: <FileJson size={14} aria-hidden="true" />,
  },
  {
    value: "pdf",
    title: "PDF Report",
    subtitle: "Executive & forensic summary",
    icon: <FileText size={14} aria-hidden="true" />,
  },
];

function VerdictBadge({
  category,
  enforcement = null,
}: {
  category: VerdictCategory;
  enforcement?: EnforcementPresentation | null;
}) {
  if (category === "danger") {
    // "BLOCKED" only when the OS confirmed the port is disabled (contract C1).
    return (
      <span className="badge-status badge-danger" title={enforcement?.label}>
        <ShieldAlert size={11} aria-hidden="true" />
        <span>{enforcement?.confirmedBlocked ? "BLOCKED" : "THREAT"}</span>
      </span>
    );
  }
  if (category === "warning") {
    return (
      <span className="badge-status badge-warning">
        <AlertTriangle size={11} aria-hidden="true" />
        <span>WARNING</span>
      </span>
    );
  }
  return (
    <span className="badge-status badge-safe">
      <ShieldCheck size={11} aria-hidden="true" />
      <span>SAFE</span>
    </span>
  );
}

function ActionStatusIcon({ category }: { category: VerdictCategory }) {
  if (category === "danger") {
    return <ShieldAlert size={14} className="action-icon-danger" aria-hidden="true" />;
  }
  if (category === "warning") {
    return <AlertTriangle size={14} className="action-icon-warning" aria-hidden="true" />;
  }
  return <CheckCircle2 size={14} className="action-icon-safe" aria-hidden="true" />;
}

export function InspectionSection({
  activeTab,
  onTabChange,
  verdictFilter,
  onVerdictFilterChange,
  searchTerm,
  policyMode,
  devices,
  events,
  eventsTotalCount,
  eventsPage,
  eventsPageSize,
  eventTypeFilter,
  onEventTypeFilterChange,
  onEventsPageChange,
  fileScans,
  fileAnalyses,
  scannerRules,
  quarantineRecords,
  quarantineStatusFilter,
  onQuarantineStatusFilterChange,
  auditLogs,
  integrity,
  scanningStorage,
  refreshing,
  onScanStorage,
  onRefreshAll,
  onOpenClearLogDialog,
  onInspectDevice,
  onInspectFile,
  onIsolateFile,
  onConfirmQuarantineAction,
  onVerifyIntegrity,
  onCreateBackup,
  onDownloadReport,
  loadError = null,
  eventsError = null,
  onRetryLoad,
}: InspectionSectionProps) {
  const tabListRef = useRef<HTMLDivElement>(null);
  const gliderRef = useRef<HTMLSpanElement>(null);
  const baseId = useId();

  useLayoutEffect(() => {
    const container = tabListRef.current;
    const glider = gliderRef.current;
    if (!container || !glider) return;
    const syncGlider = () => {
      const activeBtn = container.querySelector<HTMLButtonElement>(`#${baseId}-tab-${activeTab}`);
      if (!activeBtn || activeBtn.offsetWidth === 0) {
        glider.style.opacity = "0";
        return;
      }
      glider.style.opacity = "1";
      glider.style.width = `${activeBtn.offsetWidth}px`;
      glider.style.transform = `translateX(${activeBtn.offsetLeft}px)`;
    };
    syncGlider();
    const frame = window.requestAnimationFrame(syncGlider);
    window.addEventListener("resize", syncGlider);
    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(syncGlider);
      observer.observe(container);
    }
    return () => {
      window.cancelAnimationFrame(frame);
      window.removeEventListener("resize", syncGlider);
      observer?.disconnect();
    };
  }, [activeTab, baseId]);

  const filterLabelMap: Record<VerdictFilterValue, string> = {
    all: "All",
    safe: "Safe",
    warning: "Warnings",
    danger: "Threats",
  };

  const q = searchTerm.trim().toLowerCase();

  // Filter Devices (from authoritative /api/v1/summary)
  const filteredDevices = devices.filter((dev) => {
    const category = getVerdictCategory(dev.severity, "", dev.verdict, dev.action);
    if (verdictFilter !== "all" && category !== verdictFilter) return false;
    if (!q) return true;
    return (
      dev.device_id.toLowerCase().includes(q) ||
      dev.name.toLowerCase().includes(q) ||
      dev.vendor_id.toLowerCase().includes(q) ||
      dev.product_id.toLowerCase().includes(q) ||
      dev.serial_number.toLowerCase().includes(q) ||
      dev.reason.toLowerCase().includes(q) ||
      dev.action.toLowerCase().includes(q)
    );
  });

  // Filter Files (from /api/v1/storage/results)
  const filteredFiles = fileAnalyses.filter((f) => {
    const score = Number(f.risk_score ?? 0);
    const flags = f.flags ?? [];
    if (verdictFilter !== "all") {
      const pres = scanClassificationPresentation(resolveFileClassification(f));
      const isDanger =
        pres.tone === "danger" ||
        score >= 50 ||
        flags.some(
          (fl) =>
            fl.startsWith("yara:") ||
            fl.startsWith("malware_hash:") ||
            fl === "eicar_test_file" ||
            fl === "os_detected_malware",
        );
      const isWarning = !isDanger && (score >= 20 || flags.length > 0 || pres.tone !== "safe");
      if (verdictFilter === "danger" && !isDanger) return false;
      if (verdictFilter === "warning" && !isWarning) return false;
      if (verdictFilter === "safe" && (isDanger || isWarning)) return false;
    }
    if (!q) return true;
    const vol = getFileVolumePath(f, fileScans);
    return (
      f.path.toLowerCase().includes(q) ||
      (f.sha256 ?? "").toLowerCase().includes(q) ||
      (f.md5 ?? "").toLowerCase().includes(q) ||
      (f.file_type ?? "").toLowerCase().includes(q) ||
      vol.toLowerCase().includes(q) ||
      flags.some((fl) => fl.toLowerCase().includes(q))
    );
  });

  const scanGaps = summarizeScanGaps(fileScans);
  const yaraActive = scannerRules ? Boolean(scannerRules.yara_x_active) : null;

  const scanErrors = fileScans.flatMap((scan) =>
    (scan.errors ?? []).map((err) => ({
      scanId: scan.scan_id,
      volumePath: scan.volume_path,
      ...err,
    })),
  );

  // Filter Quarantine
  const filteredQuarantine = quarantineRecords.filter((rec) => {
    if (quarantineStatusFilter !== "all" && rec.status !== quarantineStatusFilter) {
      return false;
    }
    if (!q) return true;
    return (
      rec.original_filename.toLowerCase().includes(q) ||
      rec.original_path.toLowerCase().includes(q) ||
      rec.device_id.toLowerCase().includes(q) ||
      rec.sha256.toLowerCase().includes(q) ||
      rec.reason.toLowerCase().includes(q)
    );
  });

  // Filter Audit Trail
  const filteredAudit = auditLogs.filter((item) => {
    if (!q) return true;
    return (
      item.actor.toLowerCase().includes(q) ||
      item.action.toLowerCase().includes(q) ||
      item.target_type.toLowerCase().includes(q) ||
      (item.target_id ?? "").toLowerCase().includes(q) ||
      item.status.toLowerCase().includes(q)
    );
  });

  const totalPages = Math.max(1, Math.ceil(eventsTotalCount / eventsPageSize));

  const handleTabKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const idx = TABS.findIndex((t) => t.id === activeTab);
    if (idx < 0) return;
    let nextIdx = -1;
    if (event.key === "ArrowRight") nextIdx = (idx + 1) % TABS.length;
    else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + TABS.length) % TABS.length;
    else if (event.key === "Home") nextIdx = 0;
    else if (event.key === "End") nextIdx = TABS.length - 1;
    if (nextIdx >= 0) {
      event.preventDefault();
      const targetTab = TABS[nextIdx];
      if (targetTab) {
        onTabChange(targetTab.id);
        const btns = tabListRef.current?.querySelectorAll<HTMLButtonElement>('[role="tab"]');
        btns?.[nextIdx]?.focus();
      }
    }
  };

  return (
    <section className="console-band audit-log-section" id="section-monitor">
      <div className="band-header">
        <div className="band-title-group">
          <h2 className="band-title">Hardware &amp; File Inspection</h2>
          <p className="band-subtitle">
            Peripherals, paginated telemetry, YARA-X file analysis, quarantine vault, and audit
            trail.
          </p>
        </div>

        <div className="band-header-controls">
          <div
            ref={tabListRef}
            className="audit-tab-switcher has-glider"
            role="tablist"
            aria-label="Inspection view"
            onKeyDown={handleTabKeyDown}
          >
            <span ref={gliderRef} className="seg-glider" aria-hidden="true" />
            {TABS.map((tab) => {
              const selected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  id={`${baseId}-tab-${tab.id}`}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  tabIndex={selected ? 0 : -1}
                  className={`btn-audit-tab ${selected ? "active" : ""}`.trim()}
                  onClick={() => onTabChange(tab.id)}
                >
                  {tab.label}
                  {tab.id === "quarantine" &&
                  quarantineRecords.filter((r) => r.status === "quarantined").length > 0 ? (
                    <span className="tab-count-pill tabular-num">
                      {quarantineRecords.filter((r) => r.status === "quarantined").length}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>

          <CustomMenu
            id="audit-filter-menu-wrap"
            selectedValue={verdictFilter}
            items={VERDICT_FILTER_ITEMS}
            onSelect={(val) => onVerdictFilterChange(val as VerdictFilterValue)}
            triggerLabel={
              <>
                <Filter size={14} aria-hidden="true" />
                <span>
                  Verdict: <strong id="audit-filter-label">{filterLabelMap[verdictFilter]}</strong>
                </span>
              </>
            }
          />

          <button
            type="button"
            className={`btn-accent btn-sm ${scanningStorage ? "is-spinning" : ""}`.trim()}
            id="scan-storage-btn"
            disabled={scanningStorage}
            title="Deep scan connected USB drives (hashes, magic types, entropy, metadata, and YARA-X rules)"
            onClick={onScanStorage}
          >
            <ScanSearch size={14} aria-hidden="true" />
            <span>{scanningStorage ? "Scanning..." : "Scan USB Files"}</span>
          </button>

          <button
            type="button"
            className={`btn-secondary btn-sm ${refreshing ? "is-spinning" : ""}`.trim()}
            id="refresh-btn"
            disabled={refreshing}
            title="Sync hardware inventory and refresh telemetry"
            onClick={onRefreshAll}
          >
            <RefreshCw size={14} aria-hidden="true" />
            <span>Refresh</span>
          </button>

          <button
            type="button"
            className="btn-secondary btn-danger-ghost btn-sm"
            id="clear-log-btn"
            title="Clear recorded database events (confirmation required)"
            onClick={onOpenClearLogDialog}
          >
            <Trash2 size={14} aria-hidden="true" />
            <span>Clear Log</span>
          </button>

          <CustomMenu
            id="export-menu-wrap"
            ariaLabel="Export telemetry reports"
            roleType="menuitem"
            items={EXPORT_ITEMS}
            onSelect={(val) => {
              if (val === "csv") onDownloadReport(REPORT_DOWNLOAD_URLS.csv, "CSV export");
              else if (val === "json") onDownloadReport(REPORT_DOWNLOAD_URLS.json, "JSON export");
              else if (val === "pdf")
                onDownloadReport(REPORT_DOWNLOAD_URLS.pdf, "PDF incident report");
            }}
            triggerLabel={
              <>
                <Download size={14} aria-hidden="true" />
                <span>Export</span>
              </>
            }
          />
        </div>
      </div>

      {/* PANEL 1: DEVICES (Authoritative /api/v1/summary devices) */}
      <div
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-devices`}
        hidden={activeTab !== "devices"}
      >
        {activeTab === "devices" ? (
          <ScrollRegion
            className="table-responsive is-tab-switching"
            label="Connected and historical USB devices"
          >
            <table className="audit-data-table" id="events-table">
              <thead>
                <tr>
                  <th scope="col" className="col-w-time">
                    Time
                  </th>
                  <th scope="col">Peripheral / Hardware ID</th>
                  <th scope="col">Bus Class</th>
                  <th scope="col">Verdict</th>
                  <th scope="col">Diagnostic / Policy</th>
                  <th scope="col">Action Taken</th>
                  <th scope="col" className="col-align-right col-w-inspect">
                    Inspect
                  </th>
                </tr>
              </thead>
              <tbody>
                {filteredDevices.length === 0 && loadError && devices.length === 0 ? (
                  <tr className="table-empty-row">
                    <td colSpan={7}>
                      <LoadErrorState
                        title="Unable to Load Devices"
                        message={loadError}
                        onRetry={onRetryLoad}
                      />
                    </td>
                  </tr>
                ) : filteredDevices.length === 0 ? (
                  <tr className="table-empty-row">
                    <td colSpan={7}>
                      <div className="empty-state-wrap">
                        <Usb size={26} className="empty-icon-shield" aria-hidden="true" />
                        <strong className="empty-title">
                          {q || verdictFilter !== "all"
                            ? "No Matching Devices Found"
                            : "No Hardware Events Recorded Yet"}
                        </strong>
                        <span className="empty-desc">
                          {q || verdictFilter !== "all"
                            ? "No recorded devices match your active search text or verdict filter."
                            : "Plug in a physical USB drive or peripheral, or click Refresh to synchronize attached devices."}
                        </span>
                      </div>
                    </td>
                  </tr>
                ) : (
                  filteredDevices.map((dev) => {
                    const cat = resolveDeviceCategory(dev.name, "", dev.device_type);
                    const verdictCat = getVerdictCategory(
                      dev.severity,
                      "",
                      dev.verdict,
                      dev.action,
                    );
                    const devEnforcement = resolveDeviceEnforcement(dev);
                    const devEnforcementPres = devEnforcement
                      ? enforcementPresentation(devEnforcement)
                      : null;
                    return (
                      <tr key={dev.device_id}>
                        <td className="th-timestamp">{formatTimestamp(dev.latest_time)}</td>
                        <td>
                          <div className="peripheral-cell">
                            <div className={`device-category-icon ${cat.colorClass}`}>
                              <DeviceIcon kind={cat.icon} size={15} />
                            </div>
                            <div className="peripheral-meta">
                              <span className="peripheral-name">
                                {dev.name}
                                {dev.is_disconnected ? (
                                  <span className="detached-pill">Detached</span>
                                ) : null}
                              </span>
                              <span className="peripheral-ids">
                                VID: {formatHex(dev.vendor_id)} | PID: {formatHex(dev.product_id)} |
                                SN: {dev.serial_number || "N/A"}
                              </span>
                            </div>
                          </div>
                        </td>
                        <td className="bus-class-cell">{cat.category}</td>
                        <td>
                          <VerdictBadge category={verdictCat} enforcement={devEnforcementPres} />
                        </td>
                        <td className="reason-cell">{formatDeviceReason(dev.reason)}</td>
                        <td>
                          <div className="action-taken-cell" title={dev.action}>
                            <ActionStatusIcon category={verdictCat} />
                            <span>
                              {devEnforcementPres ? devEnforcementPres.label : dev.action}
                            </span>
                          </div>
                        </td>
                        <td>
                          <div className="table-actions-cell">
                            <button
                              type="button"
                              className="btn-table-inspect"
                              onClick={() => onInspectDevice(dev.device_id)}
                            >
                              Inspect
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </ScrollRegion>
        ) : null}
      </div>

      {/* PANEL 2: PAGINATED EVENT LOG (/api/v1/events with X-Total-Count) */}
      <div role="tabpanel" aria-labelledby={`${baseId}-tab-events`} hidden={activeTab !== "events"}>
        {activeTab === "events" ? (
          <div className="is-tab-switching">
            <div className="table-subbar">
              <div className="table-subbar-left">
                <label htmlFor="event-type-filter" className="subbar-label">
                  Event Type:
                </label>
                <input
                  id="event-type-filter"
                  type="text"
                  className="form-input form-input-compact"
                  placeholder="e.g. scan.completed, device.blocked"
                  value={eventTypeFilter}
                  onChange={(e) => onEventTypeFilterChange(e.target.value)}
                />
              </div>
              <div className="table-subbar-right tabular-num">
                Showing {events.length} of {eventsTotalCount} event
                {eventsTotalCount === 1 ? "" : "s"}
              </div>
            </div>

            <ScrollRegion label="Paginated telemetry event log">
              <table className="audit-data-table">
                <thead>
                  <tr>
                    <th scope="col" className="col-w-time">
                      Time
                    </th>
                    <th scope="col">Peripheral / Hardware ID</th>
                    <th scope="col">Event Type</th>
                    <th scope="col">Verdict</th>
                    <th scope="col">Diagnostic / Policy</th>
                    <th scope="col">Action Taken</th>
                    <th scope="col" className="col-align-right col-w-inspect">
                      Inspect
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {events.length === 0 && eventsError ? (
                    <tr className="table-empty-row">
                      <td colSpan={7}>
                        <LoadErrorState
                          title="Unable to Load Events"
                          message={eventsError}
                          onRetry={onRetryLoad}
                        />
                      </td>
                    </tr>
                  ) : events.length === 0 ? (
                    <tr className="table-empty-row">
                      <td colSpan={7}>
                        <div className="empty-state-wrap">
                          <Usb size={26} className="empty-icon-shield" aria-hidden="true" />
                          <strong className="empty-title">No Events Found</strong>
                          <span className="empty-desc">
                            Adjust your search query, verdict filter, or event type filter.
                          </span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    events.map((ev) => {
                      const det = ev.details ?? {};
                      const name = String(det.name ?? det.friendly_name ?? ev.device_id);
                      const vid = formatHex(det.vendor_id ?? extractParam(ev.device_id, "VID_"));
                      const pid = formatHex(det.product_id ?? extractParam(ev.device_id, "PID_"));
                      const serial = String(
                        det.serial_number ?? (extractSerial(ev.device_id) || "N/A"),
                      );
                      const cat = resolveDeviceCategory(
                        name,
                        String(det.device_class ?? ""),
                        String(det.device_type ?? ""),
                      );
                      const verdictCat = classifyEventVerdict(ev);
                      // Console HID policy decisions and containment events show truthful
                      // labels; the backend free text stays available as a tooltip.
                      const { text: actionText, enforcement: evEnforcement } = eventActionText(
                        ev.event_type,
                        det,
                      );
                      const evEnforcementPres = evEnforcement
                        ? enforcementPresentation(evEnforcement)
                        : null;
                      const rawAction = String(det.action_taken ?? det.action ?? ev.event_type);
                      return (
                        <tr key={ev.id}>
                          <td className="th-timestamp">{formatTimestamp(ev.time)}</td>
                          <td>
                            <div className="peripheral-cell">
                              <div className={`device-category-icon ${cat.colorClass}`}>
                                <DeviceIcon kind={cat.icon} size={15} />
                              </div>
                              <div className="peripheral-meta">
                                <span className="peripheral-name">{name}</span>
                                <span className="peripheral-ids">
                                  VID: {vid} | PID: {pid} | SN: {serial}
                                </span>
                              </div>
                            </div>
                          </td>
                          <td className="bus-class-cell mono-cell">{ev.event_type}</td>
                          <td>
                            <VerdictBadge category={verdictCat} enforcement={evEnforcementPres} />
                          </td>
                          <td className="reason-cell">{formatEventReason(ev)}</td>
                          <td>
                            <div className="action-taken-cell" title={rawAction}>
                              <ActionStatusIcon category={verdictCat} />
                              <span>{actionText}</span>
                            </div>
                          </td>
                          <td>
                            <div className="table-actions-cell">
                              <button
                                type="button"
                                className="btn-table-inspect"
                                onClick={() => onInspectDevice(ev.device_id, ev.id)}
                              >
                                Inspect
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </ScrollRegion>

            <div className="pagination-bar">
              <span className="pagination-info tabular-num">
                Page {eventsPage + 1} of {totalPages}
              </span>
              <div className="pagination-controls">
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={eventsPage <= 0}
                  onClick={() => onEventsPageChange(eventsPage - 1)}
                >
                  <ChevronLeft size={14} aria-hidden="true" />
                  <span>Previous</span>
                </button>
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={eventsPage + 1 >= totalPages}
                  onClick={() => onEventsPageChange(eventsPage + 1)}
                >
                  <span>Next</span>
                  <ChevronRight size={14} aria-hidden="true" />
                </button>
              </div>
            </div>
          </div>
        ) : null}
      </div>

      {/* PANEL 3: FILES & YARA-X STORAGE RESULTS */}
      <div role="tabpanel" aria-labelledby={`${baseId}-tab-files`} hidden={activeTab !== "files"}>
        {activeTab === "files" ? (
          <div className="is-tab-switching">
            <div className="table-subbar">
              <div className="table-subbar-left">
                {scannerRules ? (
                  <span
                    className="scanner-rules-pill tabular-num"
                    title={`Rule set version: ${scannerRules.rule_set_version}`}
                  >
                    <ShieldCheck size={13} aria-hidden="true" />
                    <span>
                      Engine: <strong>{scannerRules.engine_mode}</strong> ·{" "}
                      {yaraActive
                        ? `${scannerRules.rules.length} YARA-X rule(s)`
                        : "YARA-X inactive (heuristics only)"}{" "}
                      · v{String(scannerRules.rule_set_version ?? "").slice(0, 12)} ·{" "}
                      {scannerRules.hash_ioc_count} hash IOC(s)
                    </span>
                  </span>
                ) : (
                  <span className="subbar-label">Storage Forensic Findings</span>
                )}
              </div>
              <div className="table-subbar-right tabular-num">
                {fileScans.length} scan(s) · {filteredFiles.length} file(s)
              </div>
            </div>

            {scanGaps.incomplete ? (
              <div className="inline-warning-banner" role="alert">
                <AlertTriangle size={16} aria-hidden="true" />
                <div className="inline-banner-copy">
                  <strong>Scan Coverage Incomplete</strong>
                  <span>
                    {scanGaps.messages.join(" ")} Files that were not fully inspected are never
                    reported as clean.
                  </span>
                </div>
              </div>
            ) : null}

            {loadError && fileScans.length === 0 && fileAnalyses.length === 0 ? (
              <LoadErrorState
                title="Unable to Load Scan Results"
                message={loadError}
                onRetry={onRetryLoad}
              />
            ) : null}

            {scanErrors.length > 0 ? (
              <div className="inline-warning-banner" role="alert">
                <AlertTriangle size={16} aria-hidden="true" />
                <div className="inline-banner-copy">
                  <strong>Scan Errors / Skipped Paths ({scanErrors.length})</strong>
                  <span>
                    {scanErrors
                      .slice(0, 3)
                      .map(
                        (e) =>
                          `${e.path || e.volumePath}: ${e.error || e.message || e.threat || "Read error"}`,
                      )
                      .join(" | ")}
                  </span>
                </div>
              </div>
            ) : null}

            <ScrollRegion label="Scanned USB storage files">
              <table className="audit-data-table" id="file-analysis-table">
                <thead>
                  <tr>
                    <th scope="col">File &amp; Origin</th>
                    <th scope="col">File Type (Magic vs Ext)</th>
                    <th scope="col" className="col-w-entropy">
                      Entropy
                    </th>
                    <th scope="col" className="col-w-risk">
                      Risk Score
                    </th>
                    <th scope="col">Digests &amp; Indicators</th>
                    <th scope="col" className="col-align-right col-w-actions">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody id="file-analysis-table-body">
                  {filteredFiles.length === 0 ? (
                    <tr className="table-empty-row">
                      <td colSpan={6}>
                        <div className="empty-state-wrap">
                          <ScanSearch size={26} className="empty-icon-shield" aria-hidden="true" />
                          <strong className="empty-title">
                            {q || verdictFilter !== "all"
                              ? "No Analyzed Files Match Current Filter"
                              : "No USB Storage Files Scanned Yet"}
                          </strong>
                          <span className="empty-desc">
                            {q || verdictFilter !== "all"
                              ? "Clear your search query or verdict filter to inspect all scanned files."
                              : "Connect a USB flash drive and click Scan USB Files to inspect hashes, magic signatures, entropy, metadata, and YARA-X matches."}
                          </span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    filteredFiles.map((f, idx) => {
                      const score = Number(f.risk_score ?? 0);
                      const entropy = Number(f.entropy ?? 0);
                      const entropyPct = Math.min(100, Math.round((entropy / 8.0) * 100));
                      const meta = f.metadata ?? {};
                      const mismatch = Boolean(meta.extension_mismatch);
                      const isHiddenOrSys = Boolean(meta.hidden || meta.system);
                      const changeStatus = String(f.change_status ?? "initial").toLowerCase();
                      const flags = f.flags ?? [];
                      const volPath = getFileVolumePath(f, fileScans);
                      const fileSize = getFileSizeBytes(f);
                      const fullPath = resolveFullSourcePath(f, fileScans);
                      const isAlreadyIsolated = isFileAlreadyQuarantined(
                        f,
                        fileScans,
                        quarantineRecords,
                      );

                      const filePres = scanClassificationPresentation(resolveFileClassification(f));
                      const isUnreadableOrMissing =
                        !fullPath ||
                        !f.device_id ||
                        filePres.classification === "unable_to_scan" ||
                        filePres.classification === "error" ||
                        filePres.classification === "excluded" ||
                        (typeof f.sha256 === "string" &&
                          /^\((unreadable|locked|error)/i.test(f.sha256.trim()));

                      const riskFillClass =
                        filePres.classification === "confirmed_malicious" || score >= 50
                          ? "fill-danger"
                          : filePres.classification === "untrusted" ||
                              filePres.classification === "suspicious" ||
                              score >= 20
                            ? "fill-warning"
                            : "fill-safe";
                      const entropyFillClass =
                        entropy >= 7.2 && !meta.expected_compressed
                          ? "fill-danger"
                          : entropy >= 6.8 && !meta.expected_compressed
                            ? "fill-warning"
                            : "fill-blue";
                      const entropyLabel =
                        meta.expected_compressed && entropy >= 6.8
                          ? "Compressed"
                          : entropy >= 7.2
                            ? "High Packed"
                            : entropy >= 6.8
                              ? "Elevated"
                              : "Normal";
                      // Incomplete coverage is never labelled CLEAN, whatever the score.
                      const riskLabel = filePres.incomplete
                        ? filePres.badge
                        : filePres.classification === "untrusted"
                          ? "UNTRUSTED"
                          : score >= 80
                            ? "CRITICAL"
                            : score >= 50 || filePres.classification === "confirmed_malicious"
                              ? "HIGH"
                              : score >= 20 || filePres.classification === "suspicious"
                                ? "SUSPICIOUS"
                                : "CLEAN";

                      return (
                        <tr key={f.id ?? `${f.scan_id ?? "scan"}-${f.path}-${idx}`}>
                          <td>
                            <div className="file-cell-wrap">
                              <div className="file-name-row">
                                <span className="file-path-title">{f.path}</span>
                                {changeStatus === "new" ? (
                                  <span className="change-pill is-new">NEW</span>
                                ) : changeStatus === "modified" ? (
                                  <span className="change-pill is-modified">MODIFIED</span>
                                ) : null}
                                {isHiddenOrSys ? (
                                  <span className="change-pill">
                                    {meta.system ? "SYSTEM" : "HIDDEN"}
                                  </span>
                                ) : null}
                              </div>
                              <span className="file-sub-meta tabular-num">
                                {volPath} · {formatBytes(fileSize)}
                              </span>
                            </div>
                          </td>
                          <td>
                            <div className="file-cell-wrap">
                              <span className="file-type-name">
                                {f.file_type || meta.magic_type || "Unclassified Binary"}
                              </span>
                              <span className="file-sub-meta">
                                Ext: {meta.extension || "(none)"}
                                {mismatch ? (
                                  <strong className="mismatch-text"> · MISMATCH</strong>
                                ) : null}
                              </span>
                            </div>
                          </td>
                          <td>
                            <div className="metric-bar-stack">
                              <div className="metric-bar-head tabular-num">
                                <span>{entropy.toFixed(2)} b/B</span>
                                <span className="metric-bar-sub">{entropyLabel}</span>
                              </div>
                              <div className="metric-bar-track">
                                <div
                                  className={`metric-bar-fill ${entropyFillClass}`}
                                  style={{ width: `${entropyPct}%` }}
                                />
                              </div>
                            </div>
                          </td>
                          <td>
                            <div className="metric-bar-stack">
                              <div className="metric-bar-head tabular-num">
                                <span>{score} / 100</span>
                                <span className="metric-bar-sub" title={filePres.label}>
                                  {riskLabel}
                                </span>
                              </div>
                              <div className="metric-bar-track">
                                <div
                                  className={`metric-bar-fill ${riskFillClass}`}
                                  style={{ width: `${score}%` }}
                                />
                              </div>
                            </div>
                          </td>
                          <td>
                            <div className="file-cell-wrap">
                              <span className="file-sub-meta tabular-num" title={f.sha256 ?? ""}>
                                SHA256:{" "}
                                {isValidSha256Hex(f.sha256)
                                  ? `${f.sha256.trim().slice(0, 16)}...`
                                  : f.sha256 || "Not computed"}
                              </span>
                              {f.md5 ? (
                                <span className="file-sub-meta tabular-num">
                                  MD5: {f.md5.slice(0, 16)}...
                                </span>
                              ) : null}
                              {flags.length > 0 ? (
                                <div className="indicator-chip-row">
                                  {flags.slice(0, 4).map((fl) => {
                                    const isDangerFlag =
                                      fl.startsWith("yara:") ||
                                      fl.startsWith("malware_hash:") ||
                                      fl === "eicar_test_file" ||
                                      fl === "extension_signature_mismatch" ||
                                      fl === "rtlo_filename_spoof" ||
                                      fl === "double_extension_masquerade";
                                    return (
                                      <span
                                        key={fl}
                                        className={`indicator-chip ${isDangerFlag ? "is-danger" : "is-warning"}`}
                                      >
                                        {fl}
                                      </span>
                                    );
                                  })}
                                </div>
                              ) : null}
                            </div>
                          </td>
                          <td>
                            <div className="table-actions-cell">
                              {(score >= 20 ||
                                filePres.tone === "danger" ||
                                filePres.tone === "warning") &&
                              policyMode !== "audit_only" ? (
                                <button
                                  type="button"
                                  className="btn-secondary btn-danger-ghost btn-sm"
                                  disabled={isAlreadyIsolated || isUnreadableOrMissing}
                                  title={
                                    isAlreadyIsolated
                                      ? "Artifact is already in Quarantine Vault"
                                      : isUnreadableOrMissing
                                        ? "Cannot isolate: file is unreadable, unscannable, or missing source path"
                                        : "Move artifact reversibly to Quarantine Vault"
                                  }
                                  onClick={() => onIsolateFile(f)}
                                >
                                  {isAlreadyIsolated ? "Isolated" : "Isolate"}
                                </button>
                              ) : null}
                              <button
                                type="button"
                                className="btn-table-inspect"
                                onClick={() => onInspectFile(f)}
                              >
                                Inspect
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </ScrollRegion>
          </div>
        ) : null}
      </div>

      {/* PANEL 4: QUARANTINE VAULT */}
      <div
        role="tabpanel"
        aria-labelledby={`${baseId}-tab-quarantine`}
        hidden={activeTab !== "quarantine"}
      >
        {activeTab === "quarantine" ? (
          <div className="is-tab-switching">
            <div className="table-subbar">
              <div className="table-subbar-left">
                <fieldset className="quarantine-filter-group" aria-label="Quarantine status filter">
                  <legend className="visually-hidden">Quarantine status filter</legend>
                  {(
                    [
                      "all",
                      "quarantined",
                      "pending",
                      "restoring",
                      "restored",
                      "deleted",
                      "failed",
                    ] as const
                  ).map((status) => (
                    <button
                      key={status}
                      type="button"
                      className={`btn-filter-pill ${quarantineStatusFilter === status ? "active" : ""}`.trim()}
                      aria-pressed={quarantineStatusFilter === status}
                      onClick={() => onQuarantineStatusFilterChange(status)}
                    >
                      {status === "all" ? "All" : status.charAt(0).toUpperCase() + status.slice(1)}
                    </button>
                  ))}
                </fieldset>
              </div>
              <div className="table-subbar-right tabular-num">
                {filteredQuarantine.length} record(s)
              </div>
            </div>

            {policyMode === "audit_only" ? (
              <output className="inline-warning-banner">
                <AlertTriangle size={16} aria-hidden="true" />
                <div className="inline-banner-copy">
                  <strong>Audit-Only Mode Active</strong>
                  <span>
                    Quarantine isolation is prohibited while Policy Mode is set to Audit Only.
                    Switch to Enforce or Balanced to isolate new files.
                  </span>
                </div>
              </output>
            ) : null}

            <ScrollRegion label="Quarantine vault artifacts">
              <table className="audit-data-table">
                <thead>
                  <tr>
                    <th scope="col">Artifact &amp; Original Location</th>
                    <th scope="col">Classification</th>
                    <th scope="col">SHA-256 Verification</th>
                    <th scope="col">Status</th>
                    <th scope="col">Reason</th>
                    <th scope="col" className="col-align-right col-w-actions">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {filteredQuarantine.length === 0 ? (
                    <tr className="table-empty-row">
                      <td colSpan={6}>
                        <div className="empty-state-wrap">
                          <Archive size={26} className="empty-icon-shield" aria-hidden="true" />
                          <strong className="empty-title">Quarantine Vault Empty</strong>
                          <span className="empty-desc">
                            No quarantined USB artifacts match the current filter. Flagged files in
                            the Files tab can be isolated reversibly with SHA-256 chain-of-custody.
                          </span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    filteredQuarantine.map((rec) => (
                      <tr key={rec.id}>
                        <td>
                          <div className="file-cell-wrap">
                            <span className="file-path-title">{rec.original_filename}</span>
                            <span className="file-sub-meta">
                              {rec.original_path} · {formatBytes(rec.size_bytes)}
                            </span>
                            <span className="file-sub-meta mono-cell">{rec.device_id}</span>
                          </div>
                        </td>
                        <td>
                          <div className="file-cell-wrap">
                            <span
                              className={`badge-status ${scanClassificationPresentation(rec.threat_classification).badgeClass}`}
                              title={rec.threat_classification}
                            >
                              {scanClassificationPresentation(rec.threat_classification).badge}
                            </span>
                            <span className="file-sub-meta">Confidence: {rec.confidence}</span>
                          </div>
                        </td>
                        <td>
                          <div className="file-cell-wrap">
                            <span className="file-sub-meta mono-cell" title={rec.sha256}>
                              {rec.sha256.slice(0, 20)}...
                            </span>
                            <span className="file-sub-meta">
                              Isolated: {formatDateTime(rec.quarantined_at)}
                            </span>
                          </div>
                        </td>
                        <td>
                          <div className="file-cell-wrap">
                            <span
                              className={`badge-status ${
                                rec.status === "quarantined" ||
                                rec.status === "pending" ||
                                rec.status === "restoring"
                                  ? "badge-warning"
                                  : rec.status === "restored"
                                    ? "badge-safe"
                                    : rec.status === "failed"
                                      ? "badge-danger"
                                      : "badge-muted"
                              }`}
                            >
                              {String(rec.status ?? "unknown").toUpperCase()}
                            </span>
                            {rec.restore_target ? (
                              <span className="file-sub-meta mono-cell" title={rec.restore_target}>
                                Restore target: {rec.restore_target}
                              </span>
                            ) : null}
                            {rec.source_removed === false ? (
                              <span className="file-sub-meta mismatch-text">
                                Source file still present on USB
                              </span>
                            ) : null}
                            {rec.last_error ? (
                              <span className="file-sub-meta mismatch-text" title={rec.last_error}>
                                Last error: {rec.last_error}
                              </span>
                            ) : null}
                          </div>
                        </td>
                        <td className="reason-cell">{rec.reason || "Operator containment"}</td>
                        <td>
                          <div className="table-actions-cell">
                            {rec.status === "quarantined" ? (
                              <>
                                <button
                                  type="button"
                                  className="btn-secondary btn-safe-outline btn-sm"
                                  onClick={() => onConfirmQuarantineAction(rec, "restore")}
                                >
                                  <RotateCcw size={12} aria-hidden="true" />
                                  <span>Restore</span>
                                </button>
                                <button
                                  type="button"
                                  className="btn-secondary btn-danger-ghost btn-sm"
                                  onClick={() => onConfirmQuarantineAction(rec, "delete")}
                                >
                                  <Trash2 size={12} aria-hidden="true" />
                                  <span>Delete</span>
                                </button>
                              </>
                            ) : (
                              <span className="file-sub-meta">
                                {rec.status === "pending" || rec.status === "restoring"
                                  ? "In progress"
                                  : rec.status === "failed"
                                    ? "Failed — see last error"
                                    : rec.restored_at
                                      ? `Restored ${formatTimestamp(rec.restored_at)}`
                                      : rec.deleted_at
                                        ? `Deleted ${formatTimestamp(rec.deleted_at)}`
                                        : "Finalized"}
                              </span>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </ScrollRegion>
          </div>
        ) : null}
      </div>

      {/* PANEL 5: AUDIT TRAIL & HASH-CHAIN INTEGRITY */}
      <div role="tabpanel" aria-labelledby={`${baseId}-tab-audit`} hidden={activeTab !== "audit"}>
        {activeTab === "audit" ? (
          <div className="is-tab-switching">
            <div className="table-subbar">
              <div className="table-subbar-left">
                <span className="scanner-rules-pill tabular-num">
                  <ShieldCheck size={13} aria-hidden="true" />
                  <span>
                    {integrity
                      ? integrity.valid
                        ? `Event Hash Chain Valid · ${integrity.checked_count} event(s) · Head ${integrity.head_hash.slice(0, 12)}...`
                        : `Hash Chain Tamper Alert · ${integrity.broken_ids.length} broken link(s)`
                      : "Event Hash Chain Not Yet Checked"}
                  </span>
                </span>
              </div>
              <div className="table-subbar-right">
                <button type="button" className="btn-secondary btn-sm" onClick={onVerifyIntegrity}>
                  <ShieldCheck size={13} aria-hidden="true" />
                  <span>Verify Integrity</span>
                </button>
                <button type="button" className="btn-secondary btn-sm" onClick={onCreateBackup}>
                  <DatabaseBackup size={13} aria-hidden="true" />
                  <span>Create Backup</span>
                </button>
              </div>
            </div>

            <ScrollRegion label="Operator and system audit trail">
              <table className="audit-data-table">
                <thead>
                  <tr>
                    <th scope="col">Time</th>
                    <th scope="col">Actor</th>
                    <th scope="col">Action</th>
                    <th scope="col">Target</th>
                    <th scope="col">Status</th>
                    <th scope="col">Details</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAudit.length === 0 ? (
                    <tr className="table-empty-row">
                      <td colSpan={6}>
                        <div className="empty-state-wrap">
                          <ShieldCheck size={26} className="empty-icon-shield" aria-hidden="true" />
                          <strong className="empty-title">No Audit Trail Records</strong>
                          <span className="empty-desc">
                            Operator actions (device block/allow, storage scans, quarantine
                            mutations, backups, and event clears) are logged here.
                          </span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    filteredAudit.map((row) => (
                      <tr key={row.id}>
                        <td className="th-timestamp">{formatDateTime(row.time)}</td>
                        <td className="mono-cell">{row.actor}</td>
                        <td className="bus-class-cell mono-cell">{row.action}</td>
                        <td className="mono-cell">
                          {row.target_type}
                          {row.target_id ? `: ${row.target_id}` : ""}
                        </td>
                        <td>
                          <span
                            className={`badge-status ${
                              row.status === "ok"
                                ? "badge-safe"
                                : row.status === "rejected" || row.status === "forbidden"
                                  ? "badge-danger"
                                  : "badge-warning"
                            }`}
                          >
                            {row.status.toUpperCase()}
                          </span>
                        </td>
                        <td className="reason-cell mono-cell">
                          {Object.keys(row.details ?? {}).length > 0
                            ? JSON.stringify(row.details)
                            : "—"}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </ScrollRegion>
          </div>
        ) : null}
      </div>
    </section>
  );
}
