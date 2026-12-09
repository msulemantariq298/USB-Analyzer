import {
  ArcElement,
  Chart,
  type ChartConfiguration,
  Tooltip as ChartTooltip,
  DoughnutController,
} from "chart.js";
import {
  AlertTriangle,
  Ban,
  DatabaseBackup,
  HardDrive,
  ShieldAlert,
  ShieldCheck,
  Usb,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import type {
  EventsIntegrityResponse,
  PolicyMode,
  SummaryResponse,
  SystemCapabilities,
} from "../types/api";
import {
  formatPolicyModeLabel,
  getCapabilityPresentation,
  prefersReducedMotion,
} from "../utils/format";
import { type ScanGapSummary, isConfirmedBlocked, resolveDeviceEnforcement } from "../utils/status";

Chart.register(DoughnutController, ArcElement, ChartTooltip);

interface OverviewSectionProps {
  summary: SummaryResponse | null;
  capabilities: SystemCapabilities | null;
  integrity: EventsIntegrityResponse | null;
  policyMode: PolicyMode;
  onOpenCapabilitiesMatrix: () => void;
  onOpenSettings: () => void;
  onVerifyIntegrity: () => void;
  onCreateBackup: () => void;
  backupBusy: boolean;
  /** False when the last core-data refresh failed (API unreachable). */
  apiOnline?: boolean;
  /** Aggregated scan-gap warnings across stored scans. */
  scanGaps?: ScanGapSummary | null;
  /** From GET /scanner/rules; null when not loaded. */
  yaraActive?: boolean | null;
}

interface TooltipState {
  visible: boolean;
  label: string;
  value: string;
  swatch: string;
  left: number;
  top: number;
  shiftX: string;
  shiftY: string;
  isEmpty: boolean;
}

export function OverviewSection({
  summary,
  capabilities,
  integrity,
  policyMode,
  onOpenCapabilitiesMatrix,
  onOpenSettings,
  onVerifyIntegrity,
  onCreateBackup,
  backupBusy,
  apiOnline = true,
  scanGaps = null,
  yaraActive = null,
}: OverviewSectionProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const chartRef = useRef<Chart<"doughnut", number[], string> | null>(null);
  const [tooltip, setTooltip] = useState<TooltipState>({
    visible: false,
    label: "",
    value: "",
    swatch: "#8AD4AC",
    left: 50,
    top: 50,
    shiftX: "-50%",
    shiftY: "-100%",
    isEmpty: true,
  });

  const safeDevices = summary?.safe_devices ?? 0;
  const warningDevices = summary?.warning_devices ?? 0;
  const blockedDevices = summary?.blocked_devices ?? 0;
  const totalPostureDevices = safeDevices + warningDevices + blockedDevices;
  // "Blocked" now means OS-confirmed port disable; other threat devices are "Threats".
  const confirmedBlockedDevices = (summary?.devices ?? []).filter((d) =>
    isConfirmedBlocked(resolveDeviceEnforcement(d)),
  ).length;
  const unconfirmedThreatDevices = Math.max(0, blockedDevices - confirmedBlockedDevices);
  const scansIncomplete = Boolean(scanGaps?.incomplete);
  const rawHealthPct = summary?.health_score_pct;
  // Never claim a perfect ratio without data, while offline, or with incomplete scans.
  const healthScoreText =
    !summary || !apiOnline || totalPostureDevices === 0 || typeof rawHealthPct !== "number"
      ? "—"
      : scansIncomplete && rawHealthPct >= 100
        ? "—"
        : `${rawHealthPct}%`;
  const healthScoreSub = !apiOnline
    ? "API Unreachable"
    : !summary || totalPostureDevices === 0
      ? "No Device Data"
      : scansIncomplete && typeof rawHealthPct === "number" && rawHealthPct >= 100
        ? "Scans Incomplete"
        : "Safe Ratio";

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const config: ChartConfiguration<"doughnut", number[], string> = {
      type: "doughnut",
      data: {
        labels: ["No Active Devices"],
        datasets: [
          {
            data: [1],
            backgroundColor: ["rgba(252, 251, 248, 0.45)"],
            borderColor: "#122B1D",
            borderWidth: 2,
            borderRadius: 4,
            hoverOffset: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: prefersReducedMotion() ? false : { duration: 750, easing: "easeOutQuart" },
        cutout: "76%",
        plugins: {
          legend: { display: false },
          tooltip: {
            enabled: false,
            external: (context) => {
              const tt = context.tooltip;
              if (!tt || tt.opacity === 0 || !tt.dataPoints || tt.dataPoints.length === 0) {
                setTooltip((prev) => (prev.visible ? { ...prev, visible: false } : prev));
                return;
              }
              const dp = tt.dataPoints[0];
              if (!dp) return;
              const rawLabel = dp.label || tt.title?.[0] || "Devices";
              const isEmpty = rawLabel === "No Active Devices";
              const valueText = dp.formattedValue ?? String(dp.raw ?? 0);
              const swatch = String(tt.labelColors?.[0]?.backgroundColor ?? "#8AD4AC");
              const x = typeof tt.caretX === "number" ? tt.caretX : 50;
              const y = typeof tt.caretY === "number" ? tt.caretY : 50;
              const placeBelow = y >= 50;
              setTooltip({
                visible: true,
                label: isEmpty ? "No active devices" : `${rawLabel}:`,
                value: isEmpty ? "" : valueText,
                swatch,
                left: Math.max(8, x),
                top: placeBelow ? Math.max(y + 10, 76) : Math.min(y - 10, 24),
                shiftX: x < 42 ? "-12%" : "-50%",
                shiftY: placeBelow ? "0%" : "-100%",
                isEmpty,
              });
            },
          },
        },
      },
    };

    const chart = new Chart(canvas, config);
    chartRef.current = chart;
    return () => {
      chart.destroy();
      chartRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    const dataset = chart?.data.datasets[0];
    if (!chart || !dataset) return;
    if (totalPostureDevices === 0) {
      chart.data.labels = ["No Active Devices"];
      dataset.data = [1];
      dataset.backgroundColor = ["rgba(252, 251, 248, 0.45)"];
    } else {
      chart.data.labels = ["Safe", "Warnings", "Threats"];
      dataset.data = [safeDevices, warningDevices, blockedDevices];
      dataset.backgroundColor = ["#8AD4AC", "#F59E0B", "#F0422A"];
    }
    chart.update(prefersReducedMotion() ? "none" : undefined);
  }, [safeDevices, warningDevices, blockedDevices, totalPostureDevices]);

  const healthBadgeState = !apiOnline
    ? { cls: "is-warning", text: "API Unreachable" }
    : !summary
      ? { cls: "is-warning", text: "Awaiting Data" }
      : blockedDevices > 0
        ? unconfirmedThreatDevices === 0
          ? { cls: "is-danger", text: "Threats Contained" }
          : { cls: "is-danger", text: "Threats Detected" }
        : warningDevices > 0 || scansIncomplete
          ? { cls: "is-warning", text: "Needs Review" }
          : { cls: "", text: "Healthy" };

  const policyFootText =
    policyMode === "audit_only"
      ? "Audit-only posture: logging telemetry without port blocking."
      : policyMode === "balanced"
        ? "Balanced posture: known peripherals allowed; storage & anomalies checked."
        : "Enforce posture: block attempted on unapproved or malicious USB ports.";

  const blockedFootText =
    unconfirmedThreatDevices > 0
      ? `${unconfirmedThreatDevices} threat device(s) not port-blocked`
      : policyMode === "audit_only"
        ? "Audit Only (log only)"
        : capabilities && !capabilities.enforcement.can_block_ports
          ? "Elevation needed for port lock"
          : confirmedBlockedDevices > 0
            ? "Ports disabled (OS-confirmed)"
            : "No ports disabled";

  const capabilityItems = capabilities
    ? [
        {
          key: "device_monitoring",
          title: "Device Monitor",
          item: capabilities.device_monitoring,
          sub: capabilities.os_platform.toUpperCase(),
        },
        {
          key: "storage_scanner",
          title: "YARA-X Scanner",
          item: capabilities.storage_scanner,
          sub: `${
            (yaraActive ?? capabilities.storage_scanner.yara_x_active)
              ? `${capabilities.storage_scanner.rule_count} rules`
              : "YARA-X inactive · heuristics"
          } · ${capabilities.storage_scanner.hash_ioc_count} IOCs`,
        },
        {
          key: "hid_monitoring",
          title: "HID BadUSB",
          item: capabilities.hid_monitoring,
          sub: capabilities.hid_monitoring.backend,
        },
        {
          key: "enforcement",
          title: "Port Enforcement",
          item: capabilities.enforcement,
          sub: capabilities.enforcement.can_block_ports
            ? capabilities.enforcement.backend
            : capabilities.is_admin
              ? "audit/unavailable"
              : "no admin/root",
        },
        {
          key: "quarantine",
          title: "Quarantine Vault",
          item: capabilities.quarantine,
          sub: `${summary?.quarantined_count ?? 0} isolated`,
        },
        {
          key: "antivirus",
          title: "Host AV Probe",
          item: capabilities.antivirus_integration,
          sub: capabilities.antivirus_integration.engine,
        },
        {
          key: "db",
          title: "DB Integrity",
          item: capabilities.database_health,
          sub: `Schema v${capabilities.database_health.schema_version}`,
        },
        {
          key: "spool",
          title: "Offline Spool",
          item: capabilities.event_queue_health,
          sub: `${capabilities.event_queue_health.spooled_events} pending`,
        },
      ]
    : [];

  return (
    <section className="console-overview-section" id="section-overview">
      <div className="page-header-row">
        <div className="page-heading-group">
          <h1 className="page-title">Hardware Security Overview</h1>
          <p className="page-subtitle">
            Endpoint USB inventory, file risk, and authoritative policy posture.
          </p>
        </div>

        <div className="page-header-actions">
          <button
            type="button"
            className={`btn-secondary btn-sm ${
              integrity ? (integrity.valid ? "btn-safe-outline" : "btn-danger-ghost") : ""
            }`.trim()}
            onClick={onVerifyIntegrity}
            title={
              integrity
                ? [
                    integrity.valid ? "Event hash chain valid" : "Event hash chain broken",
                    integrity.anchored_gaps ? `${integrity.anchored_gaps} anchored gap(s)` : null,
                    integrity.first_broken_id ? `First broken: ${integrity.first_broken_id}` : null,
                    integrity.errors?.length ? `${integrity.errors.length} error(s)` : null,
                  ]
                    .filter(Boolean)
                    .join(" · ")
                : "Verify SQLite event hash chain"
            }
          >
            <ShieldCheck size={14} aria-hidden="true" />
            <span>
              {integrity
                ? integrity.valid
                  ? `Chain Verified (${integrity.checked_count}${
                      integrity.anchored_gaps ? `, ${integrity.anchored_gaps} gap(s)` : ""
                    })`
                  : `Chain Alert (${integrity.broken_ids.length}${
                      integrity.errors?.length ? `, ${integrity.errors.length} err` : ""
                    })`
                : "Verify Chain"}
            </span>
          </button>

          <button
            type="button"
            className="btn-secondary btn-sm"
            disabled={backupBusy}
            onClick={onCreateBackup}
          >
            <DatabaseBackup size={14} aria-hidden="true" />
            <span>{backupBusy ? "Backing up..." : "Backup DB"}</span>
          </button>
        </div>
      </div>

      {summary && summary.total_events === 0 && (summary.devices?.length ?? 0) === 0 ? (
        <section className="onboarding-card" aria-label="First-run readiness guide">
          <div className="onboarding-copy">
            <strong>Ready to Monitor USB Endpoints</strong>
            <span>
              Connect a USB drive or peripheral, or run a manual scan below.{" "}
              {capabilities?.is_admin
                ? "Running with elevated Administrator/root privileges — automatic port lock is ready."
                : `Running in Standard User mode — ${
                    (yaraActive ?? capabilities?.storage_scanner.yara_x_active)
                      ? "YARA-X file inspection is available"
                      : "file inspection runs without YARA-X (heuristics and hash IOCs only)"
                  }; hardware port disablement requires Administrator/root elevation.`}
            </span>
          </div>
          <div className="onboarding-actions">
            <button
              type="button"
              className="btn-secondary btn-sm"
              onClick={onOpenCapabilitiesMatrix}
            >
              Capability Matrix
            </button>
            <button type="button" className="btn-primary btn-sm" onClick={onOpenSettings}>
              Configure Policy
            </button>
          </div>
        </section>
      ) : null}

      {summary?.recent_events_truncated ? (
        <output className="inline-warning-banner onboarding-truncation-banner">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Telemetry Summary Window Active</strong>
            <span>
              Device posture and recent trend charts reflect the latest 10,000 events while total
              KPI counters cover all {summary.total_events.toLocaleString()} stored records. Use the
              Event Log tab or Settings retention cleanup to prune archived telemetry.
            </span>
          </div>
        </output>
      ) : null}

      <div className="bento-overview-grid">
        <div className="bento-health-hero">
          <div className="bento-health-ring-wrap">
            <div className="donut-chart-wrapper">
              <canvas
                ref={canvasRef}
                id="threat-chart"
                className="donut-canvas"
                aria-label="System Health Donut Chart"
              />
              <div className="donut-center-stack">
                <div className="donut-center-metric tabular-num" id="overview-health-score">
                  {healthScoreText}
                </div>
                <div className="donut-center-sub">{healthScoreSub}</div>
              </div>
              <div
                id="donut-tooltip"
                className={`donut-tooltip ${tooltip.visible ? "" : "hidden"}`.trim()}
                role="tooltip"
                aria-hidden={!tooltip.visible}
                style={{
                  left: `${tooltip.left}px`,
                  top: `${tooltip.top}px`,
                  transform: `translate(${tooltip.shiftX}, ${tooltip.shiftY})`,
                }}
              >
                <span className="donut-tooltip-dot" style={{ backgroundColor: tooltip.swatch }} />
                <span className="donut-tooltip-label">{tooltip.label}</span>
                {!tooltip.isEmpty && tooltip.value ? (
                  <span className="donut-tooltip-val">{tooltip.value}</span>
                ) : null}
              </div>
            </div>
          </div>

          <div className="bento-health-divider" aria-hidden="true" />

          <div className="bento-health-info">
            <div className="bento-health-head">
              <span className="bento-health-kicker">Device Posture</span>
              <span
                className={`healthy-badge ${healthBadgeState.cls}`.trim()}
                id="health-status-badge"
              >
                {!apiOnline || !summary ? (
                  <AlertTriangle size={13} aria-hidden="true" />
                ) : blockedDevices > 0 ? (
                  <ShieldAlert size={13} aria-hidden="true" />
                ) : warningDevices > 0 || scansIncomplete ? (
                  <AlertTriangle size={13} aria-hidden="true" />
                ) : (
                  <ShieldCheck size={13} aria-hidden="true" />
                )}
                <span id="health-status-text">{healthBadgeState.text}</span>
              </span>
            </div>

            <p className="bento-health-desc">{policyFootText}</p>

            <div className="bento-health-stats">
              <div className="hero-mini-card hero-mini-safe">
                <span className="hero-mini-label">Safe</span>
                <strong className="hero-mini-val tabular-num" id="legend-safe-count">
                  {safeDevices}
                </strong>
                <svg
                  className="hero-mini-wave"
                  viewBox="0 0 120 34"
                  preserveAspectRatio="none"
                  aria-hidden="true"
                >
                  <path
                    d="M0,26 C30,10 65,30 120,6 L120,34 L0,34 Z"
                    fill="rgba(138, 212, 172, 0.16)"
                  />
                </svg>
              </div>

              <div className="hero-mini-card hero-mini-warn">
                <span className="hero-mini-label">Warnings</span>
                <strong className="hero-mini-val tabular-num" id="legend-monitored-count">
                  {warningDevices}
                </strong>
                <svg
                  className="hero-mini-wave"
                  viewBox="0 0 120 34"
                  preserveAspectRatio="none"
                  aria-hidden="true"
                >
                  <path
                    d="M0,26 C30,10 65,30 120,6 L120,34 L0,34 Z"
                    fill="rgba(245, 158, 11, 0.18)"
                  />
                </svg>
              </div>

              <div className="hero-mini-card hero-mini-block">
                <span className="hero-mini-label">Threats</span>
                <strong className="hero-mini-val tabular-num" id="legend-blocked-count">
                  {blockedDevices}
                </strong>
                <svg
                  className="hero-mini-wave"
                  viewBox="0 0 120 34"
                  preserveAspectRatio="none"
                  aria-hidden="true"
                >
                  <path
                    d="M0,26 C30,10 65,30 120,6 L120,34 L0,34 Z"
                    fill="rgba(240, 66, 42, 0.18)"
                  />
                </svg>
              </div>
            </div>
          </div>
        </div>

        <div className="bento-kpi-grid" aria-label="Endpoint Health Summary Metrics">
          <div className="kpi-cell">
            <div className="kpi-cell-head">
              <span className="kpi-label">Connected</span>
              <span className="kpi-icon-badge kpi-tint-loden">
                <Usb size={15} aria-hidden="true" />
              </span>
            </div>
            <div className="kpi-number tabular-num" id="connected-devices-val">
              {summary?.connected_devices ?? 0}
            </div>
            <div className="kpi-foot">
              <span>Active USB peripherals</span>
              <span className="kpi-sep">|</span>
              <span>
                Mode: <strong>{formatPolicyModeLabel(policyMode)}</strong>
              </span>
            </div>
          </div>

          <div className="kpi-cell">
            <div className="kpi-cell-head">
              <span className="kpi-label">Critical Alerts</span>
              <span className="kpi-icon-badge kpi-tint-red">
                <ShieldAlert size={15} aria-hidden="true" />
              </span>
            </div>
            <div className="kpi-number tabular-num" id="threats-detected-val">
              {summary?.critical_alerts ?? 0}
            </div>
            <div className="kpi-foot">
              <span>
                Warnings:{" "}
                <strong className="tabular-num" id="policy-warnings">
                  {summary?.warning_alerts ?? 0}
                </strong>
              </span>
              <span className="kpi-sep">|</span>
              <span>
                Quarantined:{" "}
                <strong className="tabular-num">{summary?.quarantined_count ?? 0}</strong>
              </span>
            </div>
          </div>

          <div className="kpi-cell">
            <div className="kpi-cell-head">
              <span className="kpi-label">Blocked</span>
              <span className="kpi-icon-badge kpi-tint-amber">
                <Ban size={15} aria-hidden="true" />
              </span>
            </div>
            <div className="kpi-number tabular-num" id="devices-blocked">
              {confirmedBlockedDevices}
            </div>
            <div className="kpi-foot">{blockedFootText}</div>
          </div>

          <div className="kpi-cell">
            <div className="kpi-cell-head">
              <span className="kpi-label">Events &amp; Scans</span>
              <span className="kpi-icon-badge kpi-tint-safe">
                <HardDrive size={15} aria-hidden="true" />
              </span>
            </div>
            <div className="kpi-number tabular-num" id="total-events">
              {summary?.total_events ?? 0}
            </div>
            <div className="kpi-foot">
              <span>
                Scans:{" "}
                <strong className="tabular-num" id="storage-scans">
                  {summary?.storage_scans ?? 0}
                </strong>
              </span>
              <span className="kpi-sep">|</span>
              <span>
                Active:{" "}
                <strong className="tabular-num" id="active-scans">
                  {summary?.active_scans ?? 0}
                </strong>
              </span>
              <span className="kpi-sep">|</span>
              <span>
                Flagged:{" "}
                <strong className="tabular-num" id="flagged-files">
                  {summary?.flagged_files ?? 0}
                </strong>
              </span>
            </div>
          </div>
        </div>
      </div>

      {capabilityItems.length > 0 ? (
        <div className="bento-capability-strip" aria-label="Live Host Security Capabilities">
          <div className="capability-strip-header">
            <span className="capability-strip-title">
              Authoritative Host Capabilities
              <span className="capability-strip-meta">
                {apiOnline
                  ? `${capabilities?.os_platform.toUpperCase()} · Python ${capabilities?.python_version} · ${
                      capabilities?.is_admin ? "Elevated Admin/Root" : "Standard User (Non-Admin)"
                    }`
                  : "API offline — live host capabilities unavailable"}
              </span>
            </span>
            <div className="capability-strip-links">
              <button type="button" className="btn-ghost-inline" onClick={onOpenCapabilitiesMatrix}>
                Threat Matrix
              </button>
              <button type="button" className="btn-ghost-inline" onClick={onOpenSettings}>
                Details
              </button>
            </div>
          </div>
          <div className="capability-pills-grid">
            {capabilityItems.map((cap) => {
              // Capabilities fetched before the API went offline are stale: show Unknown.
              const pres = apiOnline
                ? getCapabilityPresentation(cap.item.status)
                : { label: "Unknown", badgeClass: "badge-muted" as const };
              return (
                <button
                  key={cap.key}
                  type="button"
                  className="capability-chip-btn"
                  title={apiOnline ? cap.item.detail : "API unreachable — last known state hidden"}
                  onClick={onOpenSettings}
                >
                  <div className="capability-chip-top">
                    <span className="capability-chip-name">{cap.title}</span>
                    <span className={`badge-status ${pres.badgeClass}`}>{pres.label}</span>
                  </div>
                  <span className="capability-chip-sub">
                    {apiOnline ? cap.sub : "Unavailable (API offline)"}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      ) : null}
    </section>
  );
}
