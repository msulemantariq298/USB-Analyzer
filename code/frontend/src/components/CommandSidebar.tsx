import {
  Activity,
  Archive,
  BarChart3,
  Layers,
  LayoutDashboard,
  PanelLeftClose,
  Radio,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { useEffect, useRef } from "react";
import type { SessionStatus } from "../api/client";
import type { TelemetrySocketState } from "../hooks/useTelemetryWebSocket";
import type { SystemCapabilities } from "../types/api";
import type { InspectionTab } from "./InspectionSection";

export type ActiveNavSection = "overview" | "inspection" | "quarantine" | "analytics" | "whitelist";

interface CommandSidebarProps {
  collapsed: boolean;
  mobileOpen: boolean;
  activeSection: ActiveNavSection;
  connectedDevicesCount: number;
  quarantinedCount: number;
  wsConnected: boolean;
  wsState?: TelemetrySocketState;
  sessionStatus?: SessionStatus;
  apiOnline: boolean;
  capabilities: SystemCapabilities | null;
  appVersion: string;
  onCollapse: () => void;
  onNavigateSection: (section: ActiveNavSection, targetTab?: InspectionTab) => void;
  onOpenMitre: () => void;
  onOpenSettings: () => void;
}

export function CommandSidebar({
  collapsed,
  mobileOpen,
  activeSection,
  connectedDevicesCount,
  quarantinedCount,
  wsConnected,
  wsState = "idle",
  sessionStatus = "active",
  apiOnline,
  capabilities,
  appVersion,
  onCollapse,
  onNavigateSection,
  onOpenMitre,
  onOpenSettings,
}: CommandSidebarProps) {
  const asideRef = useRef<HTMLElement>(null);

  const returnFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const el = asideRef.current as (HTMLElement & { inert: boolean }) | null;
    if (el) {
      el.inert = collapsed;
    }
  }, [collapsed]);

  // Mobile drawer: move focus in on open, return it to the opener on close.
  useEffect(() => {
    const aside = asideRef.current;
    if (!aside) return;
    if (mobileOpen) {
      const active = document.activeElement;
      returnFocusRef.current = active instanceof HTMLElement ? active : null;
      aside.querySelector<HTMLButtonElement>("#sidebar-close-btn")?.focus({ preventScroll: true });
      return;
    }
    const opener = returnFocusRef.current;
    returnFocusRef.current = null;
    const active = document.activeElement;
    const focusLost = !active || active === document.body || aside.contains(active);
    if (opener?.isConnected && focusLost) {
      opener.focus({ preventScroll: true });
    }
  }, [mobileOpen]);

  const statusText =
    sessionStatus === "required"
      ? "Session Required"
      : sessionStatus === "forbidden"
        ? "Access Forbidden"
        : !apiOnline
          ? "API Unreachable"
          : wsConnected
            ? "Live WebSocket"
            : wsState === "stopped"
              ? "Polling Only"
              : "Reconnecting...";

  const statusToneClass = apiOnline && wsConnected ? "status-tone-safe" : "status-tone-warn";

  return (
    <>
      {mobileOpen ? (
        <button
          type="button"
          className="sidebar-backdrop"
          id="sidebar-backdrop"
          aria-label="Close navigation drawer"
          onClick={onCollapse}
        />
      ) : null}

      <aside
        ref={asideRef}
        className="app-sidebar"
        id="app-sidebar"
        aria-label="Command Navigation"
        aria-hidden={collapsed}
        onKeyDown={(event) => {
          if (event.key === "Escape" && mobileOpen) {
            event.preventDefault();
            onCollapse();
          }
        }}
      >
        <div className="sidebar-inner">
          <div className="sidebar-header">
            <div className="sidebar-brand">
              <div className="brand-icon-box" aria-hidden="true">
                <Shield size={17} />
              </div>
              <div className="brand-info">
                <span className="brand-title">USB Analyzer</span>
                <span className="brand-subtitle">Hardware Defense · v{appVersion}</span>
              </div>
            </div>
            <button
              type="button"
              className="btn-drawer-close"
              id="sidebar-close-btn"
              aria-label="Collapse navigation drawer"
              title="Collapse drawer"
              onClick={onCollapse}
            >
              <PanelLeftClose size={15} aria-hidden="true" />
            </button>
          </div>

          <nav className="sidebar-nav" aria-label="Main">
            <div className="nav-section-label">Monitoring</div>

            <button
              type="button"
              className={`nav-item ${activeSection === "overview" ? "active" : ""}`.trim()}
              id="nav-dashboard"
              onClick={() => onNavigateSection("overview")}
            >
              <span className="nav-icon">
                <LayoutDashboard size={15} aria-hidden="true" />
              </span>
              <span className="nav-label">Overview</span>
              <span className="nav-badge" id="nav-active-badge">
                {connectedDevicesCount}
              </span>
            </button>

            <button
              type="button"
              className={`nav-item ${activeSection === "inspection" ? "active" : ""}`.trim()}
              id="nav-telemetry"
              onClick={() => onNavigateSection("inspection", "devices")}
            >
              <span className="nav-icon">
                <Activity size={15} aria-hidden="true" />
              </span>
              <span className="nav-label">Hardware &amp; Files</span>
            </button>

            <button
              type="button"
              className={`nav-item ${activeSection === "analytics" ? "active" : ""}`.trim()}
              id="nav-analytics"
              onClick={() => onNavigateSection("analytics")}
            >
              <span className="nav-icon">
                <BarChart3 size={15} aria-hidden="true" />
              </span>
              <span className="nav-label">Activity &amp; Health</span>
            </button>

            <div className="nav-section-label">Security</div>

            <button
              type="button"
              className={`nav-item ${activeSection === "quarantine" ? "active" : ""}`.trim()}
              id="nav-quarantine"
              onClick={() => onNavigateSection("quarantine", "quarantine")}
            >
              <span className="nav-icon">
                <Archive size={15} aria-hidden="true" />
              </span>
              <span className="nav-label">Quarantine Vault</span>
              <span className="nav-badge">{quarantinedCount}</span>
            </button>

            <button
              type="button"
              className={`nav-item ${activeSection === "whitelist" ? "active" : ""}`.trim()}
              id="nav-whitelist"
              onClick={() => onNavigateSection("whitelist")}
            >
              <span className="nav-icon">
                <ShieldCheck size={15} aria-hidden="true" />
              </span>
              <span className="nav-label">Whitelist</span>
            </button>

            <button type="button" className="nav-item" id="nav-mitre" onClick={onOpenMitre}>
              <span className="nav-icon">
                <Layers size={15} aria-hidden="true" />
              </span>
              <span className="nav-label">Threat Matrix</span>
            </button>

            <div className="nav-section-label">System</div>

            <button
              type="button"
              className="nav-item"
              id="nav-security-settings"
              onClick={onOpenSettings}
            >
              <span className="nav-icon">
                <SlidersHorizontal size={15} aria-hidden="true" />
              </span>
              <span className="nav-label">Settings</span>
            </button>
          </nav>

          <div className="sidebar-footer">
            <div className="sidebar-status-line">
              <Radio
                size={14}
                className={`status-icon ${statusToneClass}`.trim()}
                id="bus-status-icon"
                aria-hidden="true"
              />
              <div className="status-copy">
                <span className="status-title-text">Telemetry Stream</span>
                <output className={`status-value-text ${statusToneClass}`.trim()} id="api-status">
                  {statusText}
                </output>
                {capabilities ? (
                  <span className="status-privilege-text">
                    {capabilities.is_admin ? "Admin / Root Active" : "Standard User"}
                  </span>
                ) : null}
              </div>
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
