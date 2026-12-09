import {
  AlertTriangle,
  LogOut,
  PanelLeft,
  Search,
  ShieldCheck,
  Volume2,
  VolumeX,
} from "lucide-react";
import { useEffect, useRef } from "react";
import type { PolicyMode, SystemCapabilities } from "../types/api";
import { formatPolicyModeLabel } from "../utils/format";

interface TopbarProps {
  sidebarCollapsed: boolean;
  searchTerm: string;
  soundEnabled: boolean;
  policyMode: PolicyMode;
  capabilities: SystemCapabilities | null;
  canLogout?: boolean;
  onToggleSidebar: () => void;
  onSearchChange: (val: string) => void;
  onToggleSound: () => void;
  onOpenSettings: () => void;
  onLogout?: () => void;
}

export function Topbar({
  sidebarCollapsed,
  searchTerm,
  soundEnabled,
  policyMode,
  capabilities,
  canLogout = false,
  onToggleSidebar,
  onSearchChange,
  onToggleSound,
  onOpenSettings,
  onLogout,
}: TopbarProps) {
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      const activeTag = document.activeElement?.tagName ?? "";
      const isTyping = ["INPUT", "TEXTAREA", "SELECT"].includes(activeTag);
      if (
        (event.key.toLowerCase() === "k" && (event.ctrlKey || event.metaKey)) ||
        (event.key === "/" && !isTyping)
      ) {
        event.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, []);

  const enforcementDegraded =
    capabilities !== null &&
    policyMode !== "audit_only" &&
    !capabilities.enforcement.can_block_ports;

  return (
    <header className="topbar">
      <div className="topbar-left">
        <button
          type="button"
          className="btn-icon-square"
          id="sidebar-toggle-btn"
          aria-label="Toggle navigation drawer"
          aria-expanded={!sidebarCollapsed}
          aria-controls="app-sidebar"
          title="Toggle navigation drawer"
          onClick={onToggleSidebar}
        >
          <PanelLeft size={16} aria-hidden="true" />
        </button>

        <div className="search-wrapper">
          <div className="search-icon-box" aria-hidden="true">
            <Search size={15} />
          </div>
          <input
            ref={inputRef}
            type="text"
            id="search-input"
            className="search-input"
            placeholder="Filter by device name, VID, PID, serial, file, or hash..."
            aria-label="Filter hardware devices, events, and files"
            value={searchTerm}
            onChange={(e) => onSearchChange(e.target.value)}
          />
          <div className="search-kbd-badge" aria-hidden="true">
            Ctrl + K
          </div>
        </div>
      </div>

      <div className="topbar-actions">
        <button
          type="button"
          className={`btn-secondary btn-sm topbar-posture-pill ${
            policyMode === "audit_only" || enforcementDegraded ? "is-posture-warn" : ""
          }`.trim()}
          onClick={onOpenSettings}
          title="View live capability posture & policy settings"
        >
          {policyMode === "audit_only" || enforcementDegraded ? (
            <AlertTriangle size={13} aria-hidden="true" />
          ) : (
            <ShieldCheck size={13} aria-hidden="true" />
          )}
          <span>
            {formatPolicyModeLabel(policyMode)}
            {enforcementDegraded ? " · No Admin Port Lock" : ""}
          </span>
        </button>

        <button
          type="button"
          className="btn-icon-square"
          id="sound-toggle"
          aria-label={soundEnabled ? "Mute alert audio" : "Enable alert audio"}
          aria-pressed={soundEnabled}
          title={soundEnabled ? "Mute alert audio" : "Enable alert audio"}
          onClick={onToggleSound}
        >
          {soundEnabled ? (
            <Volume2 size={15} aria-hidden="true" />
          ) : (
            <VolumeX size={15} aria-hidden="true" />
          )}
        </button>

        {canLogout && onLogout ? (
          <button type="button" className="btn-secondary btn-sm" id="logout-btn" onClick={onLogout}>
            <LogOut size={14} aria-hidden="true" />
            <span>Log Out</span>
          </button>
        ) : null}
      </div>
    </header>
  );
}
