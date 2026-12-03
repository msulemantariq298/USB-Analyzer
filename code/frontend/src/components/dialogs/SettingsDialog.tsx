import {
  DatabaseBackup,
  Eye,
  FileJson,
  FileText,
  Scale,
  ShieldCheck,
  SlidersHorizontal,
  Table,
} from "lucide-react";
import { useEffect, useState } from "react";
import { REPORT_DOWNLOAD_URLS } from "../../api/client";
import type { EventsIntegrityResponse, PolicyMode, SystemCapabilities } from "../../types/api";
import { getCapabilityPresentation } from "../../utils/format";
import { CustomMenu, type MenuOptionItem } from "../CustomMenu";
import { ModalDialog } from "../ModalDialog";

interface SettingsDialogProps {
  open: boolean;
  policyMode: PolicyMode;
  soundEnabled: boolean;
  capabilities: SystemCapabilities | null;
  integrity: EventsIntegrityResponse | null;
  onClose: () => void;
  onSaveSettings: (mode: PolicyMode, soundEnabled: boolean) => Promise<void>;
  onVerifyIntegrity: () => Promise<void>;
  onCreateBackup: () => Promise<void>;
  onDownloadReport: (url: string, label: string) => void;
}

const SETTINGS_POLICY_ITEMS: MenuOptionItem[] = [
  {
    value: "enforce",
    title: "Enforce (Active Blocking & Containment)",
    subtitle: "Automatically disable unapproved or malicious USB ports",
    icon: <ShieldCheck size={14} aria-hidden="true" />,
  },
  {
    value: "balanced",
    title: "Balanced (Peripheral Allow + Storage Guard)",
    subtitle: "Permit standard HID/audio; enforce on mass storage & anomalies",
    icon: <Scale size={14} aria-hidden="true" />,
  },
  {
    value: "audit_only",
    title: "Audit Only (Telemetry & Alert Logging Only)",
    subtitle: "Record alerts without disabling USB interfaces or quarantining",
    icon: <Eye size={14} aria-hidden="true" />,
  },
];

export function SettingsDialog({
  open,
  policyMode,
  soundEnabled,
  capabilities,
  integrity,
  onClose,
  onSaveSettings,
  onVerifyIntegrity,
  onCreateBackup,
  onDownloadReport,
}: SettingsDialogProps) {
  const [draftMode, setDraftMode] = useState<PolicyMode>(policyMode);
  const [draftSound, setDraftSound] = useState(soundEnabled);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (open) {
      setDraftMode(policyMode);
      setDraftSound(soundEnabled);
    }
  }, [open, policyMode, soundEnabled]);

  const selectedOption =
    SETTINGS_POLICY_ITEMS.find((i) => i.value === draftMode) ?? SETTINGS_POLICY_ITEMS[0];

  const capList = capabilities
    ? [
        capabilities.device_monitoring,
        capabilities.storage_scanner,
        capabilities.hid_monitoring,
        capabilities.enforcement,
        capabilities.quarantine,
        capabilities.antivirus_integration,
        capabilities.database_health,
        capabilities.event_queue_health,
        capabilities.websocket_health,
      ]
    : [];

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" onClick={onClose}>
        Cancel
      </button>
      <button
        type="button"
        className="btn-primary btn-sm"
        id="save-settings-btn"
        disabled={saving}
        onClick={async () => {
          setSaving(true);
          try {
            await onSaveSettings(draftMode, draftSound);
            onClose();
          } finally {
            setSaving(false);
          }
        }}
      >
        {saving ? "Applying..." : "Apply Policy Changes"}
      </button>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Settings"
      size="wide"
      icon={<SlidersHorizontal size={18} className="modal-icon-loden" aria-hidden="true" />}
      footer={footer}
    >
      <div className="form-field">
        <span id="settings-policy-label-heading" className="form-label">
          Global Policy Mode
        </span>
        <CustomMenu
          id="settings-policy-menu-wrap"
          fullWidth
          selectedValue={draftMode}
          items={SETTINGS_POLICY_ITEMS}
          triggerClassName="custom-menu-trigger custom-select-trigger"
          onSelect={(val) => {
            if (val === "enforce" || val === "balanced" || val === "audit_only") {
              setDraftMode(val);
            }
          }}
          triggerLabel={
            <span className="custom-select-value-wrap">
              {selectedOption?.icon}
              <span id="settings-policy-selected-label">{selectedOption?.title}</span>
            </span>
          }
        />
        <span className="field-hint">
          {capabilities?.is_admin
            ? "Host process has Administrator/root privileges for hardware port enforcement."
            : "Current API process is non-elevated; port disablement requires Administrator/root privileges."}
        </span>
      </div>

      <div className="form-field">
        <span className="form-label">Authoritative Host Capabilities (/api/v1/capabilities)</span>
        <div className="capability-list">
          {capList.map((cap) => {
            const pres = getCapabilityPresentation(cap.status);
            return (
              <div key={cap.name} className="capability-row capability-row-static">
                <div className="capability-text-col">
                  <div className="capability-text">
                    <strong>{cap.name}</strong>
                    <span className={`badge-status ${pres.badgeClass}`}>{pres.label}</span>
                  </div>
                  <div className="field-hint">
                    {cap.mechanism} — {cap.detail}
                  </div>
                </div>
              </div>
            );
          })}

          <label className="capability-row custom-checkbox">
            <input
              type="checkbox"
              id="setting-sound-alerts"
              className="custom-checkbox-input"
              checked={draftSound}
              onChange={(e) => setDraftSound(e.target.checked)}
            />
            <span className="custom-checkbox-box" aria-hidden="true">
              <svg
                className="custom-checkbox-tick"
                viewBox="0 0 12 12"
                fill="none"
                aria-hidden="true"
              >
                <path
                  d="M2.4 6.2L4.9 8.7L9.6 3.5"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
            </span>
            <span className="capability-text">Audio alert chimes on critical threat detection</span>
          </label>
        </div>
      </div>

      <div className="form-field settings-export-divider">
        <span className="form-label">Database Integrity &amp; Backup</span>
        <p className="field-hint">
          {integrity
            ? integrity.valid
              ? `SHA-256 event hash chain verified across ${integrity.checked_count} event(s).`
              : `Integrity check detected ${integrity.broken_ids.length} broken chain link(s)!`
            : "Verify SQLite event hash chain or export an atomic online backup."}
        </p>
        <div className="modal-footer-actions">
          <button
            type="button"
            className="btn-secondary btn-sm"
            onClick={() => void onVerifyIntegrity()}
          >
            <ShieldCheck size={14} aria-hidden="true" />
            <span>Verify Event Chain</span>
          </button>
          <button
            type="button"
            className="btn-secondary btn-sm"
            onClick={() => void onCreateBackup()}
          >
            <DatabaseBackup size={14} aria-hidden="true" />
            <span>Create SQLite Backup</span>
          </button>
        </div>
      </div>

      <div className="form-field settings-export-divider">
        <span className="form-label">Forensic Audit Exports</span>
        <p className="field-hint">
          Download telemetry and file-forensic reports directly from the local API.
        </p>
        <div className="modal-footer-actions">
          <button
            type="button"
            className="btn-secondary btn-sm"
            onClick={() => onDownloadReport(REPORT_DOWNLOAD_URLS.csv, "CSV export")}
          >
            <Table size={14} aria-hidden="true" />
            <span>Export CSV</span>
          </button>
          <button
            type="button"
            className="btn-secondary btn-sm"
            onClick={() => onDownloadReport(REPORT_DOWNLOAD_URLS.json, "JSON export")}
          >
            <FileJson size={14} aria-hidden="true" />
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            className="btn-secondary btn-sm"
            id="btn-export-pdf-report"
            onClick={() => onDownloadReport(REPORT_DOWNLOAD_URLS.pdf, "PDF incident report")}
          >
            <FileText size={14} className="modal-icon-red" aria-hidden="true" />
            <span>Export Incident PDF Report</span>
          </button>
        </div>
      </div>
    </ModalDialog>
  );
}
