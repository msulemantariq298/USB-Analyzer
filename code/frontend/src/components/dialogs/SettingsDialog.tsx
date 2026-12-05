import {
  AlertTriangle,
  DatabaseBackup,
  Eye,
  FileJson,
  FileText,
  Monitor,
  Moon,
  RotateCcw,
  Scale,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Table,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { REPORT_DOWNLOAD_URLS, apiClient } from "../../api/client";
import type {
  DatabaseBackupItem,
  EventsIntegrityResponse,
  PolicyMode,
  SystemCapabilities,
  ThemePreference,
} from "../../types/api";
import { formatBytes, formatDateTime, getCapabilityPresentation } from "../../utils/format";
import { CustomMenu, type MenuOptionItem } from "../CustomMenu";
import { ModalDialog } from "../ModalDialog";

interface SettingsDialogProps {
  open: boolean;
  policyMode: PolicyMode;
  soundEnabled: boolean;
  themePreference: ThemePreference;
  capabilities: SystemCapabilities | null;
  integrity: EventsIntegrityResponse | null;
  onClose: () => void;
  onSaveSettings: (mode: PolicyMode, soundEnabled: boolean) => Promise<void>;
  onThemeChange: (nextTheme: ThemePreference) => void;
  onVerifyIntegrity: () => Promise<void>;
  onCreateBackup: () => Promise<void>;
  onRestoreBackup: (filename: string) => Promise<void>;
  onPurgeRetention: (days: number) => Promise<void>;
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
  themePreference,
  capabilities,
  integrity,
  onClose,
  onSaveSettings,
  onThemeChange,
  onVerifyIntegrity,
  onCreateBackup,
  onRestoreBackup,
  onPurgeRetention,
  onDownloadReport,
}: SettingsDialogProps) {
  const [draftMode, setDraftMode] = useState<PolicyMode>(policyMode);
  const [draftSound, setDraftSound] = useState(soundEnabled);
  const [saving, setSaving] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [backups, setBackups] = useState<DatabaseBackupItem[]>([]);
  const [loadingBackups, setLoadingBackups] = useState(false);
  const [restoringName, setRestoringName] = useState<string | null>(null);
  const [retentionDays, setRetentionDays] = useState("90");
  const [purging, setPurging] = useState(false);

  const loadBackups = useCallback(async () => {
    setLoadingBackups(true);
    try {
      const list = await apiClient.listDatabaseBackups();
      setBackups(list);
    } catch {
      setBackups([]);
    } finally {
      setLoadingBackups(false);
    }
  }, []);

  useEffect(() => {
    if (open) {
      setDraftMode(policyMode);
      setDraftSound(soundEnabled);
      setErrorMsg(null);
      void loadBackups();
    }
  }, [open, policyMode, soundEnabled, loadBackups]);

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
          setErrorMsg(null);
          try {
            await onSaveSettings(draftMode, draftSound);
            onClose();
          } catch (err) {
            setErrorMsg(err instanceof Error ? err.message : "Failed to save settings");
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
      {errorMsg ? (
        <div className="inline-danger-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Operation Error</strong>
            <span>{errorMsg}</span>
          </div>
        </div>
      ) : null}

      <div className="form-field">
        <span id="settings-policy-label-heading" className="form-label">
          Global Policy Mode
        </span>
        <CustomMenu
          id="settings-policy-menu-wrap"
          ariaLabel="Global security policy mode"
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
        <span className="form-label">Appearance &amp; Color Scheme</span>
        <fieldset className="quarantine-filter-group" aria-label="Color theme selection">
          <legend className="visually-hidden">Color theme selection</legend>
          {(
            [
              {
                id: "system",
                label: "System Default",
                icon: <Monitor size={13} aria-hidden="true" />,
              },
              { id: "light", label: "Light", icon: <Sun size={13} aria-hidden="true" /> },
              { id: "dark", label: "Dark", icon: <Moon size={13} aria-hidden="true" /> },
            ] as const
          ).map((opt) => (
            <button
              key={opt.id}
              type="button"
              id={`theme-opt-${opt.id}`}
              className={`btn-filter-pill ${themePreference === opt.id ? "active" : ""}`.trim()}
              aria-pressed={themePreference === opt.id}
              onClick={() => onThemeChange(opt.id)}
            >
              {opt.icon}
              <span>{opt.label}</span>
            </button>
          ))}
        </fieldset>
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
        <span className="form-label">Database Integrity, Retention &amp; Recovery</span>
        <p className="field-hint">
          {integrity
            ? integrity.valid
              ? `SHA-256 event hash chain verified across ${integrity.checked_count} event(s).`
              : `Integrity check detected ${integrity.broken_ids.length} broken chain link(s)!`
            : "Verify SQLite event hash chain or create/restore an atomic online backup."}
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
            onClick={async () => {
              setErrorMsg(null);
              try {
                await onCreateBackup();
                await loadBackups();
              } catch (err) {
                setErrorMsg(err instanceof Error ? err.message : "Database backup failed");
              }
            }}
          >
            <DatabaseBackup size={14} aria-hidden="true" />
            <span>Create SQLite Backup</span>
          </button>
        </div>

        <div className="settings-retention-row">
          <label htmlFor="settings-retention-days" className="form-label">
            Prune Events Older Than (Days):
          </label>
          <input
            id="settings-retention-days"
            type="number"
            min={1}
            max={3650}
            className="form-input form-input-compact tabular-num"
            value={retentionDays}
            onChange={(e) => setRetentionDays(e.target.value)}
          />
          <button
            type="button"
            className="btn-secondary btn-danger-ghost btn-sm"
            disabled={purging}
            onClick={async () => {
              const parsed = Number.parseInt(retentionDays, 10);
              if (!Number.isFinite(parsed) || parsed < 1 || parsed > 3650) {
                setErrorMsg("Enter a valid retention window between 1 and 3650 days.");
                return;
              }
              setPurging(true);
              setErrorMsg(null);
              try {
                await onPurgeRetention(parsed);
              } catch (err) {
                setErrorMsg(err instanceof Error ? err.message : "Retention cleanup failed");
              } finally {
                setPurging(false);
              }
            }}
          >
            <Trash2 size={13} aria-hidden="true" />
            <span>{purging ? "Purging..." : "Purge Old Events"}</span>
          </button>
        </div>

        <div className="settings-backup-list" aria-label="Available SQLite database backups">
          {loadingBackups ? (
            <span className="field-hint">Loading backups...</span>
          ) : backups.length === 0 ? (
            <span className="field-hint">No local SQLite backups stored yet.</span>
          ) : (
            backups.slice(0, 6).map((b) => (
              <div key={b.filename} className="capability-row">
                <div className="capability-text-col">
                  <div className="capability-text">
                    <strong className="mono-cell">{b.filename}</strong>
                    <span
                      className={`badge-status ${
                        b.integrity.toLowerCase() === "ok" ? "badge-safe" : "badge-danger"
                      }`}
                    >
                      {b.integrity.toUpperCase()}
                    </span>
                  </div>
                  <div className="field-hint tabular-num">
                    Schema v{b.schema_version} · {formatBytes(b.size_bytes)} ·{" "}
                    {formatDateTime(b.modified_at)}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn-secondary btn-sm"
                  disabled={restoringName !== null || b.integrity.toLowerCase() !== "ok"}
                  onClick={async () => {
                    setRestoringName(b.filename);
                    setErrorMsg(null);
                    try {
                      await onRestoreBackup(b.filename);
                      await loadBackups();
                    } catch (err) {
                      setErrorMsg(err instanceof Error ? err.message : "Database restore failed");
                    } finally {
                      setRestoringName(null);
                    }
                  }}
                >
                  <RotateCcw size={13} aria-hidden="true" />
                  <span>{restoringName === b.filename ? "Restoring..." : "Restore"}</span>
                </button>
              </div>
            ))
          )}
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
