import {
  AlertTriangle,
  DatabaseBackup,
  Eye,
  FileJson,
  FileText,
  LogOut,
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
import { useCallback, useEffect, useRef, useState } from "react";
import { REPORT_DOWNLOAD_URLS, apiClient } from "../../api/client";
import type {
  DatabaseBackupItem,
  EventsIntegrityResponse,
  PolicyMode,
  PolicyStatusResponse,
  SystemCapabilities,
  ThemePreference,
} from "../../types/api";
import {
  formatBytes,
  formatDateTime,
  getCapabilityPresentation,
  validateBackupFilename,
} from "../../utils/format";
import { describeConsoleProtection } from "../../utils/status";
import { CustomMenu, type MenuOptionItem } from "../CustomMenu";
import { ModalDialog } from "../ModalDialog";
import { ConfirmActionDialog } from "./ConfirmActionDialog";

const BACKUP_LIST_LIMIT = 6;

interface SettingsDialogProps {
  open: boolean;
  policyMode: PolicyMode;
  policyStatus?: PolicyStatusResponse | null;
  soundEnabled: boolean;
  themePreference: ThemePreference;
  capabilities: SystemCapabilities | null;
  integrity: EventsIntegrityResponse | null;
  onClose: () => void;
  onSaveSettings: (mode: PolicyMode, soundEnabled: boolean) => Promise<void>;
  onThemeChange: (nextTheme: ThemePreference) => void;
  onVerifyIntegrity: () => Promise<void>;
  onCreateBackup: (filename?: string) => Promise<void>;
  onRestoreBackup: (filename: string) => Promise<void>;
  onPurgeRetention: (days: number) => Promise<void>;
  onDownloadReport: (url: string, label: string) => void;
  onLogout?: () => Promise<void>;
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
  policyStatus = null,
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
  onLogout,
}: SettingsDialogProps) {
  const [draftMode, setDraftMode] = useState<PolicyMode>(policyMode);
  const [draftSound, setDraftSound] = useState(soundEnabled);
  const [saving, setSaving] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [backups, setBackups] = useState<DatabaseBackupItem[]>([]);
  const [loadingBackups, setLoadingBackups] = useState(false);
  const [backupFilename, setBackupFilename] = useState("");
  const [restoringName, setRestoringName] = useState<string | null>(null);
  const [retentionDays, setRetentionDays] = useState("90");
  const [purging, setPurging] = useState(false);
  const [backupsError, setBackupsError] = useState<string | null>(null);
  const [pendingConfirm, setPendingConfirm] = useState<
    { kind: "purge"; days: number } | { kind: "restore"; filename: string } | null
  >(null);
  const wasOpenRef = useRef(false);
  const latestPropsRef = useRef({ policyMode, soundEnabled });
  latestPropsRef.current = { policyMode, soundEnabled };

  const loadBackups = useCallback(async () => {
    setLoadingBackups(true);
    setBackupsError(null);
    try {
      const list = await apiClient.listDatabaseBackups();
      setBackups(list);
    } catch (err) {
      // A failed listing must not look like "no backups exist".
      setBackups([]);
      setBackupsError(err instanceof Error ? err.message : "Failed to list backups");
    } finally {
      setLoadingBackups(false);
    }
  }, []);

  // Drafts are initialized when the dialog opens, not on every background policy push.
  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    setDraftMode(latestPropsRef.current.policyMode);
    setDraftSound(latestPropsRef.current.soundEnabled);
    setBackupFilename("");
    setErrorMsg(null);
    setPendingConfirm(null);
    void loadBackups();
  }, [open, loadBackups]);

  const runPurge = async (days: number) => {
    setPurging(true);
    setErrorMsg(null);
    try {
      await onPurgeRetention(days);
    } finally {
      setPurging(false);
    }
  };

  const runRestore = async (filename: string) => {
    setRestoringName(filename);
    setErrorMsg(null);
    try {
      await onRestoreBackup(filename);
      await loadBackups();
    } finally {
      setRestoringName(null);
    }
  };

  const backupFilenameError =
    backupFilename.length > 0 ? validateBackupFilename(backupFilename) : null;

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
        {policyStatus ? (
          <span className="field-hint">{describeConsoleProtection(policyStatus)}</span>
        ) : null}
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
            disabled={backupFilenameError !== null}
            onClick={async () => {
              if (backupFilenameError) return;
              setErrorMsg(null);
              try {
                await onCreateBackup(backupFilename.trim() || undefined);
                setBackupFilename("");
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
          <label htmlFor="settings-backup-filename" className="form-label">
            Custom Backup Filename (Optional .db):
          </label>
          <input
            id="settings-backup-filename"
            type="text"
            className="form-input form-input-compact mono-cell"
            placeholder="Auto-generated timestamp (.db)"
            value={backupFilename}
            aria-invalid={backupFilenameError !== null}
            onChange={(e) => setBackupFilename(e.target.value)}
          />
        </div>
        {backupFilenameError ? (
          <span className="field-hint mismatch-text" role="alert">
            {backupFilenameError}
          </span>
        ) : null}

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
            onClick={() => {
              const parsed = Number.parseInt(retentionDays, 10);
              if (!Number.isFinite(parsed) || parsed < 1 || parsed > 3650) {
                setErrorMsg("Enter a valid retention window between 1 and 3650 days.");
                return;
              }
              setErrorMsg(null);
              setPendingConfirm({ kind: "purge", days: parsed });
            }}
          >
            <Trash2 size={13} aria-hidden="true" />
            <span>{purging ? "Purging..." : "Purge Old Events"}</span>
          </button>
        </div>

        <div className="settings-backup-list" aria-label="Available SQLite database backups">
          {loadingBackups ? (
            <span className="field-hint">Loading backups...</span>
          ) : backupsError ? (
            <div className="inline-danger-banner" role="alert">
              <AlertTriangle size={16} aria-hidden="true" />
              <div className="inline-banner-copy">
                <strong>Unable to List Backups</strong>
                <span>{backupsError}</span>
              </div>
              <button
                type="button"
                className="btn-secondary btn-sm"
                onClick={() => void loadBackups()}
              >
                Retry
              </button>
            </div>
          ) : backups.length === 0 ? (
            <span className="field-hint">No local SQLite backups stored yet.</span>
          ) : (
            backups.slice(0, BACKUP_LIST_LIMIT).map((b) => (
              <div key={b.filename} className="capability-row">
                <div className="capability-text-col">
                  <div className="capability-text">
                    <strong className="mono-cell">{b.filename}</strong>
                    {b.filename.startsWith("pre_restore_") ? (
                      <span
                        className="badge-status badge-muted"
                        title="Automatic safety backup taken before a restore"
                      >
                        SAFETY
                      </span>
                    ) : null}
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
                  onClick={() => {
                    setErrorMsg(null);
                    setPendingConfirm({ kind: "restore", filename: b.filename });
                  }}
                >
                  <RotateCcw size={13} aria-hidden="true" />
                  <span>{restoringName === b.filename ? "Restoring..." : "Restore"}</span>
                </button>
              </div>
            ))
          )}
          {!loadingBackups && !backupsError && backups.length > BACKUP_LIST_LIMIT ? (
            <span className="field-hint">
              Showing the {BACKUP_LIST_LIMIT} most recent of {backups.length} backups. Older backups
              remain on disk in the backups folder and are not deleted.
            </span>
          ) : null}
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

      {onLogout ? (
        <div className="form-field settings-export-divider">
          <span className="form-label">Dashboard Session</span>
          <p className="field-hint">
            Revoke this browser session cookie and close the live telemetry WebSocket stream.
          </p>
          <div className="modal-footer-actions">
            <button
              type="button"
              className="btn-secondary btn-danger-ghost btn-sm"
              id="settings-logout-btn"
              disabled={loggingOut}
              onClick={async () => {
                setLoggingOut(true);
                setErrorMsg(null);
                try {
                  await onLogout();
                } catch (err) {
                  setErrorMsg(err instanceof Error ? err.message : "Logout failed");
                } finally {
                  setLoggingOut(false);
                }
              }}
            >
              <LogOut size={14} aria-hidden="true" />
              <span>{loggingOut ? "Signing Out..." : "Log Out"}</span>
            </button>
          </div>
        </div>
      ) : null}

      <ConfirmActionDialog
        open={pendingConfirm !== null}
        title={
          pendingConfirm?.kind === "restore" ? "Restore Database Backup?" : "Purge Old Events?"
        }
        confirmLabel={pendingConfirm?.kind === "restore" ? "Restore Backup" : "Purge Events"}
        busyLabel={pendingConfirm?.kind === "restore" ? "Restoring..." : "Purging..."}
        onClose={() => setPendingConfirm(null)}
        onConfirm={async () => {
          if (!pendingConfirm) return;
          if (pendingConfirm.kind === "restore") {
            await runRestore(pendingConfirm.filename);
          } else {
            await runPurge(pendingConfirm.days);
          }
        }}
      >
        {pendingConfirm?.kind === "restore" ? (
          <>
            Replace the live event database with <strong>{pendingConfirm.filename}</strong>? A
            safety backup of the current database is taken first; events recorded after this backup
            will no longer be shown.
          </>
        ) : pendingConfirm?.kind === "purge" ? (
          <>
            Permanently delete all telemetry events older than{" "}
            <strong>{pendingConfirm.days}</strong> day(s)? This cannot be undone without a SQLite
            backup.
          </>
        ) : null}
      </ConfirmActionDialog>
    </ModalDialog>
  );
}
