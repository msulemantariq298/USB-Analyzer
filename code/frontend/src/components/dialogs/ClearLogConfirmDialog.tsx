import { AlertTriangle, DatabaseBackup, ShieldCheck, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { apiClient } from "../../api/client";
import type { DatabaseBackupResponse } from "../../types/api";
import { formatBytes } from "../../utils/format";
import { ModalDialog } from "../ModalDialog";
import { isBackupIntegrityOk } from "./BackupResultDialog";

interface ClearLogConfirmDialogProps {
  open: boolean;
  totalEvents: number;
  onClose: () => void;
  onConfirmedClear: () => Promise<void>;
}

export function ClearLogConfirmDialog({
  open,
  totalEvents,
  onClose,
  onConfirmedClear,
}: ClearLogConfirmDialogProps) {
  const [backingUp, setBackingUp] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [backupResult, setBackupResult] = useState<DatabaseBackupResponse | null>(null);
  const [backupError, setBackupError] = useState<string | null>(null);
  const [clearError, setClearError] = useState<string | null>(null);

  // Reset per opening: Cancel used to bypass the reset, leaving stale banners.
  useEffect(() => {
    if (open) {
      setBackupResult(null);
      setBackupError(null);
      setClearError(null);
    }
  }, [open]);

  const handleBackupFirst = async () => {
    setBackingUp(true);
    setBackupError(null);
    try {
      const res = await apiClient.createDatabaseBackup();
      setBackupResult(res);
    } catch (err) {
      setBackupError(err instanceof Error ? err.message : "Backup failed");
    } finally {
      setBackingUp(false);
    }
  };

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" autoFocus onClick={onClose}>
        Cancel
      </button>
      <div className="modal-footer-actions">
        <button
          type="button"
          className="btn-secondary btn-sm"
          disabled={backingUp || clearing}
          onClick={handleBackupFirst}
        >
          <DatabaseBackup size={14} aria-hidden="true" />
          <span>{backingUp ? "Creating Backup..." : "Backup Database First"}</span>
        </button>

        <button
          type="button"
          className="btn-danger btn-sm"
          disabled={clearing || backingUp}
          onClick={async () => {
            setClearing(true);
            setClearError(null);
            try {
              await onConfirmedClear();
              setBackupResult(null);
              setBackupError(null);
              onClose();
            } catch (err) {
              setClearError(err instanceof Error ? err.message : "Failed to clear telemetry log");
            } finally {
              setClearing(false);
            }
          }}
        >
          <Trash2 size={14} aria-hidden="true" />
          <span>{clearing ? "Clearing..." : "Confirm Clear Log"}</span>
        </button>
      </div>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={() => {
        setBackupResult(null);
        setBackupError(null);
        setClearError(null);
        onClose();
      }}
      title="Clear Hardware Telemetry Log?"
      icon={<AlertTriangle size={18} className="modal-icon-red" aria-hidden="true" />}
      footer={footer}
    >
      <p className="confirm-lead-text">
        You are about to permanently delete <strong>{totalEvents}</strong> persisted telemetry
        event(s) and reset the SHA-256 event hash chain. This action is audited and cannot be undone
        without a SQLite backup.
      </p>

      {clearError ? (
        <div className="inline-danger-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Clear Log Failed</strong>
            <span>{clearError}</span>
          </div>
        </div>
      ) : null}

      {backupResult ? (
        <output
          className={
            isBackupIntegrityOk(backupResult) ? "inline-safe-banner" : "inline-warning-banner"
          }
        >
          <ShieldCheck size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>
              {isBackupIntegrityOk(backupResult)
                ? "Verified Backup Created"
                : "Backup Created — Integrity Not Confirmed"}
              : {backupResult.backup_file}
            </strong>
            <span>
              Integrity: {backupResult.integrity.toUpperCase()} · Schema v
              {backupResult.schema_version} · {formatBytes(backupResult.size_bytes)}
            </span>
          </div>
        </output>
      ) : null}

      {backupError ? (
        <div className="inline-warning-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Backup Failed</strong>
            <span>{backupError}</span>
          </div>
        </div>
      ) : null}
    </ModalDialog>
  );
}
