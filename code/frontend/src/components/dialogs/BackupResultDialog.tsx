import { AlertTriangle, DatabaseBackup, ShieldCheck } from "lucide-react";
import type { DatabaseBackupResponse } from "../../types/api";
import { formatBytes } from "../../utils/format";
import { ModalDialog, useRetainedValue } from "../ModalDialog";

interface BackupResultDialogProps {
  open: boolean;
  backup: DatabaseBackupResponse | null;
  onClose: () => void;
}

/** A backup is only "verified" when PRAGMA integrity_check returned exactly "ok". */
export function isBackupIntegrityOk(backup: Pick<DatabaseBackupResponse, "integrity">): boolean {
  return (
    String(backup.integrity ?? "")
      .trim()
      .toLowerCase() === "ok"
  );
}

export function BackupResultDialog({ open, backup: backupProp, onClose }: BackupResultDialogProps) {
  const backup = useRetainedValue(backupProp);
  if (!backup) return null;

  const integrityOk = isBackupIntegrityOk(backup);
  const integrityText = String(backup.integrity ?? "not reported").toUpperCase();

  const footer = (
    <button type="button" className="btn-primary btn-sm" autoFocus onClick={onClose}>
      Done
    </button>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title={integrityOk ? "Database Backup Verified" : "Database Backup Not Verified"}
      icon={<DatabaseBackup size={18} className="modal-icon-loden" aria-hidden="true" />}
      footer={footer}
    >
      {integrityOk ? (
        <output className="inline-safe-banner">
          <ShieldCheck size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Online SQLite Backup Created Successfully</strong>
            <span>PRAGMA integrity_check returned: {integrityText}</span>
          </div>
        </output>
      ) : (
        <div className="inline-warning-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Backup Integrity Not Confirmed</strong>
            <span>
              PRAGMA integrity_check returned: {integrityText}. Do not rely on this file for restore
              until a backup with integrity OK is available.
            </span>
          </div>
        </div>
      )}

      <div className="detail-meta-grid">
        <div className="detail-meta-cell">
          <div className="detail-label">BACKUP FILE</div>
          <div className="detail-value mono-cell break-all">{backup.backup_file}</div>
        </div>
        <div className="detail-meta-cell">
          <div className="detail-label">INTEGRITY &amp; SCHEMA</div>
          <div className="detail-value tabular-num">
            {integrityText} · Schema v{backup.schema_version}
          </div>
          <span className="file-sub-meta tabular-num">{formatBytes(backup.size_bytes)}</span>
        </div>
        <div className="detail-meta-cell detail-cell-span2">
          <div className="detail-label">STORAGE PATH</div>
          <div className="detail-value detail-value-mono break-all">{backup.backup_path}</div>
        </div>
      </div>
    </ModalDialog>
  );
}
