import { DatabaseBackup, ShieldCheck } from "lucide-react";
import type { DatabaseBackupResponse } from "../../types/api";
import { formatBytes } from "../../utils/format";
import { ModalDialog } from "../ModalDialog";

interface BackupResultDialogProps {
  open: boolean;
  backup: DatabaseBackupResponse | null;
  onClose: () => void;
}

export function BackupResultDialog({ open, backup, onClose }: BackupResultDialogProps) {
  if (!backup) return null;

  const footer = (
    <button type="button" className="btn-primary btn-sm" autoFocus onClick={onClose}>
      Done
    </button>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Database Backup Verified"
      icon={<DatabaseBackup size={18} className="modal-icon-loden" aria-hidden="true" />}
      footer={footer}
    >
      <output className="inline-safe-banner">
        <ShieldCheck size={16} aria-hidden="true" />
        <div className="inline-banner-copy">
          <strong>Online SQLite Backup Created Successfully</strong>
          <span>PRAGMA integrity_check returned: {backup.integrity.toUpperCase()}</span>
        </div>
      </output>

      <div className="detail-meta-grid">
        <div className="detail-meta-cell">
          <div className="detail-label">BACKUP FILE</div>
          <div className="detail-value mono-cell break-all">{backup.backup_file}</div>
        </div>
        <div className="detail-meta-cell">
          <div className="detail-label">INTEGRITY &amp; SCHEMA</div>
          <div className="detail-value tabular-num">
            {backup.integrity.toUpperCase()} · Schema v{backup.schema_version}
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
