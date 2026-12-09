import { AlertTriangle, DatabaseBackup, ShieldCheck } from "lucide-react";
import type { DatabaseBackupResponse, DatabaseRestoreResponse } from "../../types/api";
import { formatBytes } from "../../utils/format";
import { ModalDialog, useRetainedValue } from "../ModalDialog";

interface BackupResultDialogProps {
  open: boolean;
  backup: DatabaseBackupResponse | null;
  restore?: DatabaseRestoreResponse | null;
  onClose: () => void;
}

/** A backup is only "verified" when PRAGMA integrity_check returned exactly "ok". */
export function isBackupIntegrityOk(
  backup: Pick<DatabaseBackupResponse | DatabaseRestoreResponse, "integrity">,
): boolean {
  return (
    String(backup.integrity ?? "")
      .trim()
      .toLowerCase() === "ok"
  );
}

export function describeRestoreChainStatus(
  restore: Pick<DatabaseRestoreResponse, "chain_valid" | "broken_event_ids" | "anchored_gaps">,
): { valid: boolean; summary: string; detail: string } {
  const brokenCount = Array.isArray(restore.broken_event_ids) ? restore.broken_event_ids.length : 0;
  const gaps = typeof restore.anchored_gaps === "number" ? restore.anchored_gaps : 0;
  const valid = restore.chain_valid !== false && brokenCount === 0;
  if (!valid) {
    return {
      valid: false,
      summary: `Event Hash Chain Broken (${brokenCount} broken event${brokenCount === 1 ? "" : "s"})`,
      detail:
        brokenCount > 0
          ? `Broken event ID(s): ${restore.broken_event_ids?.slice(0, 5).join(", ")}${brokenCount > 5 ? ` (+${brokenCount - 5} more)` : ""}`
          : "Event hash chain verification failed.",
    };
  }
  if (gaps > 0) {
    return {
      valid: true,
      summary: `Event Hash Chain Valid (${gaps} anchored retention gap${gaps === 1 ? "" : "s"})`,
      detail: "Remaining event links verify cleanly across anchored retention purges.",
    };
  }
  return {
    valid: true,
    summary: "Event Hash Chain Verified",
    detail: "All restored event records passed SHA-256 hash-chain verification.",
  };
}

export function BackupResultDialog({
  open,
  backup: backupProp,
  restore: restoreProp = null,
  onClose,
}: BackupResultDialogProps) {
  const backup = useRetainedValue(backupProp);
  const restore = useRetainedValue(restoreProp);
  const active = restoreProp ? restore : backupProp ? backup : (restore ?? backup);
  if (!active) return null;

  const isRestore = Boolean(restoreProp || (!backupProp && restore));
  const integrityOk = isBackupIntegrityOk(active);
  const integrityText = String(active.integrity ?? "not reported").toUpperCase();
  const chainStatus = isRestore && restore ? describeRestoreChainStatus(restore) : null;

  const footer = (
    <button type="button" className="btn-primary btn-sm" autoFocus onClick={onClose}>
      Done
    </button>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title={
        isRestore
          ? integrityOk && (chainStatus?.valid ?? true)
            ? "Database Restore Verified"
            : "Database Restore Warning"
          : integrityOk
            ? "Database Backup Verified"
            : "Database Backup Not Verified"
      }
      icon={<DatabaseBackup size={18} className="modal-icon-loden" aria-hidden="true" />}
      footer={footer}
    >
      {integrityOk ? (
        <output className="inline-safe-banner">
          <ShieldCheck size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>
              {isRestore
                ? "SQLite Database Restored Successfully"
                : "Online SQLite Backup Created Successfully"}
            </strong>
            <span>PRAGMA integrity_check returned: {integrityText}</span>
          </div>
        </output>
      ) : (
        <div className="inline-warning-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>
              {isRestore
                ? "Restored Database Integrity Not Confirmed"
                : "Backup Integrity Not Confirmed"}
            </strong>
            <span>
              PRAGMA integrity_check returned: {integrityText}. Do not rely on this file until a
              backup with integrity OK is available.
            </span>
          </div>
        </div>
      )}

      {isRestore && chainStatus ? (
        chainStatus.valid ? (
          <output className="inline-safe-banner">
            <ShieldCheck size={16} aria-hidden="true" />
            <div className="inline-banner-copy">
              <strong>{chainStatus.summary}</strong>
              <span>{chainStatus.detail}</span>
            </div>
          </output>
        ) : (
          <div className="inline-danger-banner" role="alert">
            <AlertTriangle size={16} aria-hidden="true" />
            <div className="inline-banner-copy">
              <strong>{chainStatus.summary}</strong>
              <span>{chainStatus.detail}</span>
            </div>
          </div>
        )
      ) : null}

      {isRestore && restore ? (
        <div className="detail-meta-grid">
          <div className="detail-meta-cell">
            <div className="detail-label">RESTORED FROM</div>
            <div className="detail-value mono-cell break-all">{restore.restored_from}</div>
          </div>
          <div className="detail-meta-cell">
            <div className="detail-label">INTEGRITY &amp; SCHEMA</div>
            <div className="detail-value tabular-num">
              {integrityText} · Schema v{restore.schema_version}
              {restore.migrated ? ` (migrated from v${restore.source_schema_version ?? "?"})` : ""}
            </div>
            <span className="file-sub-meta tabular-num">{restore.event_count} event(s)</span>
          </div>
          {restore.safety_backup ? (
            <div className="detail-meta-cell detail-cell-span2">
              <div className="detail-label">PRE-RESTORE SAFETY BACKUP</div>
              <div className="detail-value detail-value-mono break-all">
                {restore.safety_backup}
              </div>
            </div>
          ) : null}
          {restore.quarantine_reconciliation ? (
            <div className="detail-meta-cell detail-cell-span2">
              <div className="detail-label">QUARANTINE RECONCILIATION</div>
              <div className="detail-value tabular-num">
                Checked {restore.quarantine_reconciliation.checked ?? 0} · Resolved{" "}
                {restore.quarantine_reconciliation.resolved?.length ?? 0} · Missing{" "}
                {restore.quarantine_reconciliation.missing_artifacts?.length ?? 0} · Stale{" "}
                {restore.quarantine_reconciliation.stale_vault_copies?.length ?? 0} · Orphans{" "}
                {restore.quarantine_reconciliation.orphan_vault_files?.length ?? 0} · Errors{" "}
                {restore.quarantine_reconciliation.errors?.length ?? 0}
              </div>
            </div>
          ) : null}
        </div>
      ) : backup ? (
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
      ) : null}
    </ModalDialog>
  );
}
