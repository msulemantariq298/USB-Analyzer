import { AlertTriangle, RotateCcw, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import type { QuarantineRecord } from "../../types/api";
import { formatBytes } from "../../utils/format";
import { ModalDialog } from "../ModalDialog";

interface QuarantineConfirmDialogProps {
  open: boolean;
  record: QuarantineRecord | null;
  action: "restore" | "delete" | null;
  onClose: () => void;
  onConfirm: (
    record: QuarantineRecord,
    action: "restore" | "delete",
    targetDir?: string,
  ) => Promise<void>;
}

export function QuarantineConfirmDialog({
  open,
  record,
  action,
  onClose,
  onConfirm,
}: QuarantineConfirmDialogProps) {
  const [submitting, setSubmitting] = useState(false);
  const [targetDir, setTargetDir] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setTargetDir("");
      setErrorMsg(null);
    }
  }, [open]);

  if (!record || !action) return null;

  const isDelete = action === "delete";

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" autoFocus onClick={onClose}>
        Cancel
      </button>
      <button
        type="button"
        className={isDelete ? "btn-danger btn-sm" : "btn-primary btn-sm"}
        disabled={submitting}
        onClick={async () => {
          setSubmitting(true);
          setErrorMsg(null);
          try {
            await onConfirm(record, action, targetDir.trim() || undefined);
            onClose();
          } catch (err) {
            setErrorMsg(err instanceof Error ? err.message : `Quarantine ${action} failed`);
          } finally {
            setSubmitting(false);
          }
        }}
      >
        {isDelete ? (
          <>
            <Trash2 size={14} aria-hidden="true" />
            <span>{submitting ? "Deleting..." : "Permanently Delete"}</span>
          </>
        ) : (
          <>
            <RotateCcw size={14} aria-hidden="true" />
            <span>{submitting ? "Restoring..." : "Verify SHA-256 & Restore"}</span>
          </>
        )}
      </button>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title={isDelete ? "Delete Quarantined Artifact?" : "Restore Quarantined Artifact?"}
      icon={
        isDelete ? (
          <Trash2 size={18} className="modal-icon-red" aria-hidden="true" />
        ) : (
          <RotateCcw size={18} className="modal-icon-loden" aria-hidden="true" />
        )
      }
      footer={footer}
    >
      <p className="confirm-lead-text">
        {isDelete
          ? "This permanently removes the quarantined payload from the vault on disk. This operation cannot be undone."
          : "The backend will verify the stored SHA-256 checksum against the custody record and restore the file to its original removable USB path (or another attached removable USB folder)."}
      </p>

      {errorMsg ? (
        <div className="inline-danger-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Quarantine Action Error</strong>
            <span>{errorMsg}</span>
          </div>
        </div>
      ) : null}

      <div className="detail-meta-grid">
        <div className="detail-meta-cell">
          <div className="detail-label">ORIGINAL FILE</div>
          <div className="detail-value break-all">{record.original_filename}</div>
          <span className="file-sub-meta tabular-num">{formatBytes(record.size_bytes)}</span>
        </div>
        <div className="detail-meta-cell">
          <div className="detail-label">CLASSIFICATION</div>
          <div className="detail-value">{record.threat_classification}</div>
          <span className="file-sub-meta">Confidence: {record.confidence}</span>
        </div>
        <div className="detail-meta-cell">
          <div className="detail-label">ORIGINAL PATH</div>
          <div className="detail-value detail-value-mono break-all">{record.original_path}</div>
        </div>
        <div className="detail-meta-cell">
          <div className="detail-label">SHA-256 CHECKSUM</div>
          <div className="detail-value detail-value-mono break-all">{record.sha256}</div>
        </div>
      </div>

      {!isDelete ? (
        <div className="form-field">
          <label htmlFor="quarantine-restore-target-dir" className="form-label">
            Alternate Removable USB Directory (Optional Cross-Drive Restore)
          </label>
          <input
            id="quarantine-restore-target-dir"
            type="text"
            className="form-input mono-cell"
            placeholder="Leave blank to restore to original USB path"
            value={targetDir}
            onChange={(e) => setTargetDir(e.target.value)}
          />
          <span className="field-hint">
            Only verified attached removable USB roots are permitted as restore destinations.
          </span>
        </div>
      ) : null}
    </ModalDialog>
  );
}
