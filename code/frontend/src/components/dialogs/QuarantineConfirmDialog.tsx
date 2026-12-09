import { AlertTriangle, RotateCcw, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { ApiError } from "../../api/client";
import type { QuarantineRecord } from "../../types/api";
import { formatBytes } from "../../utils/format";
import { scanClassificationPresentation } from "../../utils/status";
import { ModalDialog, useRetainedValue } from "../ModalDialog";

/**
 * Maps the restore/delete error contract (A2 / C5) to operator guidance while keeping
 * the backend's own message. `needsTarget` = original volume not mounted.
 */
export function describeQuarantineError(
  err: unknown,
  action: "restore" | "delete",
): { message: string; needsTarget: boolean } {
  const detail = err instanceof Error && err.message ? err.message : `Quarantine ${action} failed`;
  if (!(err instanceof ApiError)) return { message: detail, needsTarget: false };
  if (action === "restore" && err.status === 409 && /target_dir/i.test(detail)) {
    return {
      message: `The original USB volume is not mounted. Choose a destination directory below and retry. (${detail})`,
      needsTarget: true,
    };
  }
  const hints: Record<number, string> = {
    403: "Destination refused (protected or unsafe directory)",
    404: "Destination directory does not exist",
    409: "Conflict",
    422: "Integrity verification failed — the vault copy was not restored",
    503: "Database busy — please retry in a moment",
    507: "Not enough disk space",
  };
  const hint = hints[err.status];
  return { message: hint ? `${hint}: ${detail}` : detail, needsTarget: false };
}

/** Client-side pre-check only; the backend validates the directory per contract C5. */
export function validateRestoreTargetDir(
  value: string,
  platformHint?: "windows" | "posix",
): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.includes("\0")) {
    return "Restore directory contains invalid characters.";
  }
  // Reject all UNC, network, extended-length, NT, and device paths (\\..., //..., \\?\, //?/, \??\, etc.)
  if (
    trimmed.startsWith("\\\\") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("\\??\\") ||
    trimmed.startsWith("/??/") ||
    /^[\\/]{2}/.test(trimmed)
  ) {
    return "Restore directory must be a local drive path; UNC, network, extended-length, and device paths are not allowed.";
  }
  const isWindowsDriveAbs = /^[a-zA-Z]:[\\/]/.test(trimmed);
  if (isWindowsDriveAbs && trimmed.includes("/") && trimmed.includes("\\")) {
    return "Restore directory must not mix forward and backslashes.";
  }
  const runningOnWindows =
    platformHint === "windows" ||
    (platformHint === undefined &&
      typeof navigator !== "undefined" &&
      (/^win/i.test(navigator.platform ?? "") || /windows/i.test(navigator.userAgent ?? "")));
  if (runningOnWindows && !isWindowsDriveAbs) {
    return "Enter a local Windows drive directory path (for example E:\\Recovered).";
  }
  const isPosixAbs = /^\/(?!\/)/.test(trimmed);
  if (!isWindowsDriveAbs && !isPosixAbs) {
    return "Enter a local absolute directory path (for example E:\\Recovered or /media/usb/recovered).";
  }
  if (/(^|[\\/])\.\.([\\/]|$)/.test(trimmed)) {
    return 'The destination path must not contain ".." segments.';
  }
  const segments = trimmed.split(/[\\/]/);
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (!seg) continue;
    if (i === 0 && /^[a-zA-Z]:$/.test(seg)) continue;
    if (seg.endsWith(".") || seg.endsWith(" ")) {
      return "Restore directory segments must not end with a dot or trailing space.";
    }
  }
  return null;
}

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
  record: recordProp,
  action: actionProp,
  onClose,
  onConfirm,
}: QuarantineConfirmDialogProps) {
  const [submitting, setSubmitting] = useState(false);
  const [targetDir, setTargetDir] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const targetInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setTargetDir("");
      setErrorMsg(null);
    }
  }, [open]);

  const record = useRetainedValue(recordProp);
  const action = useRetainedValue(actionProp);
  if (!record || !action) return null;
  const targetDirError = action === "restore" ? validateRestoreTargetDir(targetDir) : null;

  const isDelete = action === "delete";

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" autoFocus onClick={onClose}>
        Cancel
      </button>
      <button
        type="button"
        className={isDelete ? "btn-danger btn-sm" : "btn-primary btn-sm"}
        disabled={submitting || targetDirError !== null}
        onClick={async () => {
          if (targetDirError) return;
          setSubmitting(true);
          setErrorMsg(null);
          try {
            await onConfirm(record, action, targetDir.trim() || undefined);
            onClose();
          } catch (err) {
            const described = describeQuarantineError(err, action);
            setErrorMsg(described.message);
            if (described.needsTarget) {
              targetInputRef.current?.focus();
            }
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
          : "The backend verifies the stored SHA-256 checksum against the custody record. The file is restored to its original path only if that USB volume is currently mounted and verified; otherwise choose a destination directory below."}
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
          <div className="detail-value">
            {scanClassificationPresentation(record.threat_classification).label}
          </div>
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
            Restore Destination Directory (Optional)
          </label>
          <input
            id="quarantine-restore-target-dir"
            ref={targetInputRef}
            type="text"
            className="form-input mono-cell"
            placeholder="Leave blank to restore to the original (mounted) USB path"
            value={targetDir}
            aria-invalid={targetDirError !== null}
            aria-describedby="quarantine-restore-target-hint"
            onChange={(e) => setTargetDir(e.target.value)}
          />
          {targetDirError ? (
            <span className="field-hint mismatch-text" role="alert">
              {targetDirError}
            </span>
          ) : null}
          <span className="field-hint" id="quarantine-restore-target-hint">
            Must be an existing local drive directory (UNC, network, and device paths are not
            allowed) outside the quarantine vault, the application data folder, and system
            directories. The backend re-validates the destination.
          </span>
        </div>
      ) : null}
    </ModalDialog>
  );
}
