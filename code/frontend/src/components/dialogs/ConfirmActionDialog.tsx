import { AlertTriangle } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { ModalDialog } from "../ModalDialog";

interface ConfirmActionDialogProps {
  open: boolean;
  title: string;
  confirmLabel: string;
  busyLabel: string;
  children: ReactNode;
  onClose: () => void;
  onConfirm: () => Promise<void>;
}

/**
 * Same structure as ClearLogConfirmDialog: Cancel is focused by default, the
 * destructive action is a `btn-danger`, and failures stay visible inside the dialog
 * until the operator retries or cancels.
 */
export function ConfirmActionDialog({
  open,
  title,
  confirmLabel,
  busyLabel,
  children,
  onClose,
  onConfirm,
}: ConfirmActionDialogProps) {
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setErrorMsg(null);
      setBusy(false);
    }
  }, [open]);

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" autoFocus onClick={onClose}>
        Cancel
      </button>
      <button
        type="button"
        className="btn-danger btn-sm"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setErrorMsg(null);
          try {
            await onConfirm();
            onClose();
          } catch (err) {
            setErrorMsg(err instanceof Error ? err.message : "Action failed");
          } finally {
            setBusy(false);
          }
        }}
      >
        <span>{busy ? busyLabel : confirmLabel}</span>
      </button>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title={title}
      icon={<AlertTriangle size={18} className="modal-icon-red" aria-hidden="true" />}
      footer={footer}
    >
      <div className="confirm-lead-text">{children}</div>
      {errorMsg ? (
        <div className="inline-danger-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Action Failed</strong>
            <span>{errorMsg}</span>
          </div>
        </div>
      ) : null}
    </ModalDialog>
  );
}
