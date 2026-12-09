import { AlertTriangle, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { isConsoleHidConfirmationError } from "../../api/client";
import type { PolicyMode } from "../../types/api";
import { ModalDialog, useRetainedValue } from "../ModalDialog";

interface ThreatAlertDecisionDialogProps {
  open: boolean;
  deviceId: string | null;
  title: string;
  message: string;
  initialConsoleHidConfirm?: boolean;
  policyMode: PolicyMode;
  canBlockPorts: boolean;
  onClose: () => void;
  onBlockDevice: (deviceId: string, confirmConsoleHid?: boolean) => Promise<void>;
  onAllowDevice: (deviceId: string) => Promise<void>;
  onInspectDevice: (deviceId: string) => void;
}

export function ThreatAlertDecisionDialog({
  open,
  deviceId: deviceIdProp,
  title: titleProp,
  message: messageProp,
  initialConsoleHidConfirm = false,
  policyMode,
  canBlockPorts,
  onClose,
  onBlockDevice,
  onAllowDevice,
  onInspectDevice,
}: ThreatAlertDecisionDialogProps) {
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [consoleHidConfirm, setConsoleHidConfirm] = useState<string | null>(null);

  useEffect(() => {
    if (open && deviceIdProp) {
      setErrorMsg(null);
      setConsoleHidConfirm(initialConsoleHidConfirm ? messageProp : null);
    }
  }, [open, deviceIdProp, initialConsoleHidConfirm, messageProp]);

  const deviceId = useRetainedValue(deviceIdProp);
  const retainedTitle = useRetainedValue(deviceIdProp ? titleProp : null);
  const retainedMessage = useRetainedValue(deviceIdProp ? messageProp : null);
  const title = deviceIdProp ? titleProp : (retainedTitle ?? titleProp);
  const message = deviceIdProp ? messageProp : (retainedMessage ?? messageProp);
  if (!deviceId) return null;

  const handleClose = () => {
    setErrorMsg(null);
    setConsoleHidConfirm(null);
    onClose();
  };

  const executeBlock = async (confirmConsoleHid = false) => {
    setBusy(true);
    setErrorMsg(null);
    try {
      await onBlockDevice(deviceId, confirmConsoleHid);
      handleClose();
    } catch (err) {
      if (isConsoleHidConfirmationError(err)) {
        setConsoleHidConfirm(err.message);
      } else {
        setErrorMsg(err instanceof Error ? err.message : "Failed to block device");
      }
    } finally {
      setBusy(false);
    }
  };

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" autoFocus onClick={handleClose}>
        Dismiss
      </button>
      <div className="modal-footer-actions">
        <button
          type="button"
          className="btn-secondary btn-sm"
          onClick={() => {
            handleClose();
            onInspectDevice(deviceId);
          }}
        >
          Inspect Forensics
        </button>
        <button
          type="button"
          className="btn-secondary btn-safe-outline btn-sm"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setErrorMsg(null);
            try {
              await onAllowDevice(deviceId);
              handleClose();
            } catch (err) {
              setErrorMsg(err instanceof Error ? err.message : "Failed to allow device");
            } finally {
              setBusy(false);
            }
          }}
        >
          <ShieldCheck size={14} aria-hidden="true" />
          <span>Let It Run</span>
        </button>
        {consoleHidConfirm ? (
          <button
            type="button"
            className="btn-danger btn-sm"
            disabled={busy}
            onClick={() => void executeBlock(true)}
          >
            <ShieldAlert size={14} aria-hidden="true" />
            <span>{busy ? "Blocking..." : "Confirm Block Console HID"}</span>
          </button>
        ) : (
          <button
            type="button"
            className="btn-danger btn-sm"
            disabled={busy}
            onClick={() => void executeBlock(false)}
          >
            <ShieldAlert size={14} aria-hidden="true" />
            <span>{busy ? "Blocking..." : "Block Device"}</span>
          </button>
        )}
      </div>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={handleClose}
      title={title || "Post-Detection Threat Decision"}
      icon={<ShieldAlert size={18} className="modal-icon-red" aria-hidden="true" />}
      footer={footer}
    >
      <p className="confirm-lead-text">{message}</p>

      {consoleHidConfirm ? (
        <div className="inline-warning-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Console Keyboard / Mouse Lockout Warning</strong>
            <span>
              {consoleHidConfirm} Blocking an enrolled console input device may immediately disable
              your keyboard or mouse. Click &quot;Confirm Block Console HID&quot; only if you have
              another input method available.
            </span>
          </div>
        </div>
      ) : null}

      {errorMsg ? (
        <div className="inline-danger-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Action Failed</strong>
            <span>{errorMsg}</span>
          </div>
        </div>
      ) : null}

      <div className="detail-meta-grid">
        <div className="detail-meta-cell">
          <div className="detail-label">TARGET HARDWARE ID</div>
          <div className="detail-value detail-value-mono break-all">{deviceId}</div>
        </div>
        <div className="detail-meta-cell">
          <div className="detail-label">ENFORCEMENT POSTURE</div>
          <div className="detail-value">
            {policyMode === "audit_only"
              ? "Audit Only (Logs decision without hardware disable)"
              : canBlockPorts
                ? "Hardware Port Control Ready"
                : "Admin/Root Elevation Required for Hardware Port Disable"}
          </div>
        </div>
      </div>
    </ModalDialog>
  );
}
