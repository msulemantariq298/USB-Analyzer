import { AlertTriangle, ShieldAlert, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import type { PolicyMode } from "../../types/api";
import { ModalDialog, useRetainedValue } from "../ModalDialog";

interface ThreatAlertDecisionDialogProps {
  open: boolean;
  deviceId: string | null;
  title: string;
  message: string;
  policyMode: PolicyMode;
  canBlockPorts: boolean;
  onClose: () => void;
  onBlockDevice: (deviceId: string) => Promise<void>;
  onAllowDevice: (deviceId: string) => Promise<void>;
  onInspectDevice: (deviceId: string) => void;
}

export function ThreatAlertDecisionDialog({
  open,
  deviceId: deviceIdProp,
  title: titleProp,
  message: messageProp,
  policyMode,
  canBlockPorts,
  onClose,
  onBlockDevice,
  onAllowDevice,
  onInspectDevice,
}: ThreatAlertDecisionDialogProps) {
  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (open) setErrorMsg(null);
  }, [open]);

  const deviceId = useRetainedValue(deviceIdProp);
  const retainedTitle = useRetainedValue(deviceIdProp ? titleProp : null);
  const retainedMessage = useRetainedValue(deviceIdProp ? messageProp : null);
  const title = deviceIdProp ? titleProp : (retainedTitle ?? titleProp);
  const message = deviceIdProp ? messageProp : (retainedMessage ?? messageProp);
  if (!deviceId) return null;

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" autoFocus onClick={onClose}>
        Dismiss
      </button>
      <div className="modal-footer-actions">
        <button
          type="button"
          className="btn-secondary btn-sm"
          onClick={() => {
            onClose();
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
              onClose();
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
        <button
          type="button"
          className="btn-danger btn-sm"
          disabled={busy}
          onClick={async () => {
            setBusy(true);
            setErrorMsg(null);
            try {
              await onBlockDevice(deviceId);
              onClose();
            } catch (err) {
              setErrorMsg(err instanceof Error ? err.message : "Failed to block device");
            } finally {
              setBusy(false);
            }
          }}
        >
          <ShieldAlert size={14} aria-hidden="true" />
          <span>{busy ? "Blocking..." : "Block Device"}</span>
        </button>
      </div>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title={title || "Real-Time Threat Decision"}
      icon={<ShieldAlert size={18} className="modal-icon-red" aria-hidden="true" />}
      footer={footer}
    >
      <p className="confirm-lead-text">{message}</p>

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
