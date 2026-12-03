import { ShieldAlert, ShieldCheck } from "lucide-react";
import { useState } from "react";
import type { PolicyMode } from "../../types/api";
import { ModalDialog } from "../ModalDialog";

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
  deviceId,
  title,
  message,
  policyMode,
  canBlockPorts,
  onClose,
  onBlockDevice,
  onAllowDevice,
  onInspectDevice,
}: ThreatAlertDecisionDialogProps) {
  const [busy, setBusy] = useState(false);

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
            try {
              await onAllowDevice(deviceId);
              onClose();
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
            try {
              await onBlockDevice(deviceId);
              onClose();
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
