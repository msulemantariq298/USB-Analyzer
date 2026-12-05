import { AlertTriangle, Info, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { type CSSProperties, useEffect, useState } from "react";
import type { ToastItem } from "../types/api";

interface ToastStackProps {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
  onInspect: (deviceId: string) => void;
  onAllow: (deviceId: string) => void;
  onBlock: (deviceId: string) => void;
}

function ToastCard({
  toast,
  onDismiss,
  onInspect,
  onAllow,
  onBlock,
}: {
  toast: ToastItem;
  onDismiss: (id: string) => void;
  onInspect: (deviceId: string) => void;
  onAllow: (deviceId: string) => void;
  onBlock: (deviceId: string) => void;
}) {
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    if (paused) return;
    const timer = window.setTimeout(() => {
      onDismiss(toast.id);
    }, toast.durationMs);
    return () => window.clearTimeout(timer);
  }, [paused, toast.durationMs, toast.id, onDismiss]);

  const icon =
    toast.severity === "safe" ? (
      <ShieldCheck size={15} aria-hidden="true" />
    ) : toast.severity === "danger" ? (
      <ShieldAlert size={15} aria-hidden="true" />
    ) : toast.severity === "warning" ? (
      <AlertTriangle size={15} aria-hidden="true" />
    ) : (
      <Info size={15} aria-hidden="true" />
    );

  return (
    <div
      className={`toast toast-${toast.severity}`}
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
    >
      <span className="toast-icon-badge" aria-hidden="true">
        {icon}
      </span>
      <div className="toast-body">
        <div className="toast-title-row">
          <span className="toast-title">{toast.title}</span>
          <button
            type="button"
            className="toast-close-btn"
            aria-label="Dismiss notification"
            onClick={() => onDismiss(toast.id)}
          >
            <X size={13} aria-hidden="true" />
          </button>
        </div>
        {toast.message ? <div className="toast-message">{toast.message}</div> : null}
        {toast.deviceId ? (
          <div className="toast-actions">
            <button
              type="button"
              className="btn-secondary btn-sm btn-toast-compact"
              onClick={() => {
                if (toast.deviceId) onInspect(toast.deviceId);
                onDismiss(toast.id);
              }}
            >
              Inspect
            </button>
            {toast.severity === "warning" ? (
              <>
                <button
                  type="button"
                  className="btn-primary btn-sm btn-toast-compact"
                  onClick={() => {
                    if (toast.deviceId) onAllow(toast.deviceId);
                    onDismiss(toast.id);
                  }}
                >
                  Allow
                </button>
                <button
                  type="button"
                  className="btn-accent btn-sm btn-toast-compact"
                  onClick={() => {
                    if (toast.deviceId) onBlock(toast.deviceId);
                    onDismiss(toast.id);
                  }}
                >
                  Block
                </button>
              </>
            ) : null}
          </div>
        ) : null}
      </div>
      <div
        className="toast-progress"
        aria-hidden="true"
        style={{ "--toast-duration": `${toast.durationMs}ms` } as CSSProperties}
      />
    </div>
  );
}

export function ToastStack({ toasts, onDismiss, onInspect, onAllow, onBlock }: ToastStackProps) {
  return (
    <div id="toast-container" className="toast-container" aria-live="polite">
      {toasts.map((toast) => (
        <ToastCard
          key={toast.id}
          toast={toast}
          onDismiss={onDismiss}
          onInspect={onInspect}
          onAllow={onAllow}
          onBlock={onBlock}
        />
      ))}
    </div>
  );
}
