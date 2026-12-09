import { AlertTriangle, Info, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { type CSSProperties, useEffect, useRef, useState } from "react";
import type { ToastItem } from "../types/api";
import { MODAL_LAYER_EVENT } from "./ModalDialog";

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

type PopoverElement = HTMLDivElement & {
  showPopover?: () => void;
  hidePopover?: () => void;
};

function supportsPopover(el: PopoverElement): boolean {
  return typeof el.showPopover === "function" && typeof el.hidePopover === "function";
}

function isPopoverOpen(el: PopoverElement): boolean {
  try {
    return el.matches(":popover-open");
  } catch {
    return false;
  }
}

/**
 * Native modal <dialog>s live in the browser top layer, above any z-index. The toast
 * container is a manual popover so it joins the top layer too; it is re-raised each
 * time a modal opens so notifications stay visible above the newest dialog.
 */
function raiseToTopLayer(el: PopoverElement): void {
  if (!supportsPopover(el)) return;
  try {
    if (isPopoverOpen(el)) el.hidePopover?.();
    el.showPopover?.();
  } catch {
    // Element disconnected mid-transition; next modal change retries.
  }
}

export function ToastStack({ toasts, onDismiss, onInspect, onAllow, onBlock }: ToastStackProps) {
  const containerRef = useRef<PopoverElement>(null);
  const hasToasts = toasts.length > 0;

  useEffect(() => {
    const el = containerRef.current;
    if (!el || !supportsPopover(el)) return;
    if (hasToasts) {
      if (!isPopoverOpen(el)) raiseToTopLayer(el);
    } else if (isPopoverOpen(el)) {
      try {
        el.hidePopover?.();
      } catch {
        // Already hidden
      }
    }
  }, [hasToasts]);

  useEffect(() => {
    const onModalChange = () => {
      const el = containerRef.current;
      if (el && hasToasts) raiseToTopLayer(el);
    };
    window.addEventListener(MODAL_LAYER_EVENT, onModalChange);
    return () => window.removeEventListener(MODAL_LAYER_EVENT, onModalChange);
  }, [hasToasts]);

  return (
    <div
      ref={containerRef}
      id="toast-container"
      className="toast-container"
      aria-live="polite"
      popover="manual"
    >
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
