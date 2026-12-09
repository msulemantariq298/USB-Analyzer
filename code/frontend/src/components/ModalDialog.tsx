import { X } from "lucide-react";
import { type ReactNode, useEffect, useId, useRef, useState } from "react";

interface ModalDialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  icon?: ReactNode;
  size?: "default" | "wide" | "matrix";
  lightDismiss?: boolean;
  children: ReactNode;
  footer?: ReactNode;
  bodyFlush?: boolean;
}

/** Fired on `window` whenever a modal opens or closes (toasts re-raise above it). */
export const MODAL_LAYER_EVENT = "usb-analyzer:modal-layer-change";

/** Element focused before each dialog opened; used to restore focus through nested dialogs. */
const openerByDialog = new WeakMap<HTMLDialogElement, HTMLElement>();

function notifyModalLayerChange(): void {
  window.dispatchEvent(new Event(MODAL_LAYER_EVENT));
}

export function countOpenModals(): number {
  return document.querySelectorAll("dialog.modal-dialog[open]").length;
}

function isFocusable(el: HTMLElement): boolean {
  if (!el.isConnected) return false;
  if ((el as HTMLElement & { inert?: boolean }).inert) return false;
  if (el.closest("[inert]")) return false;
  if ((el as HTMLButtonElement).disabled) return false;
  return true;
}

/**
 * Resolves where focus should go after `dialog` closes: its opener, or — when the
 * opener lives inside another dialog that has since closed — that dialog's opener.
 */
function resolveFocusTarget(dialog: HTMLDialogElement): HTMLElement | null {
  let target = openerByDialog.get(dialog) ?? null;
  const seen = new Set<HTMLDialogElement>();
  while (target) {
    const hostDialog = target.closest("dialog");
    if (!hostDialog || hostDialog.open) break;
    if (seen.has(hostDialog)) return null;
    seen.add(hostDialog);
    target = openerByDialog.get(hostDialog) ?? null;
  }
  return target;
}

function isOutsideDialog(clientX: number, clientY: number, dialog: HTMLDialogElement): boolean {
  const rect = dialog.getBoundingClientRect();
  return clientX < rect.left || clientX > rect.right || clientY < rect.top || clientY > rect.bottom;
}

/**
 * Keeps the last non-null value while a dialog is closing, so the dialog stays
 * mounted until the native `close()` has run (and focus has been restored) instead
 * of being torn out of the top layer when its data prop is reset to null.
 */
export function useRetainedValue<T>(value: T | null | undefined): T | null {
  const [retained, setRetained] = useState<T | null>(value ?? null);
  if (value !== null && value !== undefined && value !== retained) {
    setRetained(value);
    return value;
  }
  return value ?? retained;
}

export function ModalDialog({
  open,
  onClose,
  title,
  icon,
  size = "default",
  lightDismiss = true,
  children,
  footer,
  bodyFlush = false,
}: ModalDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const pressedOutsideRef = useRef(false);
  const closingViaPropRef = useRef(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const titleId = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      if (!dialog.open) {
        closingViaPropRef.current = false;
        const active = document.activeElement;
        if (active instanceof HTMLElement && active !== document.body) {
          openerByDialog.set(dialog, active);
        } else {
          openerByDialog.delete(dialog);
        }
        dialog.showModal();
        notifyModalLayerChange();
      }
    } else if (dialog.open) {
      closingViaPropRef.current = true;
      dialog.close();
    }
  }, [open]);

  // Never leave a dialog in the top layer when the component unmounts.
  useEffect(() => {
    const dialog = dialogRef.current;
    return () => {
      if (dialog?.open) {
        closingViaPropRef.current = true;
        dialog.close();
      }
    };
  }, []);

  const sizeClass = size === "wide" ? "modal-wide" : size === "matrix" ? "modal-matrix" : "";

  return (
    <dialog
      ref={dialogRef}
      className={`modal-dialog ${sizeClass}`.trim()}
      aria-labelledby={titleId}
      onCancel={(event) => {
        // Escape: always route through onClose so parent state stays authoritative.
        event.preventDefault();
        onCloseRef.current();
      }}
      onClose={() => {
        const dialog = dialogRef.current;
        if (dialog) {
          dialog.returnValue = "";
          const active = document.activeElement;
          const focusLost =
            !active ||
            active === document.body ||
            (active instanceof Node && dialog.contains(active));
          if (focusLost) {
            const target = resolveFocusTarget(dialog);
            if (target && isFocusable(target)) {
              target.focus({ preventScroll: true });
            }
          }
        }
        notifyModalLayerChange();
        if (closingViaPropRef.current) {
          closingViaPropRef.current = false;
          return;
        }
        onCloseRef.current();
      }}
      onPointerDown={(event) => {
        if (!lightDismiss || !dialogRef.current) {
          pressedOutsideRef.current = false;
          return;
        }
        pressedOutsideRef.current = isOutsideDialog(
          event.clientX,
          event.clientY,
          dialogRef.current,
        );
      }}
      onPointerUp={(event) => {
        if (!lightDismiss || !dialogRef.current) return;
        const releasedOutside = isOutsideDialog(event.clientX, event.clientY, dialogRef.current);
        if (pressedOutsideRef.current && releasedOutside) {
          onCloseRef.current();
        }
        pressedOutsideRef.current = false;
      }}
    >
      <div className="modal-window-shell">
        <div className="modal-header">
          <div className="modal-title-wrap">
            {icon}
            <h2 className="modal-title" id={titleId}>
              {title}
            </h2>
          </div>
          <button
            type="button"
            className="modal-close-btn"
            aria-label={`Close ${title}`}
            onClick={() => onCloseRef.current()}
          >
            <X size={18} aria-hidden="true" />
          </button>
        </div>

        <div className={`modal-body ${bodyFlush ? "modal-body-flush" : ""}`.trim()}>
          {open ? children : null}
        </div>

        {footer ? <div className="modal-footer">{footer}</div> : null}
      </div>
    </dialog>
  );
}
