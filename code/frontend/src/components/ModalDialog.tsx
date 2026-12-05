import { X } from "lucide-react";
import { type ReactNode, useEffect, useId, useRef } from "react";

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

function isOutsideDialog(clientX: number, clientY: number, dialog: HTMLDialogElement): boolean {
  const rect = dialog.getBoundingClientRect();
  return clientX < rect.left || clientX > rect.right || clientY < rect.top || clientY > rect.bottom;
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
  const titleId = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      if (!dialog.open) {
        closingViaPropRef.current = false;
        dialog.showModal();
      }
    } else if (dialog.open) {
      closingViaPropRef.current = true;
      dialog.close();
    }
  }, [open]);

  const sizeClass = size === "wide" ? "modal-wide" : size === "matrix" ? "modal-matrix" : "";

  return (
    <dialog
      ref={dialogRef}
      className={`modal-dialog ${sizeClass}`.trim()}
      aria-labelledby={titleId}
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
      onClose={() => {
        if (dialogRef.current) {
          dialogRef.current.returnValue = "";
        }
        if (closingViaPropRef.current) {
          closingViaPropRef.current = false;
          return;
        }
        onClose();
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
          onClose();
        }
        pressedOutsideRef.current = false;
      }}
    >
      <div className="modal-window-shell">
        <div className="modal-header">
          <div className="modal-title-wrap">
            {icon}
            <h1 className="modal-title" id={titleId}>
              {title}
            </h1>
          </div>
          <button
            type="button"
            className="modal-close-btn"
            aria-label={`Close ${title}`}
            onClick={onClose}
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
