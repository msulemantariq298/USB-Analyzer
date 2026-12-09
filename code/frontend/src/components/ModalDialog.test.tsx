import { act, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import type { ToastItem } from "../types/api";
import { ModalDialog, useRetainedValue } from "./ModalDialog";
import { ToastStack } from "./ToastStack";

declare global {
  // eslint-disable-next-line no-var
  var __topLayer: Element[];
}

function RetainingDialog({ item, onClose }: { item: string | null; onClose: () => void }) {
  const shown = useRetainedValue(item);
  if (!shown) return null;
  return (
    <ModalDialog open={item !== null} onClose={onClose} title="Inspect">
      <p>Item: {shown}</p>
    </ModalDialog>
  );
}

function Harness() {
  const [item, setItem] = useState<string | null>(null);
  return (
    <>
      <button type="button" onClick={() => setItem("dev-1")}>
        Open
      </button>
      <RetainingDialog item={item} onClose={() => setItem(null)} />
    </>
  );
}

describe("ModalDialog lifecycle", () => {
  it("stays mounted until close and returns focus to the opener", () => {
    render(<Harness />);
    const opener = screen.getByRole("button", { name: "Open" });
    opener.focus();
    fireEvent.click(opener);
    const dialog = document.querySelector("dialog") as HTMLDialogElement;
    expect(dialog.open).toBe(true);
    expect(screen.getByText("Item: dev-1")).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "Inspect" })).toBeTruthy();

    // Escape (cancel) closes via onClose; the <dialog> itself stays mounted so the
    // native close() runs (no orphaned top-layer entry) and focus can be restored.
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(dialog.open).toBe(false);
    expect(dialog.isConnected).toBe(true);
    expect(globalThis.__topLayer).not.toContain(dialog);
    expect(document.activeElement).toBe(opener);
  });

  it("closes an open dialog if its owner unmounts", () => {
    const { unmount } = render(
      <ModalDialog open onClose={() => {}} title="Owned">
        body
      </ModalDialog>,
    );
    const dialog = document.querySelector("dialog") as HTMLDialogElement;
    expect(globalThis.__topLayer).toContain(dialog);
    unmount();
    expect(globalThis.__topLayer).not.toContain(dialog);
  });
});

describe("toast layering", () => {
  const toast: ToastItem = {
    id: "t1",
    title: "Threat detected",
    message: "Inspect now",
    severity: "danger",
    durationMs: 60_000,
  };
  const noop = vi.fn();

  it("re-raises the toast popover above a modal opened after it", () => {
    function App({ modal }: { modal: boolean }) {
      return (
        <>
          <ToastStack
            toasts={[toast]}
            onDismiss={noop}
            onInspect={noop}
            onAllow={noop}
            onBlock={noop}
          />
          <ModalDialog open={modal} onClose={noop} title="Settings">
            body
          </ModalDialog>
        </>
      );
    }
    const { rerender } = render(<App modal={false} />);
    const container = document.getElementById("toast-container") as HTMLElement;
    expect(globalThis.__topLayer.at(-1)).toBe(container);

    act(() => rerender(<App modal />));
    const dialog = document.querySelector("dialog") as HTMLDialogElement;
    expect(dialog.open).toBe(true);
    const layer = globalThis.__topLayer;
    expect(layer.indexOf(container)).toBeGreaterThan(layer.indexOf(dialog));
  });

  it("hides the popover when there are no toasts", () => {
    const { rerender } = render(
      <ToastStack
        toasts={[toast]}
        onDismiss={noop}
        onInspect={noop}
        onAllow={noop}
        onBlock={noop}
      />,
    );
    const container = document.getElementById("toast-container") as HTMLElement;
    expect(globalThis.__topLayer).toContain(container);
    rerender(
      <ToastStack toasts={[]} onDismiss={noop} onInspect={noop} onAllow={noop} onBlock={noop} />,
    );
    expect(globalThis.__topLayer).not.toContain(container);
  });
});
