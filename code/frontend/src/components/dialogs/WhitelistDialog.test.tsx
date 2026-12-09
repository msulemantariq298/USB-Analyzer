import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { apiClient } from "../../api/client";
import type { SummaryDeviceItem, WhitelistEntry } from "../../types/api";
import { WhitelistDialog } from "./WhitelistDialog";

const live = [
  {
    device_id: "USB\\VID_0781&PID_5581\\AAA111",
    details: {
      name: "SanDisk Ultra",
      vendor_id: "0781",
      product_id: "5581",
      serial_number: "AAA111",
    },
  },
];

function props(overrides: Partial<Parameters<typeof WhitelistDialog>[0]> = {}) {
  return {
    open: true,
    prefill: null,
    whitelist: [],
    summaryDevices: [] as SummaryDeviceItem[],
    onClose: vi.fn(),
    onSubmitWhitelist: vi.fn(async () => {}),
    ...overrides,
  };
}

const nameInput = () => document.getElementById("wl-name") as HTMLInputElement;

describe("WhitelistDialog (NEW-06)", () => {
  beforeEach(() => {
    vi.spyOn(apiClient, "listConnectedDevices").mockResolvedValue(
      live as unknown as Awaited<ReturnType<typeof apiClient.listConnectedDevices>>,
    );
  });

  it("keeps typed values across background poll re-renders", async () => {
    const { rerender } = render(<WhitelistDialog {...props()} />);
    await waitFor(() => expect(nameInput().value).toBe("SanDisk Ultra"));

    fireEvent.change(nameInput(), { target: { value: "Operator typed name" } });
    const notes = document.getElementById("wl-notes") as HTMLTextAreaElement;
    fireEvent.change(notes, { target: { value: "approved by IT" } });

    // Simulate three poll cycles handing in fresh array references.
    for (let i = 0; i < 3; i++) {
      await act(async () => {
        rerender(<WhitelistDialog {...props({ whitelist: [], summaryDevices: [] })} />);
      });
    }
    expect(nameInput().value).toBe("Operator typed name");
    expect(notes.value).toBe("approved by IT");
    expect(apiClient.listConnectedDevices).toHaveBeenCalledTimes(1);
  });

  it("ignores a stale connected-device scan after the dialog is reopened", async () => {
    let resolveFirst: (v: unknown) => void = () => {};
    vi.mocked(apiClient.listConnectedDevices)
      .mockImplementationOnce(
        () =>
          new Promise((r) => {
            resolveFirst = r as (v: unknown) => void;
          }) as never,
      )
      .mockResolvedValueOnce([] as never);
    const { rerender } = render(<WhitelistDialog {...props()} />);
    rerender(<WhitelistDialog {...props({ open: false })} />);
    await act(async () => {
      rerender(<WhitelistDialog {...props()} />);
    });
    await act(async () => resolveFirst(live));
    expect(nameInput().value).toBe("");
  });

  it("supports arrow-key mode switching", async () => {
    render(<WhitelistDialog {...props()} />);
    const tabs = screen.getAllByRole("tab");
    const [connected, manual] = tabs as [HTMLElement, HTMLElement];
    expect(connected.getAttribute("aria-selected")).toBe("true");
    connected.focus();
    fireEvent.keyDown(connected, { key: "ArrowRight" });
    await waitFor(() => expect(manual.getAttribute("aria-selected")).toBe("true"));
    expect(document.activeElement).toBe(manual);
    fireEvent.keyDown(manual, { key: "Home" });
    await waitFor(() => expect(connected.getAttribute("aria-selected")).toBe("true"));
  });

  it("omits phantom device_class input and field from submission", async () => {
    const onSubmitWhitelist = vi.fn(async (_entry: WhitelistEntry) => {});
    render(<WhitelistDialog {...props({ onSubmitWhitelist })} />);
    await waitFor(() => expect(nameInput().value).toBe("SanDisk Ultra"));
    expect(document.getElementById("wl-device-class")).toBeNull();

    fireEvent.click(document.getElementById("submit-whitelist-btn") as HTMLButtonElement);
    await waitFor(() => expect(onSubmitWhitelist).toHaveBeenCalledTimes(1));
    const submitted = onSubmitWhitelist.mock.calls[0]?.[0];
    expect(submitted).toBeDefined();
    expect(submitted).not.toHaveProperty("device_class");
  });
});
