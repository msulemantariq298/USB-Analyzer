import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("chart.js", () => {
  class Chart {
    static register() {}
    data = { labels: [], datasets: [] };
    options = {};
    update() {}
    destroy() {}
    resize() {}
  }
  const stub = {};
  return {
    Chart,
    ArcElement: stub,
    BarController: stub,
    BarElement: stub,
    CategoryScale: stub,
    DoughnutController: stub,
    Filler: stub,
    Legend: stub,
    LineController: stub,
    LineElement: stub,
    LinearScale: stub,
    PointElement: stub,
    Tooltip: stub,
    TimeScale: stub,
  };
});

const api = vi.hoisted(() => {
  const listeners = new Set<(s: string) => void>();
  const offline = () => Promise.reject(new Error("Network down"));
  return {
    listeners,
    client: {
      bootstrapSession: vi.fn(async () => ({ authenticated: true })),
      refreshSession: vi.fn(async () => true),
      getSessionStatus: vi.fn(() => "active"),
      subscribeSession: vi.fn((fn: (s: string) => void) => {
        listeners.add(fn);
        fn("active");
        return () => listeners.delete(fn);
      }),
      markSessionStatus: vi.fn(),
      scanConnectedDevices: vi.fn(offline),
      getSummary: vi.fn(offline),
      getCapabilities: vi.fn(offline),
      getHealth: vi.fn(offline),
      getActivityAnalytics: vi.fn(offline),
      getStorageResults: vi.fn(offline),
      getScannerRules: vi.fn(offline),
      listQuarantine: vi.fn(offline),
      listWhitelist: vi.fn(offline),
      getPolicyStatus: vi.fn(offline),
      verifyEventsIntegrity: vi.fn(offline),
      listAuditLog: vi.fn(offline),
      listEventsPaginated: vi.fn((_params: { search?: string }) => offline()),
      allowDevice: vi.fn(),
      blockDevice: vi.fn(),
      listConnectedDevices: vi.fn(async () => []),
      getDeviceEvents: vi.fn(offline),
    },
  };
});

vi.mock("./api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./api/client")>();
  return { ...actual, apiClient: api.client };
});

vi.mock("./hooks/useTelemetryWebSocket", () => ({
  useTelemetryWebSocket: () => ({ wsConnected: false, wsState: "idle" }),
}));

import { App, readNotificationDeepLink } from "./App";

describe("notification deep links (NEW-10)", () => {
  beforeEach(() => {
    window.history.replaceState(null, "", "/?toast_action=block&device_id=USB%5CVID_1234&keep=1");
  });
  afterEach(() => {
    window.history.replaceState(null, "", "/");
  });

  it("parses actions without side effects", () => {
    expect(readNotificationDeepLink("?toast_action=allow&device_id=X")).toEqual({
      action: "allow",
      deviceId: "X",
    });
    expect(readNotificationDeepLink("?inspect_device=Y")).toEqual({
      action: "inspect",
      deviceId: "Y",
    });
    expect(readNotificationDeepLink("?toast_action=nuke&device_id=Z")?.action).toBeNull();
    expect(readNotificationDeepLink("")).toBeNull();
  });

  it("opens the decision dialog, never calls allow/block, and cleans the URL", async () => {
    render(<App />);
    await waitFor(() => expect(api.client.bootstrapSession).toHaveBeenCalled());
    const dialog = await screen.findByRole("dialog", { name: "Notification Decision Required" });
    expect((dialog as HTMLDialogElement).open).toBe(true);
    expect(window.location.search).toBe("?keep=1");
    await act(async () => {
      await new Promise((r) => setTimeout(r, 20));
    });
    expect(api.client.blockDevice).not.toHaveBeenCalled();
    expect(api.client.allowDevice).not.toHaveBeenCalled();
  });
});

describe("failed requests are not rendered as empty or healthy", () => {
  it("shows load errors instead of empty states when the API fails", async () => {
    window.history.replaceState(null, "", "/");
    render(<App />);
    await screen.findByText("Unable to Load Devices");
    expect(document.body.textContent).not.toMatch(/\bHealthy\b/);
    expect(document.body.textContent).toMatch(/API Unreachable/);
  });
});

describe("event search races", () => {
  it("drops a stale search response that arrives after a newer one", async () => {
    window.history.replaceState(null, "", "/");
    const pending: Record<string, (v: unknown) => void> = {};
    api.client.listEventsPaginated.mockImplementation(
      (params: { search?: string }) =>
        new Promise((resolve) => {
          pending[params.search ?? ""] = resolve as (v: unknown) => void;
        }) as never,
    );
    const ev = (id: string) => ({
      id,
      time: "2026-01-01T00:00:00Z",
      device_id: `USB\\${id}`,
      source: "test",
      severity: "info",
      event_type: "device.connected",
      details: { name: `Device ${id}` },
    });
    render(<App />);
    await waitFor(() => expect(pending[""]).toBeDefined());
    await act(async () => pending[""]?.({ events: [], totalCount: 0 }));

    fireEvent.click(screen.getByRole("tab", { name: /Event Log/ }));
    const search = screen.getByPlaceholderText(/Filter by device name/);
    fireEvent.change(search, { target: { value: "old" } });
    await waitFor(() => expect(pending.old).toBeDefined(), { timeout: 3000 });
    fireEvent.change(search, { target: { value: "new" } });
    await waitFor(() => expect(pending.new).toBeDefined(), { timeout: 3000 });

    await act(async () => pending.new?.({ events: [ev("NEWEST")], totalCount: 1 }));
    await act(async () => pending.old?.({ events: [ev("STALE")], totalCount: 1 }));

    expect(document.body.textContent).toMatch(/NEWEST/);
    expect(document.body.textContent).not.toMatch(/STALE/);
  });
});

describe("operator block outcome toasts (A5 contract)", () => {
  afterEach(() => {
    window.history.replaceState(null, "", "/");
  });

  it("an elevation-required block is reported honestly, not as blocked", async () => {
    window.history.replaceState(null, "", "/?toast_action=block&device_id=USB-DEV-1");
    api.client.blockDevice.mockResolvedValueOnce({
      status: "blocked",
      device_id: "USB-DEV-1",
      blocked: false,
      enforcement_status: "block_requires_elevation",
      enforcement_message: "Administrator privileges required",
      console_hid_protected: false,
      summary:
        "Device USB-DEV-1 could not be isolated at the port: Administrator privileges required.",
    });
    render(<App />);
    await screen.findByRole("dialog", { name: "Notification Decision Required" });
    fireEvent.click(screen.getByRole("button", { name: /Block Device/ }));
    await screen.findByText("Not Blocked — Administrator Rights Required");
    expect(api.client.blockDevice).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(/^Device Blocked/)).toBeNull();
  });

  it("a console HID block carries the lockout warning", async () => {
    window.history.replaceState(null, "", "/?toast_action=block&device_id=USB-KBD");
    api.client.blockDevice.mockResolvedValueOnce({
      status: "blocked",
      device_id: "USB-KBD",
      blocked: true,
      enforcement_status: "blocked_active_port",
      console_hid_protected: true,
      summary: "Device USB-KBD has been disabled.",
    });
    render(<App />);
    await screen.findByRole("dialog", { name: "Notification Decision Required" });
    fireEvent.click(screen.getByRole("button", { name: /Block Device/ }));
    await screen.findByText("Device Blocked — Port Disabled");
    expect(document.body.textContent).toMatch(/enrolled console keyboard\/mouse/);
  });
});
