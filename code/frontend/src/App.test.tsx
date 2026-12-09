import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const chartConfigs = vi.hoisted(() => [] as Array<Record<string, unknown>>);

vi.mock("chart.js", () => {
  class Chart {
    static register() {}
    data = { labels: [], datasets: [] };
    options = {};
    constructor(_canvas: unknown, config: Record<string, unknown>) {
      chartConfigs.push(config);
    }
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
      getCsrfToken: vi.fn(() => "csrf-test"),
      logout: vi.fn(async () => {
        for (const fn of listeners) fn("required");
        return { status: "logged_out" };
      }),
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

import { App, defaultToastTitle, readNotificationDeepLink } from "./App";
import { ApiError } from "./api/client";
import { ActivityTimelineCard } from "./components/ActivityTimelineCard";
import { InspectionSection } from "./components/InspectionSection";
import { OverviewSection } from "./components/OverviewSection";
import { WhitelistPolicyCard } from "./components/WhitelistPolicyCard";
import { DeviceInspectionDialog } from "./components/dialogs/DeviceInspectionDialog";
import { MitreMatrixDialog, combineCapabilityStates } from "./components/dialogs/MitreMatrixDialog";
import type { SystemCapabilities } from "./types/api";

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
  beforeEach(() => {
    api.client.blockDevice.mockClear();
    api.client.allowDevice.mockClear();
  });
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

  it("handles 409 console_hid_confirmation_required by prompting and resending with confirmConsoleHid=true", async () => {
    window.history.replaceState(null, "", "/?toast_action=block&device_id=USB-KBD-2");
    api.client.blockDevice
      .mockRejectedValueOnce(
        new ApiError(409, "Device is an enrolled console input device.", {
          code: "console_hid_confirmation_required",
        }),
      )
      .mockResolvedValueOnce({
        status: "blocked",
        device_id: "USB-KBD-2",
        blocked: true,
        enforcement_status: "blocked_active_port",
        console_hid_protected: true,
        summary: "Device USB-KBD-2 has been disabled.",
      });

    render(<App />);
    const dialog = await screen.findByRole("dialog", { name: "Notification Decision Required" });
    fireEvent.click(screen.getByRole("button", { name: /Block Device/ }));

    await screen.findByText("Console Keyboard / Mouse Lockout Warning");
    expect((dialog as HTMLDialogElement).open).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: /Confirm Block Console HID/ }));
    await screen.findByText("Device Blocked — Port Disabled");
    expect(api.client.blockDevice).toHaveBeenNthCalledWith(1, "USB-KBD-2", expect.any(String), {
      confirmConsoleHid: false,
    });
    expect(api.client.blockDevice).toHaveBeenNthCalledWith(2, "USB-KBD-2", expect.any(String), {
      confirmConsoleHid: true,
    });
  });

  it("dismisses ThreatAlertDecisionDialog immediately without awaiting slow refreshAll", async () => {
    window.history.replaceState(null, "", "/?toast_action=allow&device_id=USB-SLOW");
    // Hang getSummary indefinitely to verify dialog dismissal is decoupled from refreshAll
    api.client.getSummary.mockImplementation(() => new Promise(() => {}));
    api.client.allowDevice.mockResolvedValueOnce({
      status: "allowed",
      device_id: "USB-SLOW",
      port_enabled: true,
      enforcement_status: "unblocked_active_port",
      summary: "Allowed.",
    });

    render(<App />);
    const dialog = (await screen.findByRole("dialog", {
      name: "Notification Decision Required",
    })) as HTMLDialogElement;
    fireEvent.click(screen.getByRole("button", { name: /Let It Run/ }));
    await waitFor(() => expect(dialog.open).toBe(false));
  });
});

describe("Wave 3B operator & accessibility alignments", () => {
  afterEach(() => {
    window.history.replaceState(null, "", "/");
    vi.restoreAllMocks();
  });

  it("uses truthful default toast titles without blanket security claims", () => {
    expect(defaultToastTitle("safe")).toBe("Action Complete");
    expect(defaultToastTitle("danger")).toBe("Error");
    expect(defaultToastTitle("warning")).toBe("Warning");
    expect(defaultToastTitle("info")).toBe("Notice");
  });

  it("supports logout from Topbar and transitions to Session Required", async () => {
    render(<App />);
    const logoutBtn = await screen.findByRole("button", { name: "Log Out" });
    fireEvent.click(logoutBtn);
    await waitFor(() => expect(document.getElementById("session-required-card")).toBeTruthy());
    expect(api.client.logout).toHaveBeenCalledTimes(1);
  });

  it("handles 409 confirm_console_hid inside DeviceInspectionDialog", async () => {
    const onBlockDevice = vi
      .fn()
      .mockRejectedValueOnce(
        new ApiError(409, "Enrolled console input device", {
          code: "console_hid_confirmation_required",
        }),
      )
      .mockResolvedValueOnce(undefined);
    const onClose = vi.fn();

    render(
      <DeviceInspectionDialog
        open
        deviceId={"USB\\KBD"}
        summaryDevice={null}
        allScans={[]}
        onClose={onClose}
        onBlockDevice={onBlockDevice}
        onAllowDevice={vi.fn(async () => {})}
        onOpenWhitelistPrefill={vi.fn()}
        onRescanVolume={vi.fn(async () => {})}
        onInspectFile={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Block Device" }));
    await screen.findByText("Console Keyboard / Mouse Lockout Warning");
    expect(onClose).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Confirm Block Console HID" }));
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
    expect(onBlockDevice).toHaveBeenNthCalledWith(2, "USB\\KBD", true);
  });

  it("disables Chart.js animation under prefers-reduced-motion and exposes role=group on range switcher", () => {
    chartConfigs.length = 0;
    const origMatchMedia = window.matchMedia;
    try {
      window.matchMedia = vi.fn().mockImplementation((query: string) => ({
        matches: query === "(prefers-reduced-motion: reduce)",
        media: query,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      })) as unknown as typeof window.matchMedia;

      const { unmount } = render(
        <ActivityTimelineCard analytics={null} activeRange="1h" onRangeChange={vi.fn()} />,
      );
      const reducedConfig = chartConfigs.find((c) => c.type === "line");
      expect((reducedConfig?.options as { animation?: unknown })?.animation).toBe(false);
      expect(screen.getByRole("group", { name: "Analytics time range" })).toBeTruthy();
      unmount();

      chartConfigs.length = 0;
      window.matchMedia = vi.fn().mockImplementation((query: string) => ({
        matches: false,
        media: query,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      })) as unknown as typeof window.matchMedia;

      render(<ActivityTimelineCard analytics={null} activeRange="1h" onRangeChange={vi.fn()} />);
      const fullConfig = chartConfigs.find((c) => c.type === "line");
      expect((fullConfig?.options as { animation?: unknown })?.animation).toEqual({
        duration: 850,
        easing: "easeOutQuart",
      });
    } finally {
      window.matchMedia = origMatchMedia;
    }
  });

  it("does not mask inactive/unavailable primary controls as Partial in MitreMatrixDialog", () => {
    expect(combineCapabilityStates(["INACTIVE", "ACTIVE"])).toBe("INACTIVE");
    expect(combineCapabilityStates(["UNAVAILABLE", "ACTIVE"])).toBe("UNAVAILABLE");
    expect(combineCapabilityStates(["UNSUPPORTED", "ACTIVE"])).toBe("UNSUPPORTED");
    expect(combineCapabilityStates(["ACTIVE", "UNAVAILABLE"])).toBe("DEGRADED");
    expect(combineCapabilityStates(["ACTIVE", "ACTIVE"])).toBe("ACTIVE");

    const caps: SystemCapabilities = {
      os_platform: "windows",
      app_version: "0.2.0",
      python_version: "3.13",
      is_admin: false,
      policy_mode: "enforce",
      device_monitoring: {
        name: "Device Monitor",
        status: "ACTIVE",
        mechanism: "WMI",
        detail: "Active",
        verified: true,
        metadata: {},
      },
      storage_scanner: {
        name: "Storage Scanner",
        status: "INACTIVE",
        mechanism: "Heuristics",
        detail: "YARA-X inactive",
        verified: true,
        metadata: {},
        yara_x_active: false,
        rule_count: 10,
        rule_set_version: "1.0",
        hash_ioc_count: 5,
      },
      hid_monitoring: {
        name: "HID",
        status: "UNAVAILABLE",
        mechanism: "Hooks",
        detail: "Unavailable",
        verified: false,
        metadata: {},
        per_device_attribution: false,
        backend: "none",
      },
      enforcement: {
        name: "Port Enforcement",
        status: "UNAVAILABLE",
        mechanism: "PnP",
        detail: "Elevation required",
        verified: true,
        metadata: {},
        backend: "pnputil",
        can_block_ports: false,
      },
      quarantine: {
        name: "Quarantine",
        status: "ACTIVE",
        mechanism: "Vault",
        detail: "Ready",
        verified: true,
        metadata: {},
      },
      antivirus_integration: {
        name: "AV",
        status: "INACTIVE",
        mechanism: "CLI",
        detail: "None",
        verified: false,
        metadata: {},
        engine: "none",
        probe_status: "UNAVAILABLE",
        binary_path: null,
        integrated_in_scan_pipeline: false,
        os_realtime_block_detection: false,
      },
      database_health: {
        name: "DB",
        status: "ACTIVE",
        mechanism: "SQLite",
        detail: "OK",
        verified: true,
        metadata: {},
        schema_version: 5,
        integrity_ok: true,
      },
      event_queue_health: {
        name: "Spool",
        status: "ACTIVE",
        mechanism: "File",
        detail: "0",
        verified: true,
        metadata: {},
        spooled_events: 0,
      },
      websocket_health: {
        name: "WS",
        status: "ACTIVE",
        mechanism: "ASGI",
        detail: "0",
        verified: true,
        metadata: {},
        active_clients: 0,
      },
    };

    render(<MitreMatrixDialog open capabilities={caps} onClose={vi.fn()} />);
    expect(document.body.textContent).toMatch(/YARA-X inactive \(heuristics only/);
    expect(document.body.textContent).not.toMatch(/10 active YARA-X rules/);
  });

  it("hides stale capability subtext and avoids ShieldCheck in OverviewSection when offline", () => {
    const caps = {
      os_platform: "windows",
      app_version: "0.2.0",
      python_version: "3.13",
      is_admin: true,
      policy_mode: "enforce",
      device_monitoring: {
        name: "DM",
        status: "ACTIVE",
        mechanism: "WMI",
        detail: "OK",
        verified: true,
        metadata: {},
      },
      storage_scanner: {
        name: "SS",
        status: "ACTIVE",
        mechanism: "YARA",
        detail: "OK",
        verified: true,
        metadata: {},
        yara_x_active: true,
        rule_count: 12,
        rule_set_version: "1.0",
        hash_ioc_count: 9,
      },
      hid_monitoring: {
        name: "HM",
        status: "ACTIVE",
        mechanism: "Hook",
        detail: "OK",
        verified: true,
        metadata: {},
        per_device_attribution: true,
        backend: "raw",
      },
      enforcement: {
        name: "EN",
        status: "ACTIVE",
        mechanism: "PnP",
        detail: "OK",
        verified: true,
        metadata: {},
        backend: "pnputil",
        can_block_ports: true,
      },
      quarantine: {
        name: "QV",
        status: "ACTIVE",
        mechanism: "FS",
        detail: "OK",
        verified: true,
        metadata: {},
      },
      antivirus_integration: {
        name: "AV",
        status: "ACTIVE",
        mechanism: "CLI",
        detail: "OK",
        verified: true,
        metadata: {},
        engine: "defender",
        probe_status: "ACTIVE",
        binary_path: null,
        integrated_in_scan_pipeline: true,
        os_realtime_block_detection: true,
      },
      database_health: {
        name: "DB",
        status: "ACTIVE",
        mechanism: "SQLite",
        detail: "OK",
        verified: true,
        metadata: {},
        schema_version: 5,
        integrity_ok: true,
      },
      event_queue_health: {
        name: "EQ",
        status: "ACTIVE",
        mechanism: "Spool",
        detail: "OK",
        verified: true,
        metadata: {},
        spooled_events: 0,
      },
      websocket_health: {
        name: "WS",
        status: "ACTIVE",
        mechanism: "WS",
        detail: "OK",
        verified: true,
        metadata: {},
        active_clients: 1,
      },
    } as SystemCapabilities;

    render(
      <OverviewSection
        apiOnline={false}
        summary={null}
        capabilities={caps}
        integrity={null}
        policyMode="enforce"
        onOpenCapabilitiesMatrix={vi.fn()}
        onOpenSettings={vi.fn()}
        onVerifyIntegrity={vi.fn()}
        onCreateBackup={vi.fn()}
        backupBusy={false}
      />,
    );
    expect(document.body.textContent).not.toMatch(/12 rules/);
    expect(document.body.textContent).toMatch(/Unavailable \(API offline\)/);
  });

  it("meets WCAG 2.5.3 Label-in-Name for verdict and policy menu triggers", () => {
    render(
      <>
        <WhitelistPolicyCard
          policyMode="enforce"
          whitelist={[]}
          onPolicyModeChange={vi.fn()}
          onOpenAddWhitelist={vi.fn()}
          onRevokeWhitelist={vi.fn()}
        />
        <InspectionSection
          activeTab="devices"
          onTabChange={vi.fn()}
          verdictFilter="all"
          onVerdictFilterChange={vi.fn()}
          searchTerm=""
          policyMode="enforce"
          devices={[]}
          events={[]}
          eventsTotalCount={0}
          eventsPage={0}
          eventsPageSize={50}
          eventTypeFilter=""
          onEventTypeFilterChange={vi.fn()}
          onEventsPageChange={vi.fn()}
          fileScans={[]}
          fileAnalyses={[]}
          scannerRules={null}
          quarantineRecords={[]}
          quarantineStatusFilter="all"
          onQuarantineStatusFilterChange={vi.fn()}
          auditLogs={[]}
          integrity={null}
          scanningStorage={false}
          refreshing={false}
          onScanStorage={vi.fn()}
          onRefreshAll={vi.fn()}
          onOpenClearLogDialog={vi.fn()}
          onInspectDevice={vi.fn()}
          onInspectFile={vi.fn()}
          onIsolateFile={vi.fn()}
          onConfirmQuarantineAction={vi.fn()}
          onVerifyIntegrity={vi.fn()}
          onCreateBackup={vi.fn()}
          onDownloadReport={vi.fn()}
        />
      </>,
    );

    const policyBtn = document.getElementById("policy-menu-wrap-btn") as HTMLButtonElement;
    expect(policyBtn.getAttribute("aria-label")).toBeNull();
    expect(policyBtn.textContent).toContain("Policy: Enforce");

    const verdictBtn = document.getElementById("audit-filter-menu-wrap-btn") as HTMLButtonElement;
    expect(verdictBtn.getAttribute("aria-label")).toBeNull();
    expect(verdictBtn.textContent).toContain("Verdict: All");
  });

  it("sets inert on #app-main-wrap when mobile drawer opens", async () => {
    const origWidth = window.innerWidth;
    Object.defineProperty(window, "innerWidth", { value: 640, configurable: true });
    try {
      render(<App />);
      const mainWrap = document.getElementById("app-main-wrap") as HTMLDivElement & {
        inert?: boolean;
      };
      expect(mainWrap.inert).toBe(false);
      fireEvent.click(document.getElementById("sidebar-toggle-btn") as HTMLButtonElement);
      await waitFor(() => expect(mainWrap.inert).toBe(true));
    } finally {
      Object.defineProperty(window, "innerWidth", { value: origWidth, configurable: true });
    }
  });

  it("drops stale background range analytics if operator switches range while poll is in flight", async () => {
    let resolveSlowPoll!: (val: {
      range: string;
      labels: string[];
      data: number[];
      total_events: number;
      suspicious_events: number;
    }) => void;
    const slowPollPromise = new Promise<{
      range: string;
      labels: string[];
      data: number[];
      total_events: number;
      suspicious_events: number;
    }>((resolve) => {
      resolveSlowPoll = resolve;
    });

    const analyticsMock = api.client.getActivityAnalytics as unknown as {
      mockImplementation: (
        fn: (range: string) => Promise<{
          range: string;
          labels: string[];
          data: number[];
          total_events: number;
          suspicious_events: number;
        }>,
      ) => void;
    };
    try {
      analyticsMock.mockImplementation((range: string) => {
        if (range === "1h") return slowPollPromise;
        return Promise.resolve({
          range: "24h",
          labels: ["00:00", "24:00"],
          data: [7, 9],
          total_events: 16,
          suspicious_events: 2,
        });
      });

      render(<App />);
      await waitFor(() => expect(api.client.getActivityAnalytics).toHaveBeenCalledWith("1h"));

      const btn24h = screen.getByRole("button", { name: "24h" });
      fireEvent.click(btn24h);
      await waitFor(() => {
        const el = document.getElementById("analytics-total-events");
        expect(el?.textContent?.trim()).toBe("16");
      });

      await act(async () => {
        resolveSlowPoll({
          range: "1h",
          labels: ["10:00"],
          data: [1],
          total_events: 999,
          suspicious_events: 0,
        });
        await Promise.resolve();
      });

      expect(document.getElementById("analytics-total-events")?.textContent?.trim()).toBe("16");
    } finally {
      analyticsMock.mockImplementation(() => Promise.reject(new Error("Network down")));
    }
  });
});
