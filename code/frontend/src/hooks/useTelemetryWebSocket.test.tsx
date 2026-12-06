import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  MAX_RECONNECT_MS,
  computeReconnectDelay,
  useTelemetryWebSocket,
} from "./useTelemetryWebSocket";

class FakeSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  readyState = 0;
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  sent: string[] = [];
  constructor(readonly url: string) {}
  send(data: string) {
    this.sent.push(data);
  }
  close() {
    if (this.readyState === 3) return;
    this.readyState = 3;
  }
  // helpers
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  authenticate() {
    this.onmessage?.({ data: JSON.stringify({ type: "connected" }) });
  }
  serverClose(code: number) {
    this.readyState = 3;
    this.onclose?.({ code });
  }
}

let sockets: FakeSocket[] = [];
const createSocket = (url: string) => {
  const s = new FakeSocket(url);
  sockets.push(s);
  return s as unknown as WebSocket;
};
const last = () => sockets[sockets.length - 1] as FakeSocket;

describe("useTelemetryWebSocket", () => {
  beforeEach(() => {
    sockets = [];
    vi.useFakeTimers();
    vi.stubGlobal("WebSocket", FakeSocket);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  function setup(renewResult = true) {
    const renewSession = vi.fn(async () => renewResult);
    const onStopped = vi.fn();
    const onReconnected = vi.fn();
    const onFrame = vi.fn();
    const hook = renderHook(() =>
      useTelemetryWebSocket({
        enabled: true,
        onFrame,
        renewSession,
        onStopped,
        onReconnected,
        createSocket,
        random: () => 0.5,
      }),
    );
    return { hook, renewSession, onStopped, onReconnected, onFrame };
  }

  it("is connected only after the authenticated first frame, and never when closed", () => {
    const { hook } = setup();
    expect(hook.result.current.wsConnected).toBe(false);
    act(() => last().open());
    expect(hook.result.current.wsConnected).toBe(false);
    act(() => last().authenticate());
    expect(hook.result.current.wsConnected).toBe(true);
    act(() => last().serverClose(1006));
    expect(hook.result.current.wsConnected).toBe(false);
  });

  it("4401 renews the session once, then reconnects", async () => {
    const { hook, renewSession, onStopped } = setup(true);
    act(() => last().open());
    await act(async () => last().serverClose(4401));
    expect(renewSession).toHaveBeenCalledTimes(1);
    expect(sockets).toHaveLength(2); // reconnected immediately after renewal
    expect(onStopped).not.toHaveBeenCalled();
    expect(hook.result.current.wsState).not.toBe("stopped");
  });

  it("a second consecutive 4401 stops and surfaces session-required", async () => {
    const { hook, renewSession, onStopped } = setup(true);
    await act(async () => last().serverClose(4401));
    await act(async () => last().serverClose(4401));
    expect(renewSession).toHaveBeenCalledTimes(1);
    expect(onStopped).toHaveBeenCalledWith("session_required");
    expect(hook.result.current.wsState).toBe("stopped");
    await act(async () => {
      vi.advanceTimersByTime(MAX_RECONNECT_MS * 4);
    });
    expect(sockets).toHaveLength(2);
  });

  it("a mid-stream 4401 after a healthy period renews again", async () => {
    const { renewSession, onStopped } = setup(true);
    await act(async () => last().serverClose(4401));
    act(() => {
      last().open();
      last().authenticate();
    });
    await act(async () => last().serverClose(4401)); // session expired later
    expect(renewSession).toHaveBeenCalledTimes(2);
    expect(onStopped).not.toHaveBeenCalled();
  });

  it("4401 with a failed renewal stops", async () => {
    const { onStopped } = setup(false);
    await act(async () => last().serverClose(4401));
    expect(onStopped).toHaveBeenCalledWith("session_required");
  });

  it("1008 stops immediately as forbidden", async () => {
    const { onStopped, renewSession } = setup(true);
    await act(async () => last().serverClose(1008));
    expect(onStopped).toHaveBeenCalledWith("forbidden");
    expect(renewSession).not.toHaveBeenCalled();
    await act(async () => {
      vi.advanceTimersByTime(MAX_RECONNECT_MS * 2);
    });
    expect(sockets).toHaveLength(1);
  });

  it("other closes use capped exponential backoff and backfill on reconnect", async () => {
    const { onReconnected } = setup(true);
    act(() => {
      last().open();
      last().authenticate();
    });
    act(() => last().serverClose(1006));
    // random 0.5 => 75% of nominal 1000ms
    act(() => {
      vi.advanceTimersByTime(749);
    });
    expect(sockets).toHaveLength(1);
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(sockets).toHaveLength(2);
    act(() => last().serverClose(1006));
    act(() => {
      vi.advanceTimersByTime(1499);
    });
    expect(sockets).toHaveLength(2);
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(sockets).toHaveLength(3);
    act(() => {
      last().open();
      last().authenticate();
    });
    expect(onReconnected).toHaveBeenCalledTimes(1);
  });

  it("caps and jitters the reconnect delay", () => {
    expect(computeReconnectDelay(0, () => 0)).toBe(500);
    expect(computeReconnectDelay(0, () => 1)).toBe(1000);
    expect(computeReconnectDelay(20, () => 1)).toBe(MAX_RECONNECT_MS);
    expect(computeReconnectDelay(20, () => 0)).toBe(MAX_RECONNECT_MS / 2);
  });
});
