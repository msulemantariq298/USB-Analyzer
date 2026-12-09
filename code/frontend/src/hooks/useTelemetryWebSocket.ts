import { useEffect, useRef, useState } from "react";
import type { WsTelemetryFrame } from "../types/api";

/** Close code the API uses when the session cookie/auth frame is invalid (contract C2). */
export const WS_CLOSE_AUTH_FAILED = 4401;
/** Close code the API uses when Origin/Host policy rejects the socket. */
export const WS_CLOSE_POLICY_VIOLATION = 1008;

export type TelemetrySocketState = "idle" | "connecting" | "open" | "reconnecting" | "stopped";
export type TelemetryStopReason = "session_required" | "forbidden";

interface UseTelemetryWebSocketOptions {
  enabled: boolean;
  onFrame: (frame: WsTelemetryFrame) => void;
  /** Renews the browser session (POST /auth/session); resolves true on success. */
  renewSession: () => Promise<boolean>;
  /** Returns the current CSRF token for the first-frame WebSocket auth handshake. */
  getCsrfToken?: () => string | null;
  /** Static CSRF token fallback when `getCsrfToken` is not provided. */
  csrfToken?: string | null;
  /** Called after every successful reconnect so missed events are backfilled. */
  onReconnected?: () => void;
  /** Called once when reconnecting stops for good. */
  onStopped?: (reason: TelemetryStopReason) => void;
  /** Injection points for tests. */
  createSocket?: (url: string) => WebSocket;
  random?: () => number;
}

export const INITIAL_RECONNECT_MS = 1000;
export const MAX_RECONNECT_MS = 30000;
const KEEPALIVE_INTERVAL_MS = 20000;

/** Exponential backoff with cap and "equal jitter" (50–100 % of the nominal delay). */
export function computeReconnectDelay(attempt: number, random: () => number = Math.random): number {
  const nominal = Math.min(MAX_RECONNECT_MS, INITIAL_RECONNECT_MS * 2 ** Math.max(0, attempt));
  return Math.round(nominal / 2 + (nominal / 2) * random());
}

export function useTelemetryWebSocket({
  enabled,
  onFrame,
  renewSession,
  getCsrfToken,
  csrfToken,
  onReconnected,
  onStopped,
  createSocket,
  random,
}: UseTelemetryWebSocketOptions): {
  wsConnected: boolean;
  wsState: TelemetrySocketState;
} {
  const [wsState, setWsState] = useState<TelemetrySocketState>("idle");
  const callbacks = useRef({
    onFrame,
    renewSession,
    getCsrfToken,
    csrfToken,
    onReconnected,
    onStopped,
    createSocket,
    random,
  });
  callbacks.current = {
    onFrame,
    renewSession,
    getCsrfToken,
    csrfToken,
    onReconnected,
    onStopped,
    createSocket,
    random,
  };

  useEffect(() => {
    if (!enabled) {
      setWsState("idle");
      return;
    }

    let disposed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    let attempt = 0;
    let renewedSinceLastAuth = false;
    let everAuthenticated = false;

    const clearTimers = () => {
      if (reconnectTimer !== null) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (pingTimer !== null) {
        clearInterval(pingTimer);
        pingTimer = null;
      }
    };

    const stop = (reason: TelemetryStopReason) => {
      clearTimers();
      setWsState("stopped");
      callbacks.current.onStopped?.(reason);
    };

    const scheduleReconnect = () => {
      if (disposed) return;
      clearTimers();
      const waitMs = computeReconnectDelay(attempt, callbacks.current.random ?? Math.random);
      attempt += 1;
      setWsState("reconnecting");
      reconnectTimer = setTimeout(connect, waitMs);
    };

    const connect = () => {
      if (disposed) return;
      reconnectTimer = null;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${window.location.host}/api/v1/ws/telemetry`;
      setWsState(everAuthenticated || attempt > 0 ? "reconnecting" : "connecting");

      let socket: WebSocket;
      try {
        socket = callbacks.current.createSocket
          ? callbacks.current.createSocket(wsUrl)
          : new WebSocket(wsUrl);
      } catch {
        scheduleReconnect();
        return;
      }
      ws = socket;
      let authenticated = false;

      socket.onopen = () => {
        if (disposed || ws !== socket) {
          socket.close();
          return;
        }
        // Browser cookie connections MUST send { type: "auth", csrf_token } as the first
        // frame before the server confirms readiness with { type: "connected" }.
        const token = callbacks.current.getCsrfToken?.() ?? callbacks.current.csrfToken ?? null;
        if (token) {
          socket.send(JSON.stringify({ type: "auth", csrf_token: token }));
        }
      };

      socket.onmessage = (event: MessageEvent) => {
        if (disposed || ws !== socket) return;
        if (event.data === "pong") return;
        let parsed: WsTelemetryFrame | null = null;
        try {
          parsed = JSON.parse(String(event.data)) as WsTelemetryFrame;
        } catch {
          return;
        }
        if (!parsed || typeof parsed.type !== "string") return;
        if (!authenticated) {
          if (parsed.type !== "connected") return;
          authenticated = true;
          renewedSinceLastAuth = false;
          attempt = 0;
          setWsState("open");
          if (pingTimer === null) {
            pingTimer = setInterval(() => {
              if (socket.readyState === WebSocket.OPEN) socket.send("ping");
            }, KEEPALIVE_INTERVAL_MS);
          }
          if (everAuthenticated) {
            callbacks.current.onReconnected?.();
          }
          everAuthenticated = true;
        }
        callbacks.current.onFrame(parsed);
      };

      socket.onclose = (event: CloseEvent) => {
        if (ws !== socket) return;
        ws = null;
        if (pingTimer !== null) {
          clearInterval(pingTimer);
          pingTimer = null;
        }
        if (disposed) return;
        if (event.code === WS_CLOSE_POLICY_VIOLATION) {
          stop("forbidden");
          return;
        }
        if (event.code === WS_CLOSE_AUTH_FAILED) {
          if (renewedSinceLastAuth) {
            stop("session_required");
            return;
          }
          renewedSinceLastAuth = true;
          setWsState("reconnecting");
          callbacks.current
            .renewSession()
            .then((ok) => {
              if (disposed) return;
              if (ok) {
                connect();
              } else {
                stop("session_required");
              }
            })
            .catch(() => {
              if (!disposed) stop("session_required");
            });
          return;
        }
        scheduleReconnect();
      };

      socket.onerror = () => {
        // onclose always follows; closing here just accelerates it.
        try {
          socket.close();
        } catch {
          // Already closing
        }
      };
    };

    connect();

    return () => {
      disposed = true;
      clearTimers();
      const current = ws;
      ws = null;
      if (
        current &&
        (current.readyState === WebSocket.OPEN || current.readyState === WebSocket.CONNECTING)
      ) {
        current.close();
      }
    };
  }, [enabled]);

  return { wsConnected: wsState === "open", wsState };
}
