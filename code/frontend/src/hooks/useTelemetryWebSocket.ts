import { useEffect, useRef, useState } from "react";
import type { WsTelemetryFrame } from "../types/api";

interface UseTelemetryWebSocketOptions {
  enabled: boolean;
  onFrame: (frame: WsTelemetryFrame) => void;
}

const INITIAL_RECONNECT_MS = 1000;
const MAX_RECONNECT_MS = 15000;
const KEEPALIVE_INTERVAL_MS = 20000;

export function useTelemetryWebSocket({ enabled, onFrame }: UseTelemetryWebSocketOptions): {
  wsConnected: boolean;
} {
  const [wsConnected, setWsConnected] = useState(false);
  const onFrameRef = useRef(onFrame);
  onFrameRef.current = onFrame;

  useEffect(() => {
    if (!enabled) return;

    let disposed = false;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let pingTimer: number | null = null;
    let reconnectDelay = INITIAL_RECONNECT_MS;

    const clearTimers = () => {
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (pingTimer !== null) {
        window.clearInterval(pingTimer);
        pingTimer = null;
      }
    };

    const scheduleReconnect = () => {
      if (disposed) return;
      clearTimers();
      const waitMs = reconnectDelay;
      reconnectDelay = Math.min(reconnectDelay * 2, MAX_RECONNECT_MS);
      reconnectTimer = window.setTimeout(connect, waitMs);
    };

    const connect = () => {
      if (disposed) return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${window.location.host}/api/v1/ws/telemetry`;

      try {
        ws = new WebSocket(wsUrl);
      } catch {
        setWsConnected(false);
        scheduleReconnect();
        return;
      }

      ws.onopen = () => {
        if (disposed) {
          ws?.close();
          return;
        }
        setWsConnected(true);
        reconnectDelay = INITIAL_RECONNECT_MS;
        pingTimer = window.setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send("ping");
          }
        }, KEEPALIVE_INTERVAL_MS);
      };

      ws.onmessage = (event) => {
        if (event.data === "pong") return;
        try {
          const parsed = JSON.parse(String(event.data)) as WsTelemetryFrame;
          if (parsed && typeof parsed.type === "string") {
            onFrameRef.current(parsed);
          }
        } catch {
          // Ignore malformed keepalive/text frames
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        scheduleReconnect();
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();

    return () => {
      disposed = true;
      setWsConnected(false);
      clearTimers();
      if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
        ws.close();
      }
    };
  }, [enabled]);

  return { wsConnected };
}
