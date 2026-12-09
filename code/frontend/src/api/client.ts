import type {
  ActivityAnalyticsResponse,
  ActivityTimeRange,
  AuditLogRecord,
  DatabaseBackupItem,
  DatabaseBackupResponse,
  DatabaseRestoreResponse,
  DeviceActionResponse,
  DeviceEvent,
  DeviceScanResponse,
  EventsIntegrityResponse,
  HealthResponse,
  PaginatedEventsResult,
  PolicyMode,
  PolicyStatusResponse,
  QuarantineCreateRequest,
  QuarantineRecord,
  RetentionPurgeResponse,
  ScannerRulesResponse,
  SessionBootstrapResponse,
  StorageResultsResponse,
  StorageScanResponse,
  SummaryResponse,
  SystemCapabilities,
  WhitelistEntry,
} from "../types/api";
import { validateBackupFilename } from "../utils/format";

export const API_BASE = "/api/v1";

/** Renew this long before the session cookie's `expires_at`. */
/** Renew at this fraction of the remaining session lifetime (an expired cookie cannot be renewed). */
export const SESSION_RENEW_FRACTION = 0.8;
const SESSION_RENEW_MIN_DELAY_MS = 1_000;
const MAX_TIMER_DELAY_MS = 2_147_000_000;

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly detail?: unknown;

  constructor(status: number, message: string, options?: { code?: string; detail?: unknown }) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = options?.code;
    this.detail = options?.detail;
  }
}

export function isConsoleHidConfirmationError(err: unknown): err is ApiError {
  return (
    err instanceof ApiError &&
    err.status === 409 &&
    err.code === "console_hid_confirmation_required"
  );
}

/**
 * Browser session lifecycle (contract C2).
 * - `pending`: not established yet (or the API is unreachable).
 * - `active`: cookie + CSRF token issued.
 * - `required`: the server refused to issue a session (401) — open from the launcher.
 * - `forbidden`: host/origin policy rejected this page (403/421/WS 1008).
 */
export type SessionStatus = "pending" | "active" | "required" | "forbidden";

type SessionListener = (status: SessionStatus) => void;

export async function readErrorInfo(
  response: Response,
): Promise<{ message: string; code?: string; detail?: unknown }> {
  try {
    const data = (await response.json()) as { detail?: unknown; message?: unknown };
    const detail = data.detail ?? data.message;
    if (typeof detail === "string" && detail.trim()) {
      return { message: detail };
    }
    if (Array.isArray(detail)) {
      const message = detail
        .map((item) =>
          typeof item === "object" && item !== null && "msg" in item
            ? String((item as { msg: unknown }).msg)
            : String(item),
        )
        .join("; ");
      return { message, detail };
    }
    if (detail && typeof detail === "object") {
      const obj = detail as { error_code?: unknown; message?: unknown; detail?: unknown };
      const code = typeof obj.error_code === "string" ? obj.error_code : undefined;
      const nested = obj.message ?? obj.detail;
      if (typeof nested === "string" && nested.trim()) {
        return { message: nested, code, detail };
      }
      if (code) {
        return { message: code, code, detail };
      }
    }
  } catch {
    // Fall back to HTTP status text
  }
  return {
    message: `HTTP ${response.status}${response.statusText ? `: ${response.statusText}` : ""}`,
  };
}

export async function readErrorMessage(response: Response): Promise<string> {
  const info = await readErrorInfo(response);
  return info.message;
}

function isAbortError(err: unknown): boolean {
  return (
    (err instanceof DOMException && err.name === "AbortError") ||
    (err instanceof Error && err.name === "AbortError")
  );
}

export { isAbortError };

/**
 * Reads `#launch=<ticket>` from the URL fragment and immediately strips it (keeping
 * any other fragment parameters) so the single-use ticket never lingers in history.
 */
export function takeLaunchTicketFromLocation(): string | null {
  if (typeof window === "undefined") return null;
  const hash = window.location.hash.replace(/^#/, "");
  if (!hash) return null;
  const params = new URLSearchParams(hash);
  const ticket = params.get("launch");
  if (ticket === null) return null;
  params.delete("launch");
  const rest = params.toString();
  const cleanUrl = `${window.location.pathname}${window.location.search}${rest ? `#${rest}` : ""}`;
  try {
    window.history.replaceState(window.history.state, document.title, cleanUrl);
  } catch {
    // History API unavailable (sandboxed frame): nothing else to clean.
  }
  return ticket.trim() || null;
}

export class ApiClient {
  private csrfToken: string | null = null;
  private expiresAt: number | null = null;
  private sessionPromise: Promise<SessionBootstrapResponse> | null = null;
  private bootstrapped = false;
  private sessionStatus: SessionStatus = "pending";
  private readonly listeners = new Set<SessionListener>();
  private renewTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly inflightGets = new Map<string, Promise<{ data: unknown; headers: Headers }>>();

  getSessionStatus(): SessionStatus {
    return this.sessionStatus;
  }

  getCsrfToken(): string | null {
    return this.csrfToken;
  }

  subscribeSession(listener: SessionListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** Marks the session as rejected by an out-of-band signal (e.g. WebSocket 1008/4401). */
  markSessionStatus(status: SessionStatus): void {
    if (status !== "active") {
      this.csrfToken = null;
      this.clearRenewal();
    }
    this.setSessionStatus(status);
  }

  private setSessionStatus(status: SessionStatus): void {
    if (this.sessionStatus === status) return;
    this.sessionStatus = status;
    for (const listener of this.listeners) {
      try {
        listener(status);
      } catch {
        // A faulty listener must not break the session state machine.
      }
    }
  }

  /**
   * Startup bootstrap: exchanges a `#launch=` ticket when present, otherwise renews
   * from an existing session cookie (`launch_ticket: null`).
   */
  bootstrapSession(): Promise<SessionBootstrapResponse> {
    if (this.sessionPromise) return this.sessionPromise;
    const ticket = this.bootstrapped ? null : takeLaunchTicketFromLocation();
    this.bootstrapped = true;
    return this.establishSession(ticket);
  }

  /** Cookie renewal. Single-flight: concurrent callers share one in-flight request. */
  refreshSession(): Promise<SessionBootstrapResponse> {
    if (this.sessionPromise) return this.sessionPromise;
    if (!this.bootstrapped) return this.bootstrapSession();
    return this.establishSession(null);
  }

  private postSession(launchTicket: string | null): Promise<Response> {
    return fetch(`${API_BASE}/auth/session`, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ launch_ticket: launchTicket }),
    });
  }

  private establishSession(launchTicket: string | null): Promise<SessionBootstrapResponse> {
    const run = (async () => {
      let response = await this.postSession(launchTicket);
      // A rejected (used/expired) ticket is a hard 401 even with a valid cookie, so
      // try exactly one cookie-only renewal before declaring the session required.
      if (response.status === 401 && launchTicket !== null) {
        response = await this.postSession(null);
      }
      if (!response.ok) {
        const detail = await readErrorMessage(response);
        this.csrfToken = null;
        this.clearRenewal();
        if (response.status === 401) {
          this.setSessionStatus("required");
        } else if (response.status === 403 || response.status === 421) {
          this.setSessionStatus("forbidden");
        }
        throw new ApiError(response.status, detail);
      }
      const data = (await response.json()) as SessionBootstrapResponse;
      this.csrfToken = data.csrf_token;
      this.expiresAt = typeof data.expires_at === "number" ? data.expires_at : null;
      this.setSessionStatus("active");
      this.scheduleRenewal();
      return data;
    })();

    this.sessionPromise = run;
    const clear = () => {
      if (this.sessionPromise === run) this.sessionPromise = null;
    };
    run.then(clear, clear);
    return run;
  }

  private clearRenewal(): void {
    if (this.renewTimer !== null) {
      clearTimeout(this.renewTimer);
      this.renewTimer = null;
    }
  }

  /** Proactively renew at ~80 % of the remaining lifetime before `expires_at` (epoch seconds). */
  private scheduleRenewal(): void {
    this.clearRenewal();
    if (this.expiresAt === null) return;
    const remaining = this.expiresAt * 1000 - Date.now();
    const delay = Math.min(
      MAX_TIMER_DELAY_MS,
      Math.max(SESSION_RENEW_MIN_DELAY_MS, Math.floor(remaining * SESSION_RENEW_FRACTION)),
    );
    this.renewTimer = setTimeout(() => {
      this.renewTimer = null;
      this.refreshSession().catch(() => {
        // Status listeners already reflect the failure (session-required state).
      });
    }, delay);
  }

  /** Stops timers; used by tests and on page teardown. */
  dispose(): void {
    this.clearRenewal();
    this.listeners.clear();
  }

  private async ensureSession(): Promise<void> {
    if (this.sessionPromise) {
      await this.sessionPromise;
      return;
    }
    // Once the server refused a session, ordinary requests fail fast instead of
    // re-POSTing /auth/session in a loop; only an explicit bootstrap may retry.
    if (this.sessionStatus === "required" || this.sessionStatus === "forbidden") {
      throw new ApiError(
        this.sessionStatus === "required" ? 401 : 403,
        this.sessionStatus === "required" ? "Session required" : "Access forbidden",
      );
    }
    if (this.csrfToken === null) {
      await this.bootstrapSession();
    }
  }

  /**
   * Sends a request with the session CSRF header. On 401 (or a CSRF rejection) it
   * performs one shared session refresh and retries the request exactly once.
   */
  private async fetchWithSession(url: string, init: RequestInit = {}): Promise<Response> {
    for (let attempt = 0; ; attempt += 1) {
      await this.ensureSession();
      const tokenAtSend = this.csrfToken;
      const headers = new Headers(init.headers);
      if (!headers.has("Accept")) {
        headers.set("Accept", "application/json");
      }
      if (init.body !== undefined && !headers.has("Content-Type")) {
        headers.set("Content-Type", "application/json");
      }
      if (tokenAtSend) {
        headers.set("X-CSRF-Token", tokenAtSend);
      }

      const response = await fetch(url, {
        ...init,
        credentials: "same-origin",
        cache: "no-store",
        headers,
      });

      let authFailure = response.status === 401;
      if (response.status === 403) {
        const probe = response.clone();
        const detail = await readErrorMessage(probe);
        authFailure = /csrf/i.test(detail);
      }
      if (!authFailure) return response;

      if (attempt > 0) {
        if (response.status === 401) this.markSessionStatus("required");
        return response;
      }
      // Another request may already have renewed the session while this one was in
      // flight; only refresh when our token is still the current one.
      if (this.csrfToken === tokenAtSend) {
        this.csrfToken = null;
        await this.refreshSession();
      }
    }
  }

  private async requestWithResponse<T>(
    endpoint: string,
    init: RequestInit = {},
  ): Promise<{ data: T; headers: Headers }> {
    const method = (init.method ?? "GET").toUpperCase();
    const dedupeKey =
      method === "GET" && init.body === undefined && !init.signal ? `GET ${endpoint}` : null;
    if (dedupeKey) {
      const existing = this.inflightGets.get(dedupeKey);
      if (existing) return existing as Promise<{ data: T; headers: Headers }>;
    }

    const run = (async () => {
      const response = await this.fetchWithSession(`${API_BASE}${endpoint}`, init);
      if (!response.ok) {
        const info = await readErrorInfo(response);
        throw new ApiError(response.status, info.message, {
          code: info.code,
          detail: info.detail,
        });
      }
      if (response.status === 204) {
        return { data: undefined as T, headers: response.headers };
      }
      const data = (await response.json()) as T;
      return { data, headers: response.headers };
    })();

    if (dedupeKey) {
      this.inflightGets.set(dedupeKey, run);
      const clear = () => {
        if (this.inflightGets.get(dedupeKey) === run) this.inflightGets.delete(dedupeKey);
      };
      run.then(clear, clear);
    }
    return run;
  }

  private async request<T>(endpoint: string, init: RequestInit = {}): Promise<T> {
    const result = await this.requestWithResponse<T>(endpoint, init);
    return result.data;
  }

  async logout(): Promise<{ status: string }> {
    try {
      const res = await this.request<{ status: string }>("/auth/logout", {
        method: "POST",
        body: JSON.stringify({}),
      });
      this.expiresAt = null;
      this.markSessionStatus("required");
      return res;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        this.expiresAt = null;
        this.markSessionStatus("required");
        return { status: "logged_out" };
      }
      throw err;
    }
  }

  getHealth(): Promise<HealthResponse> {
    return this.request<HealthResponse>("/health");
  }

  getSummary(): Promise<SummaryResponse> {
    return this.request<SummaryResponse>("/summary");
  }

  getCapabilities(): Promise<SystemCapabilities> {
    return this.request<SystemCapabilities>("/capabilities");
  }

  getActivityAnalytics(
    range: ActivityTimeRange,
    signal?: AbortSignal,
  ): Promise<ActivityAnalyticsResponse> {
    const params = new URLSearchParams({ range });
    return this.request<ActivityAnalyticsResponse>(`/analytics/activity?${params.toString()}`, {
      signal,
    });
  }

  async listEventsPaginated(params: {
    limit: number;
    offset: number;
    severity?: string;
    search?: string;
    eventType?: string;
    signal?: AbortSignal;
  }): Promise<PaginatedEventsResult> {
    const query = new URLSearchParams({
      limit: String(params.limit),
      offset: String(params.offset),
    });
    if (params.severity && params.severity !== "all") {
      query.set("severity", params.severity);
    }
    if (params.search?.trim()) {
      query.set("search", params.search.trim());
    }
    if (params.eventType?.trim()) {
      query.set("event_type", params.eventType.trim());
    }

    const { data, headers } = await this.requestWithResponse<DeviceEvent[]>(
      `/events?${query.toString()}`,
      { signal: params.signal },
    );
    const totalHeader = headers.get("X-Total-Count");
    const parsedTotal = totalHeader ? Number.parseInt(totalHeader, 10) : data.length;
    return {
      events: Array.isArray(data) ? data : [],
      totalCount: Number.isFinite(parsedTotal) ? parsedTotal : data.length,
    };
  }

  async getDeviceEvents(deviceId: string, limit = 50): Promise<DeviceEvent[]> {
    const query = new URLSearchParams({
      limit: String(Math.min(2000, Math.max(limit * 4, 200))),
      offset: "0",
      search: deviceId,
    });
    const list = await this.request<DeviceEvent[]>(`/events?${query.toString()}`);
    const targetLower = deviceId.toLowerCase();
    return list.filter((ev) => ev.device_id.toLowerCase() === targetLower).slice(0, limit);
  }

  clearEventsConfirmed(): Promise<{ deleted: number }> {
    return this.request<{ deleted: number }>("/events?confirm=true", {
      method: "DELETE",
    });
  }

  purgeRetention(days: number): Promise<RetentionPurgeResponse> {
    return this.request<RetentionPurgeResponse>("/system/retention/purge", {
      method: "POST",
      body: JSON.stringify({ days }),
    });
  }

  verifyEventsIntegrity(): Promise<EventsIntegrityResponse> {
    return this.request<EventsIntegrityResponse>("/events/integrity");
  }

  listAuditLog(limit = 100, offset = 0): Promise<AuditLogRecord[]> {
    const query = new URLSearchParams({
      limit: String(limit),
      offset: String(offset),
    });
    return this.request<AuditLogRecord[]>(`/audit?${query.toString()}`);
  }

  listDatabaseBackups(): Promise<DatabaseBackupItem[]> {
    return this.request<DatabaseBackupItem[]>("/database/backups");
  }

  createDatabaseBackup(filename?: string): Promise<DatabaseBackupResponse> {
    if (filename !== undefined && filename.length > 0) {
      const err = validateBackupFilename(filename);
      if (err) {
        return Promise.reject(new ApiError(400, err));
      }
    }
    const payload = filename?.trim() ? { filename: filename.trim() } : {};
    return this.request<DatabaseBackupResponse>("/database/backup", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  restoreDatabaseBackup(filename: string): Promise<DatabaseRestoreResponse> {
    const err = validateBackupFilename(filename);
    if (err) {
      return Promise.reject(new ApiError(400, err));
    }
    return this.request<DatabaseRestoreResponse>("/database/restore", {
      method: "POST",
      body: JSON.stringify({ filename }),
    });
  }

  listConnectedDevices(): Promise<DeviceEvent[]> {
    return this.request<DeviceEvent[]>("/devices/connected");
  }

  scanConnectedDevices(): Promise<DeviceScanResponse> {
    return this.request<DeviceScanResponse>("/devices/scan", {
      method: "POST",
      body: JSON.stringify({}),
    });
  }

  blockDevice(
    deviceId: string,
    reason: string,
    options?: { confirmConsoleHid?: boolean },
  ): Promise<DeviceActionResponse> {
    return this.request<DeviceActionResponse>("/devices/block", {
      method: "POST",
      body: JSON.stringify({
        device_id: deviceId,
        reason,
        ...(options?.confirmConsoleHid ? { confirm_console_hid: true } : {}),
      }),
    });
  }

  allowDevice(deviceId: string, reason: string): Promise<DeviceActionResponse> {
    return this.request<DeviceActionResponse>("/devices/allow", {
      method: "POST",
      body: JSON.stringify({ device_id: deviceId, reason }),
    });
  }

  getScannerRules(): Promise<ScannerRulesResponse> {
    return this.request<ScannerRulesResponse>("/scanner/rules");
  }

  scanUsbStorage(
    payload: { volume_path?: string; device_id?: string } = {},
  ): Promise<StorageScanResponse> {
    return this.request<StorageScanResponse>("/storage/scan", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  getStorageResults(
    params: {
      scanId?: string;
      deviceId?: string;
      minRiskScore?: number;
      scansLimit?: number;
      filesLimit?: number;
      offset?: number;
    } = {},
  ): Promise<StorageResultsResponse> {
    const query = new URLSearchParams();
    if (params.scanId) query.set("scan_id", params.scanId);
    if (params.deviceId) query.set("device_id", params.deviceId);
    if (params.minRiskScore !== undefined) {
      query.set("min_risk_score", String(params.minRiskScore));
    }
    query.set("scans_limit", String(params.scansLimit ?? 50));
    query.set("files_limit", String(params.filesLimit ?? 200));
    query.set("offset", String(params.offset ?? 0));
    return this.request<StorageResultsResponse>(`/storage/results?${query.toString()}`);
  }

  listQuarantine(status?: string, limit = 200): Promise<QuarantineRecord[]> {
    const query = new URLSearchParams({ limit: String(limit) });
    if (status && status !== "all") {
      query.set("status", status);
    }
    return this.request<QuarantineRecord[]>(`/quarantine?${query.toString()}`);
  }

  isolateToQuarantine(payload: QuarantineCreateRequest): Promise<QuarantineRecord> {
    return this.request<QuarantineRecord>("/quarantine", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  restoreQuarantine(recordId: string, targetDir?: string): Promise<QuarantineRecord> {
    const init: RequestInit = { method: "POST" };
    if (targetDir?.trim()) {
      init.body = JSON.stringify({ target_dir: targetDir.trim() });
    }
    return this.request<QuarantineRecord>(
      `/quarantine/${encodeURIComponent(recordId)}/restore`,
      init,
    );
  }

  deleteQuarantine(recordId: string): Promise<QuarantineRecord> {
    return this.request<QuarantineRecord>(`/quarantine/${encodeURIComponent(recordId)}`, {
      method: "DELETE",
    });
  }

  getPolicyStatus(): Promise<PolicyStatusResponse> {
    return this.request<PolicyStatusResponse>("/policy/status");
  }

  updatePolicyMode(mode: PolicyMode): Promise<{ mode: PolicyMode }> {
    return this.request<{ mode: PolicyMode }>("/policy/mode", {
      method: "POST",
      body: JSON.stringify({ mode }),
    });
  }

  listWhitelist(): Promise<WhitelistEntry[]> {
    return this.request<WhitelistEntry[]>("/policy/whitelist");
  }

  addWhitelistEntry(entry: WhitelistEntry): Promise<WhitelistEntry> {
    return this.request<WhitelistEntry>("/policy/whitelist", {
      method: "POST",
      body: JSON.stringify(entry),
    });
  }

  deleteWhitelistEntry(entryId: string): Promise<void> {
    return this.request<void>(`/policy/whitelist/${encodeURIComponent(entryId)}`, {
      method: "DELETE",
    });
  }

  async downloadReport(endpointOrUrl: string, fallbackFilename: string): Promise<string> {
    const url = endpointOrUrl.startsWith("/api/")
      ? endpointOrUrl
      : `${API_BASE}${endpointOrUrl.startsWith("/") ? endpointOrUrl : `/${endpointOrUrl}`}`;

    const response = await this.fetchWithSession(url, {
      method: "GET",
      headers: { Accept: "*/*" },
    });
    if (!response.ok) {
      const detail = await readErrorMessage(response);
      throw new ApiError(response.status, detail);
    }

    const disposition = response.headers.get("content-disposition") || "";
    const match = /filename="?([^";\r\n]+)"?/i.exec(disposition);
    const filename = (match?.[1]?.trim() || fallbackFilename).replace(/[/\\]/g, "_");

    const blob = await response.blob();
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = filename;
    link.style.display = "none";
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1500);
    return filename;
  }
}

export const apiClient = new ApiClient();

export const REPORT_DOWNLOAD_URLS = {
  csv: `${API_BASE}/reports/events.csv`,
  json: `${API_BASE}/reports/events.json`,
  pdf: `${API_BASE}/reports/incident/pdf`,
} as const;
