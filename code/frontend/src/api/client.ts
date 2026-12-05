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

const API_BASE = "/api/v1";

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

class ApiClient {
  private csrfToken: string | null = null;
  private bootstrapPromise: Promise<SessionBootstrapResponse> | null = null;

  async bootstrapSession(force = false): Promise<SessionBootstrapResponse> {
    if (!force && this.bootstrapPromise) {
      return this.bootstrapPromise;
    }

    const run = (async () => {
      const response = await fetch(`${API_BASE}/auth/session`, {
        method: "GET",
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
        },
        cache: "no-store",
      });
      if (!response.ok) {
        const detail = await this.readErrorMessage(response);
        throw new ApiError(response.status, detail);
      }
      const data = (await response.json()) as SessionBootstrapResponse;
      this.csrfToken = data.csrf_token;
      return data;
    })();

    this.bootstrapPromise = run;
    try {
      return await run;
    } finally {
      this.bootstrapPromise = null;
    }
  }

  private async ensureSession(): Promise<void> {
    if (this.csrfToken === null) {
      await this.bootstrapSession();
    }
  }

  private async readErrorMessage(response: Response): Promise<string> {
    try {
      const data = (await response.json()) as { detail?: unknown };
      if (typeof data.detail === "string" && data.detail.trim()) {
        return data.detail;
      }
      if (Array.isArray(data.detail)) {
        return data.detail
          .map((item) =>
            typeof item === "object" && item !== null && "msg" in item
              ? String((item as { msg: unknown }).msg)
              : String(item),
          )
          .join("; ");
      }
    } catch {
      // Fall back to HTTP status text
    }
    return `HTTP ${response.status}${response.statusText ? `: ${response.statusText}` : ""}`;
  }

  private async requestWithResponse<T>(
    endpoint: string,
    init: RequestInit = {},
    retriedAfterAuth = false,
  ): Promise<{ data: T; headers: Headers }> {
    await this.ensureSession();

    const headers = new Headers(init.headers);
    if (!headers.has("Accept")) {
      headers.set("Accept", "application/json");
    }
    if (init.body !== undefined && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
    if (this.csrfToken) {
      headers.set("X-CSRF-Token", this.csrfToken);
    }

    const response = await fetch(`${API_BASE}${endpoint}`, {
      ...init,
      credentials: "same-origin",
      cache: "no-store",
      headers,
    });

    if (response.status === 401 && !retriedAfterAuth) {
      await this.bootstrapSession(true);
      return this.requestWithResponse<T>(endpoint, init, true);
    }

    if (!response.ok) {
      const detail = await this.readErrorMessage(response);
      throw new ApiError(response.status, detail);
    }

    if (response.status === 204) {
      return { data: undefined as T, headers: response.headers };
    }

    const data = (await response.json()) as T;
    return { data, headers: response.headers };
  }

  private async request<T>(endpoint: string, init: RequestInit = {}): Promise<T> {
    const result = await this.requestWithResponse<T>(endpoint, init);
    return result.data;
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

  getActivityAnalytics(range: ActivityTimeRange): Promise<ActivityAnalyticsResponse> {
    const params = new URLSearchParams({ range });
    return this.request<ActivityAnalyticsResponse>(`/analytics/activity?${params.toString()}`);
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
    const payload = filename?.trim() ? { filename: filename.trim() } : {};
    return this.request<DatabaseBackupResponse>("/database/backup", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  }

  restoreDatabaseBackup(filename: string): Promise<DatabaseRestoreResponse> {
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

  blockDevice(deviceId: string, reason: string): Promise<DeviceActionResponse> {
    return this.request<DeviceActionResponse>("/devices/block", {
      method: "POST",
      body: JSON.stringify({ device_id: deviceId, reason }),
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

    const fetchWithAuth = async (retried = false): Promise<Response> => {
      await this.ensureSession();
      const headers = new Headers();
      if (this.csrfToken) {
        headers.set("X-CSRF-Token", this.csrfToken);
      }
      const response = await fetch(url, {
        method: "GET",
        credentials: "same-origin",
        cache: "no-store",
        headers,
      });
      if (response.status === 401 && !retried) {
        await this.bootstrapSession(true);
        return fetchWithAuth(true);
      }
      return response;
    };

    const response = await fetchWithAuth(false);
    if (!response.ok) {
      const detail = await this.readErrorMessage(response);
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
