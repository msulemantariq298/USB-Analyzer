export type PolicyMode = "enforce" | "balanced" | "audit_only";

export type EventSeverity = "info" | "warning" | "critical";

export type CapabilityState =
  | "ACTIVE"
  | "INACTIVE"
  | "DEGRADED"
  | "UNAVAILABLE"
  | "UNSUPPORTED"
  | "ERROR";

export type VerdictCategory = "safe" | "warning" | "danger";

export interface SessionBootstrapResponse {
  csrf_token: string;
  auth_enabled: boolean;
}

export interface HealthResponse {
  status: string;
  app_version: string;
  schema_version: number;
  database_ok: boolean;
  integrity: string;
}

export interface CapabilityItem {
  name: string;
  status: CapabilityState;
  mechanism: string;
  detail: string;
  verified: boolean;
  metadata: Record<string, unknown>;
}

export interface StorageScannerCapability extends CapabilityItem {
  yara_x_active: boolean;
  rule_count: number;
  rule_set_version: string;
  hash_ioc_count: number;
}

export interface HidMonitoringCapability extends CapabilityItem {
  per_device_attribution: boolean;
  backend: string;
}

export interface EnforcementCapability extends CapabilityItem {
  backend: string;
  can_block_ports: boolean;
}

export interface AntivirusCapability extends CapabilityItem {
  engine: string;
  probe_status: string;
  binary_path: string | null;
  integrated_in_scan_pipeline: boolean;
  os_realtime_block_detection: boolean;
}

export interface DatabaseHealthCapability extends CapabilityItem {
  schema_version: number;
  integrity_ok: boolean;
}

export interface EventQueueHealthCapability extends CapabilityItem {
  spooled_events: number;
}

export interface WebsocketHealthCapability extends CapabilityItem {
  active_clients: number;
}

export interface SystemCapabilities {
  os_platform: string;
  app_version: string;
  python_version: string;
  is_admin: boolean;
  policy_mode: string;
  device_monitoring: CapabilityItem;
  storage_scanner: StorageScannerCapability;
  hid_monitoring: HidMonitoringCapability;
  enforcement: EnforcementCapability;
  quarantine: CapabilityItem;
  antivirus_integration: AntivirusCapability;
  database_health: DatabaseHealthCapability;
  event_queue_health: EventQueueHealthCapability;
  websocket_health: WebsocketHealthCapability;
}

export interface SummaryDeviceItem {
  device_id: string;
  name: string;
  device_type: string;
  vendor_id: string;
  product_id: string;
  serial_number: string;
  verdict: "SAFE" | "CONTAINED" | "BLOCKED" | string;
  severity: EventSeverity | string;
  reason: string;
  action: string;
  is_disconnected: boolean;
  latest_time: string;
}

export interface SummaryResponse {
  total_events: number;
  connected_devices: number;
  critical_alerts: number;
  warning_alerts: number;
  blocked_devices: number;
  warning_devices: number;
  safe_devices: number;
  storage_scans: number;
  active_scans: number;
  flagged_files: number;
  quarantined_count: number;
  health_score_pct: number;
  policy_mode: PolicyMode | string;
  devices: SummaryDeviceItem[];
  recent_events_truncated: boolean;
  activity_labels: string[];
  activity_counts: number[];
  window_events: number;
  window_alerts: number;
}

export type ActivityTimeRange = "1h" | "24h" | "7d" | "30d";

export interface ActivityAnalyticsResponse {
  range: ActivityTimeRange;
  labels: string[];
  data: number[];
  total_events: number;
  suspicious_events: number;
}

export interface DeviceEvent {
  id: string;
  time: string;
  device_id: string;
  source: string;
  severity: EventSeverity;
  event_type: string;
  details: Record<string, unknown>;
}

export interface PaginatedEventsResult {
  events: DeviceEvent[];
  totalCount: number;
}

export interface EventsIntegrityResponse {
  valid: boolean;
  checked_count: number;
  broken_ids: string[];
  head_hash: string;
}

export interface RiskFactor {
  indicator?: string;
  category?: string;
  detail?: string;
  points?: number;
}

export interface YaraMatchRecord {
  rule?: string;
  namespace?: string;
  tags?: string[];
  meta?: Record<string, unknown>;
  strings?: string[];
}

export interface PeInfo {
  architecture?: string;
  sections?: number;
  compiled_at?: string;
}

export interface FileAnalysisMetadata {
  extension?: string;
  extension_mismatch?: boolean;
  magic_type?: string;
  hidden?: boolean;
  system?: boolean;
  readonly?: boolean;
  expected_compressed?: boolean;
  created_at?: string;
  modified_at?: string;
  pe_info?: PeInfo;
  [key: string]: unknown;
}

export interface FileAnalysisRecord {
  id?: string;
  scan_id?: string;
  device_id?: string;
  volume_path?: string;
  path: string;
  size?: number;
  size_bytes?: number;
  sha256?: string | null;
  md5?: string | null;
  file_type?: string | null;
  entropy?: number | null;
  risk_score: number;
  risk_level?: string | null;
  classification?: string | null;
  confidence?: string | null;
  flags?: string[];
  risk_factors?: RiskFactor[];
  metadata?: FileAnalysisMetadata;
  yara_matches?: YaraMatchRecord[];
  change_status?: string | null;
  scanned_at?: string;
}

export interface ScanErrorItem {
  path?: string;
  error?: string;
  threat?: string;
  message?: string;
}

export interface FileScanSummary {
  scan_id: string;
  event_id?: string | null;
  device_id: string;
  volume_path: string;
  started_at: string;
  completed_at: string;
  files_scanned: number;
  flagged_count: number;
  max_risk_score: number;
  volume_risk_level: string;
  rule_set_version?: string | null;
  errors: ScanErrorItem[];
}

export interface StorageResultsResponse {
  scans: FileScanSummary[];
  file_analyses: FileAnalysisRecord[];
}

export interface StorageScanResultItem {
  device_id: string;
  volume_path: string;
  scan_id?: string;
  files_scanned?: number;
  flagged_count?: number;
  max_risk_score?: number;
  errors?: ScanErrorItem[];
  file_analyses?: FileAnalysisRecord[];
}

export interface StorageScanResponse {
  status: string;
  volumes_scanned: number;
  files_scanned: number;
  new_files_count: number;
  flagged_count: number;
  max_risk_score: number;
  results: StorageScanResultItem[];
}

export interface ScannerRuleInfo {
  name?: string;
  namespace?: string;
  file?: string;
  description?: string;
  severity?: string;
  [key: string]: unknown;
}

export interface ScannerRulesResponse {
  engine_mode: string;
  yara_x_active: boolean;
  rule_set_version: string;
  rules_dir: string;
  hash_ioc_count: number;
  rules: ScannerRuleInfo[];
}

export type QuarantineStatus = "quarantined" | "restored" | "deleted";

export interface QuarantineRecord {
  id: string;
  original_path: string;
  original_filename: string;
  volume_path: string;
  device_id: string;
  quarantine_path: string;
  sha256: string;
  size_bytes: number;
  quarantined_at: string;
  threat_classification: string;
  confidence: string;
  evidence: Array<Record<string, unknown>>;
  reason: string;
  status: QuarantineStatus;
  restored_at: string | null;
  deleted_at: string | null;
}

export interface QuarantineCreateRequest {
  source_path: string;
  device_id: string;
  reason?: string;
  classification?: string;
  confidence?: string;
  evidence?: Array<Record<string, unknown>>;
}

export interface WhitelistEntry {
  id?: string;
  name: string;
  serial_number?: string | null;
  vendor_id?: string | null;
  product_id?: string | null;
  device_id?: string | null;
  device_class?: string | null;
  created_at?: string;
  notes?: string;
}

export interface AuditLogRecord {
  id: string;
  time: string;
  actor: string;
  action: string;
  target_type: string;
  target_id: string | null;
  status: string;
  details: Record<string, unknown>;
}

export interface DatabaseBackupResponse {
  status: string;
  backup_file: string;
  backup_path: string;
  schema_version: number;
  integrity: string;
  size_bytes: number;
}

export interface DatabaseBackupItem {
  filename: string;
  path: string;
  size_bytes: number;
  modified_at: string;
  schema_version: number;
  integrity: string;
}

export interface DatabaseRestoreResponse {
  status: string;
  restored_from: string;
  schema_version: number;
  integrity: string;
  event_count: number;
}

export interface RetentionPurgeResponse {
  status: string;
  deleted_events: number;
  retention_days: number;
}

export type ThemePreference = "system" | "light" | "dark";

export interface DeviceActionResponse {
  status: string;
  device_id: string;
  blocked?: boolean;
  port_enabled?: boolean;
  summary: string;
}

export interface DeviceScanResponse {
  status: string;
  connected_count?: number;
  added_count?: number;
  detail?: string;
  devices?: Array<{
    device_id: string;
    name: string;
    device_type: string;
    serial_number: string;
    volume_paths: string[];
  }>;
}

export interface PolicyStatusResponse {
  mode: PolicyMode;
  whitelist_count: number;
}

export interface WsNotificationPayload {
  title?: string;
  message?: string;
  severity?: string;
  device_id?: string;
}

export interface WsTelemetryFrame {
  type: string;
  payload?: unknown;
  message?: string;
  timestamp?: number;
}

export interface ToastItem {
  id: string;
  title: string;
  message: string;
  severity: "info" | "safe" | "warning" | "danger";
  deviceId?: string;
  durationMs: number;
}
