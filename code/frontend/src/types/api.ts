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

// ---------------------------------------------------------------------------
// Shared contract enums — mirror of code/usb_analyzer/core/contracts.py (C1).
// Keep the string values identical; never invent parallel status names here.
// ---------------------------------------------------------------------------

export const ENFORCEMENT_STATUSES = [
  "detection_only",
  "block_pending",
  "blocked_active_port",
  "block_failed",
  "block_requires_elevation",
  "block_requires_reboot",
  "unavailable",
  "unverified",
  "unblocked_active_port",
  "unblock_failed",
] as const;

/** Truthful outcome of a block/unblock request (`details.enforcement_status`). */
export type EnforcementStatus = (typeof ENFORCEMENT_STATUSES)[number];

export const SCAN_CLASSIFICATIONS = [
  "clean",
  "suspicious",
  "confirmed_malicious",
  "untrusted",
  "unable_to_scan",
  "partially_scanned",
  "excluded",
  "error",
] as const;

/** Per-file and per-scan verdicts (C1/C4). */
export type ScanClassification = (typeof SCAN_CLASSIFICATIONS)[number];

/** Least to most severe, identical to SCAN_CLASSIFICATION_PRECEDENCE in contracts.py. */
export const SCAN_CLASSIFICATION_PRECEDENCE: readonly ScanClassification[] = [
  "clean",
  "excluded",
  "partially_scanned",
  "unable_to_scan",
  "error",
  "untrusted",
  "suspicious",
  "confirmed_malicious",
];

export const QUARANTINE_STATES = [
  "pending",
  "quarantined",
  "restoring",
  "restored",
  "deleted",
  "failed",
] as const;

export type QuarantineState = (typeof QUARANTINE_STATES)[number];

/** POST /auth/session response (C2). Older backends only return the first two keys. */
export interface SessionBootstrapResponse {
  csrf_token: string;
  auth_enabled: boolean;
  expires_at?: number | null;
  absolute_expires_at?: number | null;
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
  /** Contract C1 field; absent on older backends (derived conservatively from `action`). */
  enforcement_status?: EnforcementStatus | string | null;
  enforcement_message?: string | null;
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
  anchored_gaps?: number;
  errors?: Array<Record<string, unknown>>;
  first_broken_id?: string | null;
}

export interface RiskFactor {
  indicator?: string;
  category?: string;
  detail?: string;
  points?: number;
}

export interface MatchedPattern {
  identifier?: string;
  offset?: number;
  length?: number;
}

/** Signature match evidence (contract C4). Legacy rows may only carry namespace/tags/meta. */
export interface YaraMatchRecord {
  rule?: string;
  namespace?: string;
  tags?: string[];
  tactic?: string;
  severity?: string;
  description?: string;
  source?: string;
  matched_patterns?: Array<MatchedPattern | string>;
  confidence?: string;
  /** Legacy keys kept for older stored analyses. */
  meta?: Record<string, unknown>;
  strings?: string[];
}

export interface ScanCoverage {
  bytes_total?: number;
  bytes_scanned?: number;
  complete?: boolean;
  method?: string;
  gaps?: string[];
}

/** Per-scan completeness fields (contract C4); all optional for older stored scans. */
export interface ScanCompleteness {
  files_total_seen?: number;
  files_analysis_truncated?: boolean;
  analysis_limit?: number;
  partially_scanned_count?: number;
  unable_to_scan_count?: number;
  excluded_count?: number;
  scan_complete?: boolean;
  cancelled?: boolean;
  classification?: string | null;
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
  matches?: YaraMatchRecord[];
  coverage?: ScanCoverage | null;
  scan_notes?: string[];
  change_status?: string | null;
  scanned_at?: string;
}

export interface ScanErrorItem {
  path?: string;
  error?: string;
  threat?: string;
  message?: string;
}

export interface FileScanSummary extends ScanCompleteness {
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

export interface StorageScanResultItem extends ScanCompleteness {
  device_id: string;
  volume_path: string;
  scan_id?: string;
  files_scanned?: number;
  flagged_count?: number;
  max_risk_score?: number;
  errors?: ScanErrorItem[];
  file_analyses?: FileAnalysisRecord[];
}

export interface StorageScanResponse extends ScanCompleteness {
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

export type QuarantineStatus = QuarantineState;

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
  /** A2 additions (optional for older backends). */
  restore_target?: string | null;
  authorization?: string | Record<string, unknown> | null;
  source_removed?: boolean | null;
  last_error?: string | null;
  state_changed_at?: string | null;
  /** Present when the vault copy succeeded but the source could not be removed. */
  warning?: string | null;
}

export interface QuarantineCreateRequest {
  source_path: string;
  device_id: string;
  reason?: string;
  classification?: string;
  confidence?: string;
  evidence?: Array<Record<string, unknown>>;
  /** Lets the backend verify against the recorded analysis even when the device port is blocked. */
  scan_id?: string;
  file_analysis_id?: string;
}

export interface WhitelistEntry {
  id?: string;
  name: string;
  serial_number?: string | null;
  vendor_id?: string | null;
  product_id?: string | null;
  device_id?: string | null;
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

export interface QuarantineReconciliationReport {
  checked?: number;
  resolved?: Array<Record<string, unknown>>;
  missing_artifacts?: Array<Record<string, unknown>>;
  stale_vault_copies?: Array<Record<string, unknown>>;
  orphan_vault_files?: string[];
  errors?: Array<Record<string, unknown>>;
}

export interface DatabaseRestoreResponse {
  status: string;
  restored_from: string;
  schema_version: number;
  integrity: string;
  event_count: number;
  safety_backup?: string | null;
  source_schema_version?: number | null;
  migrated?: boolean | null;
  quarantine_reconciliation?: QuarantineReconciliationReport | null;
  chain_valid?: boolean;
  broken_event_ids?: string[];
  anchored_gaps?: number;
}

export interface RetentionPurgeResponse {
  status: string;
  deleted_events: number;
  retention_days: number;
}

export type ThemePreference = "system" | "light" | "dark";

/** Response of POST /devices/block and POST /devices/allow (contract C1, A5 final). */
export interface DeviceActionResponse {
  status: string;
  device_id: string;
  /** True only for `blocked_active_port`. */
  blocked?: boolean;
  /** True only for `unblocked_active_port`. */
  port_enabled?: boolean;
  summary: string;
  enforcement_status?: EnforcementStatus | string | null;
  enforcement_message?: string | null;
  /** Target is an enrolled console keyboard/mouse (operator block still proceeds, with a warning). */
  console_hid_protected?: boolean;
}

/** Policy-engine decision codes that can appear in event `action` / `action_taken`. */
export const CONSOLE_POLICY_ACTIONS = [
  "allow_console_baseline",
  "allow_console_model",
  "console_safeguard",
  "alert_only",
] as const;
export type ConsolePolicyAction = (typeof CONSOLE_POLICY_ACTIONS)[number];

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
  /** Device IDs the policy engine currently holds as blocked (shared persisted state). */
  blocked_devices?: string[];
  /** Number of enrolled (protected) console keyboard/mouse devices. */
  protected_console_devices?: number;
  /** Console HID self-protection: enrolled console input is never auto-blocked. */
  console_hid_self_protect?: boolean;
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
