/**
 * Truthful presentation of contract C1 / C4 status values.
 *
 * Every security indicator in the console derives from these helpers so that a
 * badge can only say "BLOCKED" when the backend confirmed `blocked_active_port`,
 * and a scan can only say "CLEAN" when it was fully inspected.
 */
import {
  ENFORCEMENT_STATUSES,
  type EnforcementStatus,
  SCAN_CLASSIFICATIONS,
  SCAN_CLASSIFICATION_PRECEDENCE,
  type ScanClassification,
  type ScanCompleteness,
  type SummaryDeviceItem,
} from "../types/api";

export type StatusBadgeClass = "badge-safe" | "badge-warning" | "badge-danger" | "badge-muted";

export interface EnforcementPresentation {
  status: EnforcementStatus;
  /** Short upper-case badge text. */
  badge: string;
  /** Human readable label for action cells, toasts and dialogs. */
  label: string;
  badgeClass: StatusBadgeClass;
  /** True only when the OS confirmed the device port is disabled. */
  confirmedBlocked: boolean;
}

const ENFORCEMENT_PRESENTATION: Record<EnforcementStatus, Omit<EnforcementPresentation, "status">> =
  {
    blocked_active_port: {
      badge: "BLOCKED",
      label: "Blocked — port disabled (confirmed)",
      badgeClass: "badge-danger",
      confirmedBlocked: true,
    },
    detection_only: {
      badge: "DETECTED",
      label: "Detection only — port not disabled",
      badgeClass: "badge-warning",
      confirmedBlocked: false,
    },
    block_pending: {
      badge: "BLOCK PENDING",
      label: "Block requested — result pending",
      badgeClass: "badge-warning",
      confirmedBlocked: false,
    },
    block_failed: {
      badge: "BLOCK FAILED",
      label: "Block failed — port still active",
      badgeClass: "badge-danger",
      confirmedBlocked: false,
    },
    block_requires_elevation: {
      badge: "NEEDS ELEVATION",
      label: "Not blocked — Administrator/root elevation required",
      badgeClass: "badge-warning",
      confirmedBlocked: false,
    },
    block_requires_reboot: {
      badge: "NEEDS REBOOT",
      label: "Block accepted — restart required to take effect",
      badgeClass: "badge-warning",
      confirmedBlocked: false,
    },
    unavailable: {
      badge: "UNAVAILABLE",
      label: "Enforcement unavailable for this device",
      badgeClass: "badge-muted",
      confirmedBlocked: false,
    },
    unverified: {
      badge: "UNVERIFIED",
      label: "Block not verified — port state unconfirmed",
      badgeClass: "badge-warning",
      confirmedBlocked: false,
    },
    unblocked_active_port: {
      badge: "UNBLOCKED",
      label: "Unblocked — port re-enabled (confirmed)",
      badgeClass: "badge-safe",
      confirmedBlocked: false,
    },
    unblock_failed: {
      badge: "UNBLOCK FAILED",
      label: "Unblock failed — port may still be disabled",
      badgeClass: "badge-danger",
      confirmedBlocked: false,
    },
  };

export function normalizeEnforcementStatus(value: unknown): EnforcementStatus | null {
  const raw = String(value ?? "")
    .trim()
    .toLowerCase();
  return (ENFORCEMENT_STATUSES as readonly string[]).includes(raw)
    ? (raw as EnforcementStatus)
    : null;
}

export function enforcementPresentation(status: EnforcementStatus): EnforcementPresentation {
  return { status, ...ENFORCEMENT_PRESENTATION[status] };
}

const ELEVATION_MARKERS = [
  "access is denied",
  "access denied",
  "administrator",
  "admin required",
  "elevat",
  "permission denied",
  "privilege",
];
const REBOOT_MARKERS = ["reboot", "restart required", "3010"];
const DETECTION_ONLY_MARKERS = [
  "audit",
  "logged",
  "log only",
  "not disabled",
  "detection only",
  "ports preserved",
  "quarantine recommended",
  "threat detected",
  "held for review",
];
/** Action texts the legacy backend wrote only after a successful OS disable call. */
const CONFIRMED_LEGACY_ACTIONS = ["hardware blocked (port disabled)", "hardware port isolated & blocked"];

/**
 * Classify a legacy free-text action / blocked flag conservatively.
 * Mirrors `enforcement_result_from_legacy` in contracts.py, but never upgrades an
 * ambiguous record to `blocked_active_port`.
 */
export function enforcementFromLegacy(
  actionText: string,
  blocked: boolean | null | undefined,
  { unblock = false }: { unblock?: boolean } = {},
): EnforcementStatus {
  const text = actionText.trim().toLowerCase();
  if (blocked === false) {
    if (DETECTION_ONLY_MARKERS.some((m) => text.includes(m))) return "detection_only";
    if (ELEVATION_MARKERS.some((m) => text.includes(m))) {
      return unblock ? "unblock_failed" : "block_requires_elevation";
    }
    if (text.includes("invalid") || text.includes("not enforceable") || text.includes("unsupported")) {
      return "unavailable";
    }
    return unblock ? "unblock_failed" : "block_failed";
  }
  if (blocked === true) {
    if (text.includes("dry-run") || text.includes("dry run")) return "unverified";
    if (!unblock && REBOOT_MARKERS.some((m) => text.includes(m))) return "block_requires_reboot";
    return unblock ? "unblocked_active_port" : "blocked_active_port";
  }
  // No boolean evidence at all: only explicit success strings count as confirmed.
  if (text.includes("fail") || ELEVATION_MARKERS.some((m) => text.includes(m))) {
    return ELEVATION_MARKERS.some((m) => text.includes(m)) && !unblock
      ? "block_requires_elevation"
      : unblock
        ? "unblock_failed"
        : "block_failed";
  }
  if (DETECTION_ONLY_MARKERS.some((m) => text.includes(m))) return "detection_only";
  if (!unblock && CONFIRMED_LEGACY_ACTIONS.some((m) => text === m)) return "blocked_active_port";
  return "unverified";
}

const BLOCK_EVENT_TYPES = new Set([
  "device.blocked",
  "device.block_failed",
  "device.unblocked",
  "device.spoofed_identity",
  "device.attack_hardware",
  "hid.injection_detected",
]);

/**
 * Enforcement status of a single telemetry event, or `null` when the event is not
 * about containment at all (connects, scans without a block attempt, ...).
 */
export function resolveEventEnforcement(
  eventType: string,
  details: Record<string, unknown> | null | undefined,
): EnforcementStatus | null {
  const det = details ?? {};
  const explicit = normalizeEnforcementStatus(det.enforcement_status);
  if (explicit) return explicit;

  const action = String(det.action_taken ?? det.action ?? "");
  const blocked = typeof det.blocked === "boolean" ? det.blocked : null;
  const isUnblock = eventType === "device.allowed" || eventType === "device.unblocked";
  if (isUnblock) {
    if (typeof det.port_enabled === "boolean") {
      return det.port_enabled ? "unblocked_active_port" : "unblock_failed";
    }
    return null;
  }
  if (blocked !== null || BLOCK_EVENT_TYPES.has(eventType)) {
    return enforcementFromLegacy(action, blocked);
  }
  return null;
}

/**
 * Enforcement status of an aggregated `/summary` device row. Older backends do not
 * send `enforcement_status`; their summary falls back to the text "Isolated &
 * Disabled" even when no block was ever confirmed, so that text is "unverified".
 */
export function resolveDeviceEnforcement(
  device: Pick<SummaryDeviceItem, "verdict" | "action"> & {
    enforcement_status?: unknown;
  },
): EnforcementStatus | null {
  const explicit = normalizeEnforcementStatus(device.enforcement_status);
  if (explicit) return explicit;
  if (String(device.verdict).toUpperCase() !== "BLOCKED") return null;
  return enforcementFromLegacy(String(device.action ?? ""), null);
}

export function isConfirmedBlocked(status: EnforcementStatus | null): boolean {
  return status === "blocked_active_port";
}

// ---------------------------------------------------------------------------
// Scan classification (C1 / C4)
// ---------------------------------------------------------------------------

const LEGACY_SCAN_CLASSIFICATIONS: Record<string, ScanClassification> = {
  malicious: "confirmed_malicious",
  malicious_indicator_confirmed: "confirmed_malicious",
  infected: "confirmed_malicious",
  unscannable: "unable_to_scan",
  partial: "partially_scanned",
  // Legacy analyzer verdicts written by USB Analyzer <= 0.2.0
  high_suspicious: "suspicious",
  medium_suspicious: "suspicious",
  low_suspicious: "suspicious",
  informational: "clean",
  benign: "clean",
};

/** Same semantics as `normalize_scan_classification`: unknown values are `error`, never `clean`. */
export function normalizeScanClassification(value: unknown): ScanClassification {
  const raw = String(value ?? "")
    .trim()
    .toLowerCase();
  if ((SCAN_CLASSIFICATIONS as readonly string[]).includes(raw)) return raw as ScanClassification;
  return LEGACY_SCAN_CLASSIFICATIONS[raw] ?? "error";
}

export function worstScanClassification(values: unknown[]): ScanClassification {
  if (values.length === 0) return "clean";
  return values
    .map(normalizeScanClassification)
    .reduce((worst, next) =>
      SCAN_CLASSIFICATION_PRECEDENCE.indexOf(next) > SCAN_CLASSIFICATION_PRECEDENCE.indexOf(worst)
        ? next
        : worst,
    );
}

export interface ScanClassificationPresentation {
  classification: ScanClassification;
  badge: string;
  label: string;
  badgeClass: StatusBadgeClass;
  /** Coverage was incomplete — never present such a result as clean. */
  incomplete: boolean;
  tone: "safe" | "warning" | "danger" | "muted";
}

const SCAN_PRESENTATION: Record<ScanClassification, Omit<ScanClassificationPresentation, "classification">> =
  {
    clean: {
      badge: "CLEAN",
      label: "Clean — fully inspected, no indicators",
      badgeClass: "badge-safe",
      incomplete: false,
      tone: "safe",
    },
    suspicious: {
      badge: "SUSPICIOUS",
      label: "Suspicious — heuristic indicators",
      badgeClass: "badge-warning",
      incomplete: false,
      tone: "warning",
    },
    confirmed_malicious: {
      badge: "MALICIOUS",
      label: "Malicious indicator confirmed",
      badgeClass: "badge-danger",
      incomplete: false,
      tone: "danger",
    },
    untrusted: {
      badge: "UNTRUSTED",
      label: "Untrusted — unsigned or invalid signature",
      badgeClass: "badge-warning",
      incomplete: false,
      tone: "warning",
    },
    unable_to_scan: {
      badge: "NOT SCANNED",
      label: "Unable to scan — content not inspected",
      badgeClass: "badge-warning",
      incomplete: true,
      tone: "warning",
    },
    partially_scanned: {
      badge: "PARTIAL",
      label: "Partially scanned — coverage incomplete",
      badgeClass: "badge-warning",
      incomplete: true,
      tone: "warning",
    },
    excluded: {
      badge: "EXCLUDED",
      label: "Excluded by scan policy — not inspected",
      badgeClass: "badge-muted",
      incomplete: true,
      tone: "muted",
    },
    error: {
      badge: "SCAN ERROR",
      label: "Analyzer error — result unknown",
      badgeClass: "badge-warning",
      incomplete: true,
      tone: "warning",
    },
  };

export function scanClassificationPresentation(value: unknown): ScanClassificationPresentation {
  const classification = normalizeScanClassification(value);
  return { classification, ...SCAN_PRESENTATION[classification] };
}

/**
 * Classification for a file analysis row. Rows written before contract C4 may lack
 * `classification`; their risk score is the only evidence. A low score from a scan
 * whose coverage is explicitly incomplete is reported as partial, never clean.
 */
export function resolveFileClassification(file: {
  classification?: string | null;
  risk_score?: number | null;
  coverage?: { complete?: boolean } | null;
}): ScanClassification {
  if (file.classification) {
    const normalized = normalizeScanClassification(file.classification);
    if (normalized === "clean" && file.coverage && file.coverage.complete === false) {
      return "partially_scanned";
    }
    return normalized;
  }
  const score = Number(file.risk_score ?? 0);
  if (file.coverage && file.coverage.complete === false) return "partially_scanned";
  if (score >= 80) return "confirmed_malicious";
  if (score >= 20) return "suspicious";
  return "clean";
}

export interface ScanGapSummary {
  incomplete: boolean;
  truncated: boolean;
  cancelled: boolean;
  partiallyScanned: number;
  unableToScan: number;
  excluded: number;
  messages: string[];
}

/** Aggregate scan-gap warnings (C4) across one or more scans; tolerant of legacy rows. */
export function summarizeScanGaps(scans: ScanCompleteness[]): ScanGapSummary {
  let truncated = false;
  let cancelled = false;
  let notComplete = false;
  let partiallyScanned = 0;
  let unableToScan = 0;
  let excluded = 0;
  let limit: number | null = null;
  for (const scan of scans) {
    if (scan.files_analysis_truncated) {
      truncated = true;
      if (typeof scan.analysis_limit === "number") limit = scan.analysis_limit;
    }
    if (scan.cancelled) cancelled = true;
    if (scan.scan_complete === false) notComplete = true;
    partiallyScanned += Number(scan.partially_scanned_count ?? 0) || 0;
    unableToScan += Number(scan.unable_to_scan_count ?? 0) || 0;
    excluded += Number(scan.excluded_count ?? 0) || 0;
  }
  const messages: string[] = [];
  if (cancelled) messages.push("A scan was cancelled before completion.");
  if (truncated) {
    messages.push(
      `File analysis was truncated${limit !== null ? ` at the ${limit}-file limit` : ""}; remaining files were not analyzed.`,
    );
  }
  if (partiallyScanned > 0) messages.push(`${partiallyScanned} file(s) only partially scanned.`);
  if (unableToScan > 0) messages.push(`${unableToScan} file(s) could not be scanned.`);
  if (excluded > 0) messages.push(`${excluded} file(s) excluded by scan policy.`);
  if (notComplete && messages.length === 0) messages.push("Scan coverage was incomplete.");
  return {
    incomplete: messages.length > 0,
    truncated,
    cancelled,
    partiallyScanned,
    unableToScan,
    excluded,
    messages,
  };
}
