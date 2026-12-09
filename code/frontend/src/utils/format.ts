import type {
  CapabilityState,
  DeviceEvent,
  FileAnalysisRecord,
  FileScanSummary,
  PolicyMode,
  QuarantineRecord,
  VerdictCategory,
} from "../types/api";

export function extractParam(str: string | undefined | null, prefix: string): string {
  if (!str) return "";
  const match = str.match(new RegExp(`${prefix}([0-9a-fA-F]+)`));
  return match?.[1] ?? "";
}

export function extractSerial(str: string | undefined | null): string {
  if (!str) return "";
  const parts = str.split("\\");
  return parts.length > 2 ? (parts[parts.length - 1] ?? "") : "";
}

export function formatHex(val: unknown): string {
  if (val === null || val === undefined) return "N/A";
  const text = String(val).trim();
  if (!text || text.toUpperCase() === "N/A") return "N/A";
  if (text.toLowerCase().startsWith("0x")) {
    return `0x${text.slice(2).toUpperCase()}`;
  }
  return `0x${text.toUpperCase()}`;
}

export function formatBytes(bytes: number | undefined | null): string {
  const val = Number(bytes ?? 0);
  if (!Number.isFinite(val) || val < 0) return "0 B";
  if (val < 1024) return `${val} B`;
  if (val < 1024 * 1024) return `${(val / 1024).toFixed(1)} KB`;
  if (val < 1024 * 1024 * 1024) return `${(val / (1024 * 1024)).toFixed(2)} MB`;
  return `${(val / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatTimestamp(isoStr: string | undefined | null): string {
  if (!isoStr) return "--:--:--";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

export function formatDateTime(isoStr: string | undefined | null): string {
  if (!isoStr) return "Not recorded";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export type DeviceIconKind = "hard-drive" | "usb" | "camera" | "bluetooth" | "keyboard" | "network";

export interface DeviceCategoryInfo {
  category: string;
  icon: DeviceIconKind;
  colorClass: "cat-blue" | "cat-purple" | "cat-cyan" | "cat-green";
}

export function resolveDeviceCategory(
  devName = "",
  devClass = "",
  devType = "",
): DeviceCategoryInfo {
  const text = `${devName} ${devClass} ${devType}`.toLowerCase();
  if (
    text.includes("card reader") ||
    text.includes("cardreader") ||
    text.includes("sd reader") ||
    text.includes("rtsuer")
  ) {
    return { category: "Card Reader", icon: "hard-drive", colorClass: "cat-blue" };
  }
  if (text.includes("usb hub") || text.includes("usbhub") || text.includes("generic hub")) {
    return { category: "USB Hub", icon: "usb", colorClass: "cat-cyan" };
  }
  if (text.includes("camera") || text.includes("video") || text.includes("webcam")) {
    return { category: "Webcam", icon: "camera", colorClass: "cat-purple" };
  }
  if (text.includes("bluetooth") || text.includes("bth") || text.includes("bt ")) {
    return { category: "Bluetooth Adapter", icon: "bluetooth", colorClass: "cat-blue" };
  }
  if (text.includes("keyboard") || text.includes("mouse") || text.includes("hid")) {
    return { category: "Keyboard & Mouse", icon: "keyboard", colorClass: "cat-cyan" };
  }
  if (
    text.includes("storage") ||
    text.includes("drive") ||
    text.includes("disk") ||
    text.includes("mass storage") ||
    text.includes("usbstor")
  ) {
    return { category: "USB Storage Drive", icon: "hard-drive", colorClass: "cat-blue" };
  }
  if (
    text.includes("network") ||
    text.includes("ethernet") ||
    text.includes("wlan") ||
    text.includes("wi-fi")
  ) {
    return { category: "Network Adapter", icon: "network", colorClass: "cat-green" };
  }
  return { category: devType || "USB Peripheral", icon: "usb", colorClass: "cat-blue" };
}

export function getVerdictCategory(
  sev: string | undefined,
  eventType: string | undefined,
  verdict = "",
  actionTaken = "",
): VerdictCategory {
  const upperVerdict = verdict.toUpperCase();
  if (
    eventType === "device.allowed" ||
    eventType === "policy.allowed" ||
    upperVerdict === "SAFE" ||
    actionTaken === "Allowed & Active"
  ) {
    return "safe";
  }
  if (
    eventType === "device.blocked" ||
    sev === "critical" ||
    upperVerdict === "BLOCKED" ||
    upperVerdict === "DANGER"
  ) {
    return "danger";
  }
  if (
    sev === "warning" ||
    eventType === "policy.violation" ||
    eventType === "device.suspicious" ||
    upperVerdict === "CONTAINED" ||
    upperVerdict === "WARNING"
  ) {
    return "warning";
  }
  return "safe";
}

export function classifyEventVerdict(ev: DeviceEvent): VerdictCategory {
  const det = ev.details ?? {};
  return getVerdictCategory(
    ev.severity,
    ev.event_type,
    typeof det.verdict === "string" ? det.verdict : "",
    typeof det.action_taken === "string"
      ? det.action_taken
      : typeof det.action === "string"
        ? det.action
        : "",
  );
}

export function formatEventReason(ev: DeviceEvent): string {
  const det = ev.details ?? {};
  if (ev.event_type === "scan.started") {
    return `Storage scan started for ${String(det.volume_path ?? "mounted volume")}`;
  }
  if (
    ev.event_type === "scan.completed" &&
    Array.isArray(det.flagged) &&
    det.flagged.length > 0 &&
    ev.severity === "warning"
  ) {
    return `${det.flagged.length} file(s) flagged via heuristic & YARA indicators (${String(det.volume_path ?? "volume")})`;
  }
  if (ev.event_type === "scan.failed") {
    return String(det.error ?? det.summary ?? "Storage scan failed");
  }
  if (ev.event_type === "device.connected" && ev.severity === "info" && !det.reason) {
    return NO_ANOMALY_REASON;
  }
  return String(det.reason ?? det.summary ?? det.threat_type ?? NO_ANOMALY_REASON);
}

/** No verification step proves a peripheral is "verified"; only that nothing was detected. */
export const NO_ANOMALY_REASON = "Standard peripheral — no anomalies detected";

/** Same text the legacy backend summary emits for devices with no findings. */
export function formatDeviceReason(reason: string): string {
  return reason === "Standard peripheral verified" ? NO_ANOMALY_REASON : reason;
}

export function prefersReducedMotion(): boolean {
  try {
    return window.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
  } catch {
    return false;
  }
}

export function getCapabilityPresentation(status: CapabilityState): {
  label: string;
  badgeClass: "badge-safe" | "badge-warning" | "badge-danger" | "badge-muted";
  isOperational: boolean;
} {
  switch (status) {
    case "ACTIVE":
      return { label: "Active", badgeClass: "badge-safe", isOperational: true };
    case "DEGRADED":
      return { label: "Degraded", badgeClass: "badge-warning", isOperational: false };
    case "INACTIVE":
      return { label: "Inactive", badgeClass: "badge-muted", isOperational: false };
    case "UNAVAILABLE":
      return { label: "Unavailable", badgeClass: "badge-muted", isOperational: false };
    case "UNSUPPORTED":
      return { label: "Unsupported", badgeClass: "badge-muted", isOperational: false };
    case "ERROR":
      return { label: "Error", badgeClass: "badge-danger", isOperational: false };
    default:
      return { label: String(status), badgeClass: "badge-muted", isOperational: false };
  }
}

export function normalizePolicyMode(mode: string | undefined | null): PolicyMode {
  const cleaned = String(mode ?? "enforce")
    .trim()
    .toLowerCase();
  if (cleaned === "balanced") return "balanced";
  if (cleaned === "audit_only") return "audit_only";
  return "enforce";
}

export function formatPolicyModeLabel(mode: PolicyMode): string {
  switch (mode) {
    case "balanced":
      return "Balanced";
    case "audit_only":
      return "Audit Only";
    case "enforce":
      return "Enforce";
  }
}

export function getFileSizeBytes(file: FileAnalysisRecord): number {
  if (typeof file.size_bytes === "number") return file.size_bytes;
  if (typeof file.size === "number") return file.size;
  return 0;
}

export function resolveFullSourcePath(
  file: FileAnalysisRecord,
  scans: FileScanSummary[],
): string | null {
  const directVol = file.volume_path?.trim();
  const scanVol =
    directVol || scans.find((s) => s.scan_id === file.scan_id)?.volume_path?.trim() || "";
  const relPath = (file.path || "").trim();
  if (!relPath) return null;

  // Already absolute Windows or POSIX path
  if (/^[a-zA-Z]:[\\/]/.test(relPath) || relPath.startsWith("/")) {
    return relPath;
  }
  if (!scanVol) return null;

  const sep = scanVol.includes("\\") ? "\\" : "/";
  const cleanVol = scanVol.replace(/[\\/]+$/, "");
  const normalizedRel = sep === "\\" ? relPath.replace(/\//g, "\\") : relPath;
  return `${cleanVol}${sep}${normalizedRel}`;
}

export function getFileVolumePath(file: FileAnalysisRecord, scans: FileScanSummary[]): string {
  if (file.volume_path?.trim()) return file.volume_path.trim();
  const matched = scans.find((s) => s.scan_id === file.scan_id);
  return matched?.volume_path?.trim() ?? "USB Volume";
}

export const EMPTY_FILE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === "string" && SHA256_HEX_RE.test(value.trim());
}

/**
 * Matches a scanned file analysis against active quarantine records safely:
 * non-hex placeholders like "(unreadable)" / "(locked...)" and empty-file SHA-256
 * hashes never trigger a false `alreadyQuarantined` match.
 */
export function isFileAlreadyQuarantined(
  file: FileAnalysisRecord,
  scans: FileScanSummary[],
  quarantineRecords: QuarantineRecord[],
): boolean {
  const fullPath = resolveFullSourcePath(file, scans);
  const fileSha = typeof file.sha256 === "string" ? file.sha256.trim().toLowerCase() : "";
  const validNonEmptySha = SHA256_HEX_RE.test(fileSha) && fileSha !== EMPTY_FILE_SHA256;

  return quarantineRecords.some((rec) => {
    if (rec.status !== "quarantined") return false;
    if (fullPath !== null && rec.original_path.toLowerCase() === fullPath.toLowerCase()) {
      return true;
    }
    if (!validNonEmptySha) return false;
    const recSha = typeof rec.sha256 === "string" ? rec.sha256.trim().toLowerCase() : "";
    return SHA256_HEX_RE.test(recSha) && recSha === fileSha;
  });
}

const WINDOWS_RESERVED_BACKUP_NAMES = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  ...Array.from({ length: 9 }, (_, i) => `COM${i + 1}`),
  ...Array.from({ length: 9 }, (_, i) => `LPT${i + 1}`),
]);

/**
 * Mirrors `_resolve_safe_backup_path` in `usb_analyzer/api/main.py`:
 * `.db` required, no path separators/colons/control chars/leading or trailing dots/spaces,
 * and no Windows DOS reserved base names.
 */
export function validateBackupFilename(rawFilename: string): string | null {
  if (!rawFilename) {
    return "Backup filename is required.";
  }
  if (
    rawFilename !== rawFilename.trim() ||
    rawFilename.endsWith(" ") ||
    rawFilename.endsWith(".") ||
    Array.from(rawFilename).some((ch) => ch.charCodeAt(0) < 32)
  ) {
    return "Invalid backup filename (no leading/trailing spaces, trailing dots, or control characters).";
  }
  if (
    rawFilename.includes(":") ||
    rawFilename.includes("/") ||
    rawFilename.includes("\\") ||
    rawFilename.includes("..") ||
    rawFilename.startsWith(".")
  ) {
    return "Invalid backup filename (no path separators, colons, '..', or leading dots).";
  }
  if (!rawFilename.toLowerCase().endsWith(".db")) {
    return "Backup filename must end with .db.";
  }
  const basePart = rawFilename.split(".", 1)[0]?.trim().toUpperCase() ?? "";
  if (!basePart || WINDOWS_RESERVED_BACKUP_NAMES.has(basePart)) {
    return "Invalid backup filename (reserved system device name or empty base name).";
  }
  return null;
}

class SoundEngine {
  private ctx: AudioContext | null = null;

  private ensureContext(): AudioContext | null {
    const AudioCtor =
      window.AudioContext ||
      (window as Window & { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
    if (!AudioCtor) return null;
    if (!this.ctx) {
      this.ctx = new AudioCtor();
    }
    if (this.ctx.state === "suspended") {
      void this.ctx.resume();
    }
    return this.ctx;
  }

  playTone(
    freq: number,
    type: OscillatorType,
    duration: number,
    gainLevel = 0.06,
    enabled = true,
  ): void {
    if (!enabled) return;
    try {
      const ctx = this.ensureContext();
      if (!ctx) return;
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freq, ctx.currentTime);
      gain.gain.setValueAtTime(gainLevel, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + duration);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + duration);
    } catch {
      // Browser autoplay policy blocked audio
    }
  }

  playSuccessChime(enabled = true): void {
    if (!enabled) return;
    this.playTone(523.25, "sine", 0.12, 0.05, true);
    window.setTimeout(() => this.playTone(659.25, "sine", 0.18, 0.05, true), 80);
  }

  playThreatAlert(enabled = true): void {
    if (!enabled) return;
    this.playTone(330, "sawtooth", 0.16, 0.07, true);
    window.setTimeout(() => this.playTone(220, "sawtooth", 0.24, 0.07, true), 110);
  }
}

export const soundEngine = new SoundEngine();
