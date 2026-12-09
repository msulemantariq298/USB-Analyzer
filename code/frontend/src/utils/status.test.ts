import { describe, expect, it } from "vitest";
import { ENFORCEMENT_STATUSES, SCAN_CLASSIFICATIONS } from "../types/api";
import { EMPTY_FILE_SHA256, isFileAlreadyQuarantined, isValidSha256Hex } from "./format";
import {
  CONSOLE_HID_BLOCK_WARNING,
  consolePolicyActionLabel,
  describeConsoleProtection,
  deviceActionOutcome,
  enforcementFromLegacy,
  enforcementPresentation,
  eventActionText,
  normalizeScanClassification,
  resolveDeviceEnforcement,
  resolveEventEnforcement,
  resolveFileClassification,
  scanClassificationPresentation,
  summarizeScanGaps,
  worstScanClassification,
} from "./status";

describe("enforcement status presentation (C1)", () => {
  const expected: Record<string, { badge: string; confirmed: boolean }> = {
    blocked_active_port: { badge: "BLOCKED", confirmed: true },
    detection_only: { badge: "DETECTED", confirmed: false },
    block_pending: { badge: "BLOCK PENDING", confirmed: false },
    block_failed: { badge: "BLOCK FAILED", confirmed: false },
    block_requires_elevation: { badge: "NEEDS ELEVATION", confirmed: false },
    block_requires_reboot: { badge: "NEEDS REBOOT", confirmed: false },
    unavailable: { badge: "UNAVAILABLE", confirmed: false },
    unverified: { badge: "UNVERIFIED", confirmed: false },
    unblocked_active_port: { badge: "UNBLOCKED", confirmed: false },
    unblock_failed: { badge: "UNBLOCK FAILED", confirmed: false },
  };

  it.each(ENFORCEMENT_STATUSES)("maps %s to a truthful label", (status) => {
    const pres = enforcementPresentation(status);
    expect(pres.badge).toBe(expected[status]?.badge);
    expect(pres.confirmedBlocked).toBe(expected[status]?.confirmed);
    expect(pres.label.length).toBeGreaterThan(5);
  });

  it("only blocked_active_port is ever presented as BLOCKED", () => {
    const blocked = ENFORCEMENT_STATUSES.filter(
      (s) => enforcementPresentation(s).badge === "BLOCKED",
    );
    expect(blocked).toEqual(["blocked_active_port"]);
  });

  it("prefers details.enforcement_status over legacy fields", () => {
    expect(
      resolveEventEnforcement("device.blocked", {
        enforcement_status: "block_requires_elevation",
        blocked: true,
        action_taken: "Isolated & Disabled",
      }),
    ).toBe("block_requires_elevation");
  });

  it("legacy blocked:false is never BLOCKED", () => {
    expect(
      resolveEventEnforcement("device.blocked", {
        blocked: false,
        action_taken: "Block Failed (Administrator Privileges Required)",
      }),
    ).toBe("block_requires_elevation");
    expect(
      resolveEventEnforcement("device.blocked", {
        blocked: false,
        action_taken: "Logged (Audit Mode — Port Not Disabled)",
      }),
    ).toBe("detection_only");
    expect(resolveEventEnforcement("device.blocked", { blocked: false })).toBe("block_failed");
  });

  it("legacy blocked:true maps to confirmed, except dry-run and reboot texts", () => {
    expect(resolveEventEnforcement("device.blocked", { blocked: true })).toBe(
      "blocked_active_port",
    );
    expect(
      resolveEventEnforcement("device.blocked", { blocked: true, action_taken: "dry-run only" }),
    ).toBe("unverified");
    expect(
      resolveEventEnforcement("device.blocked", {
        blocked: true,
        action_taken: "restart required",
      }),
    ).toBe("block_requires_reboot");
  });

  it("legacy block events without a blocked flag are unverified (no 'Isolated & Disabled' fallback)", () => {
    expect(resolveEventEnforcement("device.blocked", {})).toBe("unverified");
    expect(enforcementFromLegacy("Isolated & Disabled", null)).toBe("unverified");
    expect(enforcementFromLegacy("Hardware Blocked (Port Disabled)", null)).toBe(
      "blocked_active_port",
    );
  });

  it("non-containment events have no enforcement status", () => {
    expect(resolveEventEnforcement("device.connected", { action_taken: "Connected" })).toBeNull();
  });

  it("maps allow events through port_enabled", () => {
    expect(resolveEventEnforcement("device.allowed", { port_enabled: true })).toBe(
      "unblocked_active_port",
    );
    expect(resolveEventEnforcement("device.allowed", { port_enabled: false })).toBe(
      "unblock_failed",
    );
  });

  it("summary devices: verdict BLOCKED is not a confirmed block without evidence", () => {
    expect(resolveDeviceEnforcement({ verdict: "BLOCKED", action: "Isolated & Disabled" })).toBe(
      "unverified",
    );
    expect(
      resolveDeviceEnforcement({
        verdict: "BLOCKED",
        action: "Isolated & Disabled",
        enforcement_status: "blocked_active_port",
      }),
    ).toBe("blocked_active_port");
    expect(
      resolveDeviceEnforcement({
        verdict: "BLOCKED",
        action: "Threat Detected — Quarantine Recommended (Risk 90/100)",
      }),
    ).toBe("detection_only");
    expect(
      resolveDeviceEnforcement({
        verdict: "BLOCKED",
        action: "Block accepted",
        enforcement_status: "block_requires_reboot",
      }),
    ).toBe("block_requires_reboot");
    expect(
      resolveDeviceEnforcement({
        verdict: "CONTAINED",
        action: "Unavailable",
        enforcement_status: "unavailable",
      }),
    ).toBe("unavailable");
    expect(
      resolveDeviceEnforcement({
        verdict: "BLOCKED",
        action: "Pending restart required",
      }),
    ).toBe("block_requires_reboot");
    expect(
      resolveDeviceEnforcement({
        verdict: "BLOCKED",
        action: "Port control unavailable",
      }),
    ).toBe("unavailable");
    expect(resolveDeviceEnforcement({ verdict: "SAFE", action: "Allowed & Active" })).toBeNull();
  });
});

describe("alreadyQuarantined safe SHA-256 matching", () => {
  const validSha = "a".repeat(64);
  const baseQuarantine = [
    {
      id: "q1",
      original_path: "E:\\bad.exe",
      original_filename: "bad.exe",
      volume_path: "E:\\",
      device_id: "USB\\1",
      quarantine_path: "vault/q1.quar",
      sha256: validSha,
      size_bytes: 1024,
      quarantined_at: "2026-01-01T00:00:00Z",
      threat_classification: "confirmed_malicious",
      confidence: "high",
      evidence: [],
      reason: "test",
      status: "quarantined" as const,
      restored_at: null,
      deleted_at: null,
    },
    {
      id: "q2",
      original_path: "E:\\empty.txt",
      original_filename: "empty.txt",
      volume_path: "E:\\",
      device_id: "USB\\1",
      quarantine_path: "vault/q2.quar",
      sha256: EMPTY_FILE_SHA256,
      size_bytes: 0,
      quarantined_at: "2026-01-01T00:00:00Z",
      threat_classification: "suspicious",
      confidence: "low",
      evidence: [],
      reason: "test",
      status: "quarantined" as const,
      restored_at: null,
      deleted_at: null,
    },
    {
      id: "q3",
      original_path: "E:\\unreadable.bin",
      original_filename: "unreadable.bin",
      volume_path: "E:\\",
      device_id: "USB\\1",
      quarantine_path: "vault/q3.quar",
      sha256: "(unreadable)",
      size_bytes: 10,
      quarantined_at: "2026-01-01T00:00:00Z",
      threat_classification: "unable_to_scan",
      confidence: "low",
      evidence: [],
      reason: "test",
      status: "quarantined" as const,
      restored_at: null,
      deleted_at: null,
    },
  ];

  it("validates strict 64-hex SHA-256 strings", () => {
    expect(isValidSha256Hex(validSha)).toBe(true);
    expect(isValidSha256Hex("(unreadable)")).toBe(false);
    expect(isValidSha256Hex("(locked by OS)")).toBe(false);
    expect(isValidSha256Hex("abc")).toBe(false);
  });

  it("never triggers false alreadyQuarantined for placeholder strings or empty-file hashes", () => {
    expect(
      isFileAlreadyQuarantined(
        { path: "E:\\other-unreadable.bin", sha256: "(unreadable)", risk_score: 0 },
        [],
        baseQuarantine,
      ),
    ).toBe(false);
    expect(
      isFileAlreadyQuarantined(
        { path: "E:\\other-empty.txt", sha256: EMPTY_FILE_SHA256, risk_score: 0 },
        [],
        baseQuarantine,
      ),
    ).toBe(false);
    // Exact path match for empty file still counts as quarantined.
    expect(
      isFileAlreadyQuarantined(
        { path: "E:\\empty.txt", sha256: EMPTY_FILE_SHA256, risk_score: 0 },
        [],
        baseQuarantine,
      ),
    ).toBe(true);
    // Valid non-empty 64-hex SHA-256 matches case-insensitively.
    expect(
      isFileAlreadyQuarantined(
        { path: "E:\\copy.exe", sha256: validSha.toUpperCase(), risk_score: 90 },
        [],
        baseQuarantine,
      ),
    ).toBe(true);
  });
});

describe("scan classification (C1/C4)", () => {
  it.each(SCAN_CLASSIFICATIONS)("presents %s", (value) => {
    const pres = scanClassificationPresentation(value);
    expect(pres.classification).toBe(value);
    expect(pres.badge).toBeTruthy();
  });

  it("labels confirmed_malicious as 'Malicious indicator confirmed'", () => {
    expect(scanClassificationPresentation("confirmed_malicious").label).toBe(
      "Malicious indicator confirmed",
    );
  });

  it("never presents incomplete coverage as clean", () => {
    for (const value of ["partially_scanned", "unable_to_scan", "excluded", "error"]) {
      const pres = scanClassificationPresentation(value);
      expect(pres.incomplete).toBe(true);
      expect(pres.badge).not.toBe("CLEAN");
      expect(pres.badgeClass).not.toBe("badge-safe");
    }
  });

  it("renders untrusted as a warning, not as malware", () => {
    const pres = scanClassificationPresentation("untrusted");
    expect(pres.badge).toBe("UNTRUSTED");
    expect(pres.badgeClass).toBe("badge-warning");
  });

  it("normalizes legacy values; unknown is error, never clean", () => {
    expect(normalizeScanClassification("malicious")).toBe("confirmed_malicious");
    expect(normalizeScanClassification("high_suspicious")).toBe("suspicious");
    expect(normalizeScanClassification("partial")).toBe("partially_scanned");
    expect(normalizeScanClassification("something_new")).toBe("error");
    expect(normalizeScanClassification(undefined)).toBe("error");
  });

  it("aggregates with the contract precedence", () => {
    expect(worstScanClassification(["clean", "partially_scanned"])).toBe("partially_scanned");
    expect(worstScanClassification(["suspicious", "malicious"])).toBe("confirmed_malicious");
    expect(worstScanClassification([])).toBe("clean");
  });

  it("file rows with incomplete coverage are partial even if classified clean", () => {
    expect(
      resolveFileClassification({ classification: "clean", coverage: { complete: false } }),
    ).toBe("partially_scanned");
    expect(resolveFileClassification({ risk_score: 0, coverage: { complete: false } })).toBe(
      "partially_scanned",
    );
    expect(resolveFileClassification({ risk_score: 85 })).toBe("confirmed_malicious");
  });

  it("summarizes scan gaps and tolerates legacy rows", () => {
    expect(summarizeScanGaps([{}]).incomplete).toBe(false);
    const gaps = summarizeScanGaps([
      { files_analysis_truncated: true, analysis_limit: 5000 },
      { partially_scanned_count: 2, unable_to_scan_count: 1, cancelled: true },
    ]);
    expect(gaps.incomplete).toBe(true);
    expect(gaps.messages.join(" ")).toMatch(/5000-file limit/);
    expect(gaps.messages.join(" ")).toMatch(/2 file\(s\) only partially/);
    expect(gaps.messages.join(" ")).toMatch(/cancelled/);
  });
});

describe("operator block/allow outcomes (A5 final contract)", () => {
  const res = (status: string, extra: Record<string, unknown> = {}) => ({
    device_id: "USB-DEV",
    summary: "",
    enforcement_status: status,
    ...extra,
  });

  it.each(ENFORCEMENT_STATUSES)("block %s never claims containment unless confirmed", (status) => {
    const out = deviceActionOutcome("block", res(status));
    expect(out.status).toBe(status);
    expect(out.confirmed).toBe(status === "blocked_active_port");
    if (status !== "blocked_active_port") {
      expect(out.title).not.toMatch(/^Device Blocked|isolated/i);
      expect(out.message).not.toMatch(/isolated/i);
      expect(out.severity).not.toBe("safe");
    } else {
      expect(out.title).toBe("Device Blocked — Port Disabled");
    }
  });

  it("gives each non-success block status its own distinct title", () => {
    const titles = [
      "detection_only",
      "block_pending",
      "block_failed",
      "block_requires_elevation",
      "block_requires_reboot",
      "unavailable",
      "unverified",
    ].map((s) => deviceActionOutcome("block", res(s)).title);
    expect(new Set(titles).size).toBe(titles.length);
    expect(deviceActionOutcome("block", res("unverified")).title).toMatch(/Not Confirmed/);
  });

  it.each(ENFORCEMENT_STATUSES)("allow %s is safe only when the port state is honest", (status) => {
    const out = deviceActionOutcome("allow", res(status));
    expect(out.confirmed).toBe(status === "unblocked_active_port");
    if (out.severity === "safe") {
      expect(["unblocked_active_port", "detection_only"]).toContain(status);
    }
  });

  it("distinguishes allow outcomes for elevation, reboot, unavailable and unblock_failed", () => {
    const titles = [
      "block_requires_elevation",
      "block_requires_reboot",
      "unavailable",
      "unblock_failed",
      "unverified",
    ].map((s) => deviceActionOutcome("allow", res(s)).title);
    expect(new Set(titles).size).toBe(titles.length);
    expect(deviceActionOutcome("allow", res("unblock_failed")).severity).toBe("danger");

    const disconnected = deviceActionOutcome(
      "allow",
      res("unblock_failed", {
        summary: "Device is currently disconnected or unavailable (disconnected)",
      }),
    );
    expect(disconnected.severity).toBe("warning");
    expect(disconnected.title).toBe("Allowed in Policy — Device Currently Disconnected");
  });

  it("falls back to blocked/port_enabled booleans for older backends", () => {
    expect(
      deviceActionOutcome("block", { device_id: "d", summary: "", blocked: true }).status,
    ).toBe("blocked_active_port");
    expect(deviceActionOutcome("block", { device_id: "d", summary: "" }).status).toBe("unverified");
    expect(
      deviceActionOutcome("allow", { device_id: "d", summary: "", port_enabled: false }).status,
    ).toBe("unblock_failed");
  });

  it("prefers the explicit status over a contradictory boolean", () => {
    const out = deviceActionOutcome("block", res("unverified", { blocked: true }));
    expect(out.confirmed).toBe(false);
  });

  it("warns when blocking an enrolled console keyboard/mouse", () => {
    const out = deviceActionOutcome(
      "block",
      res("blocked_active_port", { console_hid_protected: true, summary: "Port disabled." }),
    );
    expect(out.consoleHidProtected).toBe(true);
    expect(out.message).toContain(CONSOLE_HID_BLOCK_WARNING);
    const failed = deviceActionOutcome("block", res("unverified", { console_hid_protected: true }));
    expect(failed.severity).toBe("warning");
    // Backend summary already carrying the warning is not duplicated.
    const dup = deviceActionOutcome(
      "block",
      res("blocked_active_port", {
        console_hid_protected: true,
        summary: "Disabled. WARNING: this is a protected console input device.",
      }),
    );
    expect(dup.message).not.toContain(CONSOLE_HID_BLOCK_WARNING);
  });
});

describe("console HID policy actions in events", () => {
  it("labels each new action_taken code", () => {
    expect(consolePolicyActionLabel({ action_taken: "allow_console_baseline" })).toMatch(
      /enrolled console input/,
    );
    expect(
      consolePolicyActionLabel({ action: "allow_console_baseline", console_reassociated: true }),
    ).toMatch(/re-associated/);
    expect(consolePolicyActionLabel({ action_taken: "allow_console_model" })).toMatch(/model/);
    expect(consolePolicyActionLabel({ action: "console_safeguard" })).toMatch(/Not blocked/);
    expect(consolePolicyActionLabel({ action_taken: "alert_only" })).toMatch(/port not disabled/);
    expect(consolePolicyActionLabel({ action_taken: "Connected" })).toBeNull();
  });

  it("never shows a withheld block as blocked", () => {
    const out = eventActionText("device.blocked", {
      action: "console_safeguard",
      enforcement_status: "detection_only",
      blocked: false,
      action_taken: "Alert Only (Protected Console Input — Port Not Disabled)",
    });
    expect(out.enforcement).toBe("detection_only");
    expect(out.text).toMatch(/console safeguard/);
    expect(out.text).not.toMatch(/^Blocked/);
  });

  it("keeps confirmed blocks and plain events truthful", () => {
    expect(
      eventActionText("device.blocked", { enforcement_status: "blocked_active_port" }).text,
    ).toMatch(/^Blocked — port disabled/);
    expect(eventActionText("device.connected", { action_taken: "Connected" }).text).toBe(
      "Connected",
    );
  });

  it("summarizes policy status console protection", () => {
    expect(
      describeConsoleProtection({
        console_hid_self_protect: true,
        protected_console_devices: 2,
        blocked_devices: ["a"],
      }),
    ).toBe(
      "Console keyboard/mouse self-protection is on (2 enrolled console input devices): enrolled console input is never blocked automatically. Policy engine currently holds 1 device as blocked.",
    );
    expect(describeConsoleProtection({})).toMatch(/not reported/);
  });
});
