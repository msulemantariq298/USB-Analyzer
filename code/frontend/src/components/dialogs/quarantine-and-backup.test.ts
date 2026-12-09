import { describe, expect, it } from "vitest";
import { ApiError } from "../../api/client";
import { validateBackupFilename } from "../../utils/format";
import { describeRestoreChainStatus, isBackupIntegrityOk } from "./BackupResultDialog";
import { describeQuarantineError, validateRestoreTargetDir } from "./QuarantineConfirmDialog";

describe("quarantine restore helpers (C5 & AUD-SEC-002)", () => {
  it("accepts local absolute Windows and POSIX directories", () => {
    expect(validateRestoreTargetDir("E:\\Recovered")).toBeNull();
    expect(validateRestoreTargetDir("/media/usb/recovered")).toBeNull();
    expect(validateRestoreTargetDir("")).toBeNull();
  });

  it("rejects all UNC, network, extended-length, and device paths", () => {
    for (const bad of [
      "\\\\server\\share\\dir",
      "//server/share/dir",
      "\\\\?\\C:\\Recovered",
      "//?/C:/Recovered",
      "\\\\.\\PhysicalDrive0",
      "\\??\\C:\\Recovered",
    ]) {
      expect(validateRestoreTargetDir(bad)).toMatch(/local drive path/i);
    }
  });

  it("rejects relative paths, mixed slashes, and traversal", () => {
    expect(validateRestoreTargetDir("Recovered")).toMatch(/absolute/);
    expect(validateRestoreTargetDir("E:\\safe/mixed")).toMatch(/mix/);
    expect(validateRestoreTargetDir("E:\\safe\\..\\Windows")).toMatch(/\.\./);
    expect(validateRestoreTargetDir("E:\\safe\\trailingdot.")).toMatch(/dot or trailing space/i);
    expect(validateRestoreTargetDir("E:\\safe\\trailingdot.\\sub")).toMatch(
      /dot or trailing space/i,
    );
    expect(validateRestoreTargetDir("E:\\safe\\trailingspace \\sub")).toMatch(
      /dot or trailing space/i,
    );
    expect(validateRestoreTargetDir("/foo/bar", "windows")).toMatch(/Windows drive/i);
    expect(validateRestoreTargetDir("E:\\Recovered", "windows")).toBeNull();
  });

  it("asks for a destination on 409 target_dir and maps other codes", () => {
    const needs = describeQuarantineError(new ApiError(409, "target_dir is required"), "restore");
    expect(needs.needsTarget).toBe(true);
    expect(describeQuarantineError(new ApiError(507, "disk full"), "restore").message).toMatch(
      /Not enough disk space: disk full/,
    );
    expect(describeQuarantineError(new ApiError(403, "protected"), "restore").needsTarget).toBe(
      false,
    );
    expect(describeQuarantineError(new Error("boom"), "delete").message).toBe("boom");
  });
});

describe("backup integrity, chain status, and filename validation", () => {
  it("reports ok only when integrity is exactly ok", () => {
    expect(isBackupIntegrityOk({ integrity: "ok" })).toBe(true);
    expect(isBackupIntegrityOk({ integrity: " OK " })).toBe(true);
    expect(isBackupIntegrityOk({ integrity: "*** in database main ***" })).toBe(false);
    expect(isBackupIntegrityOk({ integrity: undefined as unknown as string })).toBe(false);
  });

  it("describes restore event-chain status including anchored gaps and broken links", () => {
    expect(
      describeRestoreChainStatus({ chain_valid: true, broken_event_ids: [], anchored_gaps: 0 }),
    ).toMatchObject({ valid: true, summary: "Event Hash Chain Verified" });

    expect(
      describeRestoreChainStatus({ chain_valid: true, broken_event_ids: [], anchored_gaps: 2 }),
    ).toMatchObject({
      valid: true,
      summary: "Event Hash Chain Valid (2 anchored retention gaps)",
    });

    expect(
      describeRestoreChainStatus({
        chain_valid: false,
        broken_event_ids: ["ev-1", "ev-2"],
        anchored_gaps: 0,
      }),
    ).toMatchObject({
      valid: false,
      summary: "Event Hash Chain Broken (2 broken events)",
    });
  });

  it("enforces backend backup filename rules (.db, no DOS reserved names/colons/dots)", () => {
    expect(validateBackupFilename("usb_backup_2026.db")).toBeNull();
    expect(validateBackupFilename("backup.txt")).toMatch(/\.db/);
    expect(validateBackupFilename("CON.db")).toMatch(/reserved/i);
    expect(validateBackupFilename("com1.db")).toMatch(/reserved/i);
    expect(validateBackupFilename("LPT9.db")).toMatch(/reserved/i);
    expect(validateBackupFilename("bad:name.db")).toMatch(/colons/);
    expect(validateBackupFilename(".hidden.db")).toMatch(/leading dots/);
    expect(validateBackupFilename("sub/dir.db")).toMatch(/separators/);
    expect(validateBackupFilename("trailingdot.db.")).toMatch(/trailing dots/);
    expect(validateBackupFilename(" leading.db")).toMatch(/spaces/);
  });
});
