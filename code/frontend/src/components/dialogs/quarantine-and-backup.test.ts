import { describe, expect, it } from "vitest";
import { ApiError } from "../../api/client";
import { isBackupIntegrityOk } from "./BackupResultDialog";
import { describeQuarantineError, validateRestoreTargetDir } from "./QuarantineConfirmDialog";

describe("quarantine restore helpers (C5)", () => {
  it("accepts absolute Windows, UNC and POSIX directories", () => {
    expect(validateRestoreTargetDir("E:\\Recovered")).toBeNull();
    expect(validateRestoreTargetDir("\\\\server\\share\\dir")).toBeNull();
    expect(validateRestoreTargetDir("/media/usb/recovered")).toBeNull();
    expect(validateRestoreTargetDir("")).toBeNull();
  });

  it("rejects relative paths and traversal", () => {
    expect(validateRestoreTargetDir("Recovered")).toMatch(/absolute/);
    expect(validateRestoreTargetDir("E:\\safe\\..\\Windows")).toMatch(/\.\./);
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

describe("backup integrity banner", () => {
  it("reports ok only when integrity is exactly ok", () => {
    expect(isBackupIntegrityOk({ integrity: "ok" })).toBe(true);
    expect(isBackupIntegrityOk({ integrity: " OK " })).toBe(true);
    expect(isBackupIntegrityOk({ integrity: "*** in database main ***" })).toBe(false);
    expect(isBackupIntegrityOk({ integrity: undefined as unknown as string })).toBe(false);
  });
});
