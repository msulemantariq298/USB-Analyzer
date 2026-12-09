import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { FileAnalysisRecord } from "../../types/api";
import { FileForensicDialog } from "./FileForensicDialog";

const base = {
  open: true,
  scans: [],
  policyMode: "balanced" as const,
  onClose: vi.fn(),
  onInspectParentDevice: vi.fn(),
  onIsolateFile: vi.fn(async () => {}),
};

describe("FileForensicDialog (C4 evidence)", () => {
  it("renders contract match keys, confidence and coverage gaps", () => {
    const file: FileAnalysisRecord = {
      path: "E:\\payload.exe",
      risk_score: 60,
      classification: "suspicious",
      confidence: "medium",
      matches: [
        {
          rule: "Suspicious_PowerShell_Download",
          tactic: "Execution",
          severity: "high",
          description: "Downloads and executes a remote script",
          source: "builtin",
          matched_patterns: [{ identifier: "$iwr", offset: 128, data: "Invoke-WebRequest" }],
        },
      ],
      coverage: {
        complete: false,
        bytes_total: 10_000_000,
        bytes_scanned: 4_000_000,
        method: "head_tail",
        gaps: ["middle section not read"],
      },
      scan_notes: ["File exceeded the full-read limit"],
    } as unknown as FileAnalysisRecord;
    render(<FileForensicDialog {...base} file={file} />);
    expect(screen.getByText("Suspicious_PowerShell_Download")).toBeTruthy();
    expect(screen.getAllByText(/Execution/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Downloads and executes a remote script/).length).toBeGreaterThan(0);
    expect(document.body.textContent).toMatch(/\$iwr/);
    expect(document.body.textContent).toMatch(/Confidence: medium/);
    expect(screen.getByText(/Scan Coverage Incomplete/)).toBeTruthy();
    expect(document.body.textContent).toMatch(/File exceeded the full-read limit/);
    expect(document.body.textContent).toMatch(/middle section not read/);
  });

  it("tolerates legacy yara_matches shapes and missing confidence", () => {
    const file = {
      path: "E:\\old.bin",
      risk_score: 30,
      yara_matches: [
        { rule: "Legacy_Rule", namespace: "default", meta: { description: "legacy desc" } },
      ],
    } as unknown as FileAnalysisRecord;
    render(<FileForensicDialog {...base} file={file} />);
    expect(screen.getByText("Legacy_Rule")).toBeTruthy();
    expect(document.body.textContent).toMatch(/legacy desc/);
    expect(document.body.textContent).toMatch(/Confidence: not reported/);
  });

  it("never labels an incompletely scanned file as clean", () => {
    const file = {
      path: "E:\\big.iso",
      risk_score: 0,
      classification: "clean",
      coverage: { complete: false },
    } as unknown as FileAnalysisRecord;
    render(<FileForensicDialog {...base} file={file} />);
    expect(document.body.textContent).not.toMatch(/\bCLEAN\b/);
    expect(screen.getByText(/Scan Coverage Incomplete/)).toBeTruthy();
  });

  it("clears isolateError when dismissed via footer Close or View Host USB Device", async () => {
    const onIsolateFile = vi.fn(async () => {
      throw new Error("Vault write failed");
    });
    const onClose = vi.fn();
    const onInspectParentDevice = vi.fn();
    const file: FileAnalysisRecord = {
      path: "E:\\payload.exe",
      device_id: "USB\\VID_1234&PID_5678\\1",
      volume_path: "E:\\",
      risk_score: 75,
      classification: "suspicious",
    };

    const { rerender } = render(
      <FileForensicDialog
        {...base}
        file={file}
        onClose={onClose}
        onInspectParentDevice={onInspectParentDevice}
        onIsolateFile={onIsolateFile}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /Isolate to Quarantine/ }));
    await screen.findByText("Vault write failed");

    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("Vault write failed")).toBeNull();

    // Also verify View Host USB Device resets isolateError
    fireEvent.click(screen.getByRole("button", { name: /Isolate to Quarantine/ }));
    await screen.findByText("Vault write failed");
    fireEvent.click(screen.getByRole("button", { name: "View Host USB Device" }));
    expect(onInspectParentDevice).toHaveBeenCalledWith("USB\\VID_1234&PID_5678\\1");
    expect(screen.queryByText("Vault write failed")).toBeNull();

    rerender(
      <FileForensicDialog
        {...base}
        open={false}
        file={file}
        onClose={onClose}
        onInspectParentDevice={onInspectParentDevice}
        onIsolateFile={onIsolateFile}
      />,
    );
    await waitFor(() => expect(screen.queryByText("Vault write failed")).toBeNull());
  });

  it("disables Isolate on unable_to_scan, unreadable sha256, and missing-path files", () => {
    const { rerender } = render(
      <FileForensicDialog
        {...base}
        file={{
          path: "E:\\locked.bin",
          device_id: "USB\\1",
          volume_path: "E:\\",
          risk_score: 40,
          classification: "unable_to_scan",
        }}
      />,
    );
    expect(
      (screen.getByRole("button", { name: /Isolate to Quarantine/ }) as HTMLButtonElement).disabled,
    ).toBe(true);

    rerender(
      <FileForensicDialog
        {...base}
        file={{
          path: "E:\\locked2.bin",
          device_id: "USB\\1",
          volume_path: "E:\\",
          risk_score: 40,
          sha256: "(unreadable)",
        }}
      />,
    );
    expect(
      (screen.getByRole("button", { name: /Isolate to Quarantine/ }) as HTMLButtonElement).disabled,
    ).toBe(true);

    rerender(
      <FileForensicDialog
        {...base}
        file={{
          path: "relative-without-volume.bin",
          device_id: "USB\\1",
          risk_score: 40,
        }}
      />,
    );
    expect(
      (screen.getByRole("button", { name: /Isolate to Quarantine/ }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });
});
