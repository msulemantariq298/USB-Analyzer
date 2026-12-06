import { render, screen } from "@testing-library/react";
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
});
