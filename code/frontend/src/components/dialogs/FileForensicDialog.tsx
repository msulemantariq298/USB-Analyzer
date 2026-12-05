import { AlertTriangle, Archive, ShieldAlert } from "lucide-react";
import { useState } from "react";
import type { FileAnalysisRecord, FileScanSummary, PolicyMode } from "../../types/api";
import {
  formatBytes,
  getFileSizeBytes,
  getFileVolumePath,
  resolveFullSourcePath,
} from "../../utils/format";
import { ModalDialog } from "../ModalDialog";

interface FileForensicDialogProps {
  open: boolean;
  file: FileAnalysisRecord | null;
  scans: FileScanSummary[];
  policyMode: PolicyMode;
  alreadyQuarantined?: boolean;
  onClose: () => void;
  onInspectParentDevice: (deviceId: string) => void;
  onIsolateFile: (file: FileAnalysisRecord) => Promise<void>;
}

export function FileForensicDialog({
  open,
  file,
  scans,
  policyMode,
  alreadyQuarantined = false,
  onClose,
  onInspectParentDevice,
  onIsolateFile,
}: FileForensicDialogProps) {
  const [isolating, setIsolating] = useState(false);
  const [isolateError, setIsolateError] = useState<string | null>(null);

  if (!file) return null;

  const score = Number(file.risk_score ?? 0);
  const entropy = Number(file.entropy ?? 0);
  const meta = file.metadata ?? {};
  const factors = Array.isArray(file.risk_factors) ? file.risk_factors : [];
  const yaraMatches = Array.isArray(file.yara_matches) ? file.yara_matches : [];
  const flags = Array.isArray(file.flags) ? file.flags : [];
  const pe = meta.pe_info ?? null;

  const matchedScan = scans.find((s) => s.scan_id === file.scan_id);
  const scanErrors = matchedScan?.errors ?? [];
  const volPath = getFileVolumePath(file, scans);
  const fullSourcePath = resolveFullSourcePath(file, scans);
  const fileSize = getFileSizeBytes(file);

  const classification =
    file.classification ||
    (score >= 80
      ? "confirmed_malicious"
      : score >= 50
        ? "high_suspicious"
        : score >= 20
          ? "suspicious"
          : "benign");
  const confidence =
    file.confidence ||
    (yaraMatches.length > 0 || flags.some((fl) => fl.startsWith("malware_hash:"))
      ? "high"
      : score >= 20
        ? "medium"
        : "high");

  const verdictBadgeClass =
    score >= 50 ? "badge-danger" : score >= 20 ? "badge-warning" : "badge-safe";
  const verdictLabel =
    score >= 80
      ? "CRITICAL RISK"
      : score >= 50
        ? "HIGH RISK"
        : score >= 20
          ? "SUSPICIOUS"
          : "CLEAN";

  const canIsolate =
    Boolean(fullSourcePath) &&
    Boolean(file.device_id) &&
    policyMode !== "audit_only" &&
    !alreadyQuarantined;

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" onClick={onClose}>
        Close
      </button>
      <div className="modal-footer-actions">
        {file.device_id ? (
          <button
            type="button"
            className="btn-secondary btn-sm"
            onClick={() => {
              if (file.device_id) {
                onClose();
                onInspectParentDevice(file.device_id);
              }
            }}
          >
            View Host USB Device
          </button>
        ) : null}
        {fullSourcePath && file.device_id ? (
          <button
            type="button"
            className="btn-danger btn-sm"
            disabled={!canIsolate || isolating}
            title={
              alreadyQuarantined
                ? "Artifact is already isolated in Quarantine Vault"
                : policyMode === "audit_only"
                  ? "Quarantine mutations are disabled in Audit Only mode"
                  : "Move file reversibly to SHA-256 verified Quarantine Vault"
            }
            onClick={async () => {
              setIsolating(true);
              setIsolateError(null);
              try {
                await onIsolateFile(file);
                onClose();
              } catch (err) {
                setIsolateError(err instanceof Error ? err.message : "Failed to isolate artifact");
              } finally {
                setIsolating(false);
              }
            }}
          >
            <Archive size={14} aria-hidden="true" />
            <span>
              {isolating
                ? "Isolating..."
                : alreadyQuarantined
                  ? "Already Quarantined"
                  : policyMode === "audit_only"
                    ? "Quarantine Disabled (Audit Only)"
                    : "Isolate to Quarantine"}
            </span>
          </button>
        ) : null}
      </div>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={() => {
        setIsolateError(null);
        onClose();
      }}
      title="File Forensic Inspection"
      size="wide"
      icon={<ShieldAlert size={18} className="modal-icon-loden" aria-hidden="true" />}
      footer={footer}
    >
      {isolateError ? (
        <div className="inline-danger-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Quarantine Isolation Failed</strong>
            <span>{isolateError}</span>
          </div>
        </div>
      ) : null}

      {scanErrors.length > 0 ? (
        <div className="inline-warning-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Scan Errors Reported on Volume ({scanErrors.length})</strong>
            <span>
              {scanErrors
                .map((e) => `${e.path || volPath}: ${e.error || e.threat || "Read failure"}`)
                .join(" | ")}
            </span>
          </div>
        </div>
      ) : null}

      <div className="detail-meta-grid">
        <div className="detail-meta-cell">
          <div className="detail-label">FILE PATH &amp; ORIGIN</div>
          <div className="detail-value break-all">{file.path}</div>
          <span className="file-sub-meta">
            Volume: {volPath} · Status: {String(file.change_status ?? "initial").toUpperCase()}
          </span>
        </div>

        <div className="detail-meta-cell">
          <div className="detail-label">RISK &amp; CLASSIFICATION ({score} / 100)</div>
          <div className="detail-value detail-badge-row">
            <span className={`badge-status ${verdictBadgeClass}`}>{verdictLabel}</span>
            <span className="change-pill">{classification}</span>
            <span className="change-pill">Confidence: {confidence}</span>
          </div>
          <span className="file-sub-meta tabular-num">
            Shannon Entropy: {entropy.toFixed(2)} / 8.00 bits/byte
          </span>
        </div>

        <div className="detail-meta-cell">
          <div className="detail-label">FILE TYPE SIGNATURE (MAGIC VS EXT)</div>
          <div className="detail-value">
            {file.file_type || meta.magic_type || "Unclassified Binary"}
          </div>
          <span className="file-sub-meta">
            Extension: {meta.extension || "(none)"}
            {meta.extension_mismatch ? " — MISMATCH DETECTED" : ""}
          </span>
        </div>

        <div className="detail-meta-cell">
          <div className="detail-label">METADATA &amp; ATTRIBUTES</div>
          <div className="detail-value tabular-num">{formatBytes(fileSize)}</div>
          <span className="file-sub-meta">
            Hidden: {meta.hidden ? "Yes" : "No"} | System: {meta.system ? "Yes" : "No"} | ReadOnly:{" "}
            {meta.readonly ? "Yes" : "No"}
          </span>
        </div>
      </div>

      <div className="detail-section-block">
        <div className="detail-section-head">
          <span className="detail-label">CRYPTOGRAPHIC DIGESTS &amp; TIMESTAMPS</span>
        </div>
        <div className="detail-section-body detail-digest-stack">
          <div className="tabular-num mono-cell break-all">
            <strong>SHA-256:</strong> {file.sha256 || "Not computed"}
          </div>
          <div className="tabular-num mono-cell break-all">
            <strong>MD5:</strong> {file.md5 || "Not computed"}
          </div>
          <div className="tabular-num">
            <strong>Created (UTC):</strong> {meta.created_at || "Not reported"} &nbsp;|&nbsp;{" "}
            <strong>Modified (UTC):</strong> {meta.modified_at || "Not reported"}
          </div>
          {pe ? (
            <div className="tabular-num">
              <strong>PE Header Metadata:</strong> {pe.architecture || "x86/x64"} | Sections:{" "}
              {pe.sections ?? 0} | Compiled: {pe.compiled_at || "Not set"}
            </div>
          ) : null}
        </div>
      </div>

      {flags.length > 0 || yaraMatches.length > 0 ? (
        <div className="detail-section-block">
          <div className="detail-section-head">
            <span className="detail-label">
              YARA-X RULES &amp; BEHAVIORAL FLAGS ({yaraMatches.length} YARA · {flags.length} FLAG
              {flags.length === 1 ? "" : "S"})
            </span>
          </div>
          <div className="detail-section-body detail-digest-stack">
            {flags.length > 0 ? (
              <div className="indicator-chip-row">
                {flags.map((fl) => (
                  <span key={fl} className="indicator-chip is-danger">
                    {fl}
                  </span>
                ))}
              </div>
            ) : null}

            {yaraMatches.length > 0 ? (
              <div className="table-responsive">
                <table className="detail-factor-table">
                  <thead>
                    <tr>
                      <th scope="col">YARA-X Rule</th>
                      <th scope="col">Namespace</th>
                      <th scope="col">Tags / Metadata</th>
                    </tr>
                  </thead>
                  <tbody>
                    {yaraMatches.map((ym, i) => (
                      <tr key={`${ym.rule ?? "rule"}-${i}`}>
                        <td className="mono-cell">
                          <strong>{ym.rule || "Matched Rule"}</strong>
                        </td>
                        <td className="mono-cell">{ym.namespace || "default"}</td>
                        <td className="file-sub-meta">
                          {Array.isArray(ym.tags) && ym.tags.length > 0
                            ? `Tags: ${ym.tags.join(", ")}`
                            : ym.meta
                              ? JSON.stringify(ym.meta)
                              : "Signature matched"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      <div className="detail-section-block">
        <div className="detail-section-head">
          <span className="detail-label">WEIGHTED RISK SCORE BREAKDOWN ({score} / 100)</span>
        </div>
        {factors.length > 0 ? (
          <div className="table-responsive">
            <table className="detail-factor-table">
              <thead>
                <tr>
                  <th scope="col">Indicator</th>
                  <th scope="col">Category</th>
                  <th scope="col">Forensic Explanation</th>
                  <th scope="col" className="col-align-right">
                    Weight
                  </th>
                </tr>
              </thead>
              <tbody>
                {factors.map((fac, i) => (
                  <tr key={`${fac.indicator ?? "fac"}-${i}`}>
                    <td>
                      <strong>{fac.indicator || "Indicator"}</strong>
                    </td>
                    <td className="factor-cat-cell">{fac.category || "heuristic"}</td>
                    <td>{fac.detail || ""}</td>
                    <td className="col-align-right tabular-num">
                      <strong>+{Number(fac.points ?? 0)}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="detail-section-body field-hint">
            No malicious YARA-X rules, malware hashes, extension mismatches, or anomalous behavioral
            indicators were triggered.
          </div>
        )}
      </div>
    </ModalDialog>
  );
}
