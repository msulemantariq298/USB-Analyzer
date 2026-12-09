import { AlertTriangle, Check, Layers, MinusCircle, ShieldAlert } from "lucide-react";
import type { CapabilityState, SystemCapabilities } from "../../types/api";
import {
  formatPolicyModeLabel,
  getCapabilityPresentation,
  normalizePolicyMode,
} from "../../utils/format";
import { ModalDialog } from "../ModalDialog";
import { ScrollRegion } from "../ScrollRegion";

interface MitreMatrixDialogProps {
  open: boolean;
  capabilities: SystemCapabilities | null;
  onClose: () => void;
}

export function combineCapabilityStates(states: CapabilityState[]): CapabilityState {
  if (states.length === 0) return "UNAVAILABLE";
  if (states.some((s) => s === "ERROR")) return "ERROR";
  const primary = states[0];
  if (primary === "INACTIVE" || primary === "UNAVAILABLE" || primary === "UNSUPPORTED") {
    return primary;
  }
  if (states.every((s) => s === "ACTIVE")) return "ACTIVE";
  if (states.some((s) => s === "DEGRADED" || s === "ACTIVE")) return "DEGRADED";
  return primary ?? "INACTIVE";
}

function StatusIcon({ state }: { state: CapabilityState }) {
  if (state === "ACTIVE") return <Check size={11} aria-hidden="true" />;
  if (state === "ERROR") return <ShieldAlert size={11} aria-hidden="true" />;
  if (state === "DEGRADED") return <AlertTriangle size={11} aria-hidden="true" />;
  return <MinusCircle size={11} aria-hidden="true" />;
}

export function MitreMatrixDialog({ open, capabilities, onClose }: MitreMatrixDialogProps) {
  const rows = capabilities
    ? [
        {
          id: "T1052.001",
          tactic: "Exfiltration",
          severity: "Critical",
          sevBadge: "badge-danger",
          vectorTitle: "Exfiltration Over USB",
          vectorDesc:
            "Unauthorized removable storage attachment or unapproved peripheral data transfer.",
          controlTitle: "Device Monitor & Port Enforcement",
          controlDesc: `${capabilities.device_monitoring.mechanism}; ${capabilities.enforcement.detail}`,
          state: combineCapabilityStates([
            capabilities.device_monitoring.status,
            capabilities.enforcement.status,
          ]),
        },
        {
          id: "T1091",
          tactic: "Lateral / Initial Access",
          severity: "High",
          sevBadge: "badge-warning",
          vectorTitle: "Replication Through Removable Media",
          vectorDesc:
            "Weaponized storage volumes carrying autorun.inf launchers or disguised dropper payloads.",
          controlTitle: capabilities.storage_scanner.yara_x_active
            ? "YARA-X Storage Scanner & Quarantine Vault"
            : "Heuristic Storage Scanner & Quarantine Vault",
          controlDesc: `${capabilities.storage_scanner.detail} ${capabilities.quarantine.detail}`,
          state: combineCapabilityStates([
            capabilities.storage_scanner.status,
            capabilities.quarantine.status,
          ]),
        },
        {
          id: "T1200",
          tactic: "Hardware Additions / BadUSB",
          severity: "Critical",
          sevBadge: "badge-danger",
          vectorTitle: "Direct Hardware Keystroke Injection",
          vectorDesc:
            "Spoofed HID microcontrollers injecting rapid automated shell payloads upon enumeration.",
          controlTitle: `HID Cadence Detector (${capabilities.hid_monitoring.backend})`,
          controlDesc: capabilities.hid_monitoring.detail,
          state: combineCapabilityStates([
            capabilities.hid_monitoring.status,
            capabilities.device_monitoring.status,
          ]),
        },
        {
          id: "T1027",
          tactic: "Defense Evasion",
          severity: "High",
          sevBadge: "badge-warning",
          vectorTitle: "Obfuscated Files or Information",
          vectorDesc:
            "High-entropy packed payloads, magic-byte vs extension spoofing, or RTLO masquerading.",
          controlTitle: capabilities.storage_scanner.yara_x_active
            ? "Static Entropy, Magic Bytes & YARA-X"
            : "Static Entropy, Magic Bytes & Heuristics (YARA-X Inactive)",
          controlDesc: capabilities.storage_scanner.yara_x_active
            ? `${capabilities.storage_scanner.rule_count} active YARA-X rules (v${(capabilities.storage_scanner.rule_set_version || "local").slice(0, 12)}) & ${capabilities.storage_scanner.hash_ioc_count} hash IOCs.`
            : `YARA-X inactive (heuristics only; ${capabilities.storage_scanner.rule_count} rule(s) on disk) & ${capabilities.storage_scanner.hash_ioc_count} hash IOCs.`,
          state: capabilities.storage_scanner.status,
        },
      ]
    : [];

  // Only techniques whose every required control is ACTIVE count as covered.
  const activeCount = rows.filter((r) => r.state === "ACTIVE").length;
  const partialCount = rows.filter((r) => r.state === "DEGRADED").length;
  const policyMode = normalizePolicyMode(capabilities?.policy_mode);

  const footer = (
    <>
      <span className="field-hint">
        Status badges reflect live host capability probes — never simulated or hardcoded.
      </span>
      <button type="button" className="btn-secondary btn-sm" onClick={onClose}>
        Close Matrix
      </button>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Threat Matrix"
      size="matrix"
      bodyFlush
      icon={<Layers size={18} className="modal-icon-loden" aria-hidden="true" />}
      footer={footer}
    >
      <div className="mitre-summary-strip">
        <div className="mitre-summary-cell">
          <span className="mitre-summary-label">Covered Vectors</span>
          <strong className="mitre-summary-value tabular-num">
            {capabilities
              ? `${activeCount} of ${rows.length} Techniques Covered${partialCount > 0 ? ` (${partialCount} Partial)` : ""}`
              : "Probing..."}
          </strong>
        </div>
        <div className="mitre-summary-cell">
          <span className="mitre-summary-label">Host Environment</span>
          <strong className="mitre-summary-value">
            {capabilities
              ? `${capabilities.os_platform.toUpperCase()} · ${capabilities.is_admin ? "Admin/Root" : "Non-Admin"}`
              : "Probing..."}
          </strong>
        </div>
        <div className="mitre-summary-cell">
          <span className="mitre-summary-label">Policy Posture</span>
          <strong className="mitre-summary-value">{formatPolicyModeLabel(policyMode)} Mode</strong>
        </div>
      </div>

      <ScrollRegion label="MITRE ATT&CK matrix">
        <table className="audit-data-table mitre-matrix-table">
          <thead>
            <tr>
              <th scope="col" className="col-w-mitre-id">
                Technique
              </th>
              <th scope="col" className="col-w-mitre-vector">
                Attack Vector
              </th>
              <th scope="col">Live Mitigation Control</th>
              <th scope="col" className="col-align-right col-w-mitre-status">
                Host Status
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const pres = getCapabilityPresentation(row.state);
              return (
                <tr key={row.id}>
                  <td>
                    <div className="mitre-id-col">
                      <span className="mitre-id-code tabular-num">{row.id}</span>
                      <span className="mitre-tactic-tag">{row.tactic}</span>
                      <span className={`badge-status ${row.sevBadge}`}>{row.severity}</span>
                    </div>
                  </td>
                  <td>
                    <div className="mitre-vector-cell">
                      <strong>{row.vectorTitle}</strong>
                      <span>{row.vectorDesc}</span>
                    </div>
                  </td>
                  <td>
                    <div className="mitre-control-cell">
                      <strong>{row.controlTitle}</strong>
                      <span>{row.controlDesc}</span>
                    </div>
                  </td>
                  <td className="col-align-right">
                    <span className={`badge-status ${pres.badgeClass}`}>
                      <StatusIcon state={row.state} />
                      <span>
                        {row.state === "ACTIVE"
                          ? "Covered"
                          : row.state === "DEGRADED"
                            ? "Partial"
                            : `Not Covered · ${pres.label}`}
                      </span>
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollRegion>
    </ModalDialog>
  );
}
