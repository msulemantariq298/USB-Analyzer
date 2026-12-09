import { Eye, Plus, Scale, Shield, ShieldCheck } from "lucide-react";
import type { PolicyMode, WhitelistEntry } from "../types/api";
import { formatHex, formatPolicyModeLabel } from "../utils/format";
import { CustomMenu, type MenuOptionItem } from "./CustomMenu";

interface WhitelistPolicyCardProps {
  policyMode: PolicyMode;
  whitelist: WhitelistEntry[];
  onPolicyModeChange: (mode: PolicyMode) => void;
  onOpenAddWhitelist: () => void;
  onRevokeWhitelist: (entry: WhitelistEntry) => void;
}

const POLICY_ITEMS: MenuOptionItem[] = [
  {
    value: "enforce",
    title: "Enforce Mode",
    subtitle: "Disable unapproved or malicious ports",
    icon: <ShieldCheck size={14} aria-hidden="true" />,
  },
  {
    value: "balanced",
    title: "Balanced Mode",
    subtitle: "Allow standard peripherals; isolate mass storage & anomalies",
    icon: <Scale size={14} aria-hidden="true" />,
  },
  {
    value: "audit_only",
    title: "Audit Only",
    subtitle: "Log alerts without blocking hardware or quarantining",
    icon: <Eye size={14} aria-hidden="true" />,
  },
];

export function WhitelistPolicyCard({
  policyMode,
  whitelist,
  onPolicyModeChange,
  onOpenAddWhitelist,
  onRevokeWhitelist,
}: WhitelistPolicyCardProps) {
  return (
    <section className="console-band whitelist-section" id="section-whitelist">
      <div className="band-header">
        <div className="band-title-group">
          <h2 className="band-title">Whitelist &amp; Policy</h2>
          <p className="band-subtitle">Trusted hardware &amp; enforcement mode.</p>
        </div>

        <div className="whitelist-toolbar">
          <CustomMenu
            id="policy-menu-wrap"
            ariaLabel="Security policy mode"
            selectedValue={policyMode}
            items={POLICY_ITEMS}
            onSelect={(value) => {
              if (value === "enforce" || value === "balanced" || value === "audit_only") {
                onPolicyModeChange(value);
              }
            }}
            triggerLabel={
              <>
                <Shield size={14} aria-hidden="true" />
                <span>
                  Policy:{" "}
                  <strong id="policy-menu-label">{formatPolicyModeLabel(policyMode)}</strong>
                </span>
              </>
            }
          />

          <button
            type="button"
            className="btn-primary btn-sm"
            id="open-whitelist-modal-btn"
            onClick={onOpenAddWhitelist}
          >
            <Plus size={14} aria-hidden="true" />
            <span>Add Device</span>
          </button>
        </div>
      </div>

      <section className="table-responsive" aria-label="Trusted USB device whitelist">
        <table className="audit-data-table" id="whitelist-table">
          <thead>
            <tr>
              <th scope="col">Trusted Device / Hardware ID</th>
              <th scope="col">Notes</th>
              <th scope="col" className="col-align-right col-w-actions">
                Actions
              </th>
            </tr>
          </thead>
          <tbody id="whitelist-table-body">
            {whitelist.length === 0 ? (
              <tr className="table-empty-row">
                <td colSpan={3} className="empty-inline-cell">
                  No whitelisted devices registered yet. Click &quot;Add Device&quot; to authorize
                  one.
                </td>
              </tr>
            ) : (
              whitelist.map((entry) => {
                const isBroadRule = !entry.serial_number && !entry.device_id;
                return (
                  <tr key={entry.id ?? `${entry.name}-${entry.vendor_id}-${entry.product_id}`}>
                    <td>
                      <div className="wl-entry-name-row">
                        <span className="wl-entry-name">{entry.name}</span>
                        {isBroadRule ? (
                          <span
                            className="badge-status badge-warning"
                            title="Matches any device sharing VID/PID"
                          >
                            Broad Rule
                          </span>
                        ) : null}
                      </div>
                      <div className="mono-cell wl-entry-ids">
                        VID: {formatHex(entry.vendor_id)} &nbsp;|&nbsp; PID:{" "}
                        {formatHex(entry.product_id)} &nbsp;|&nbsp; SN:{" "}
                        {entry.serial_number || "ANY"}
                        {entry.device_class ? ` | Class: ${entry.device_class}` : ""}
                      </div>
                    </td>
                    <td className="wl-entry-notes">{entry.notes || "Authorized device"}</td>
                    <td className="col-align-right">
                      <button
                        type="button"
                        className="btn-secondary btn-danger-ghost btn-sm"
                        aria-label={`Revoke whitelist rule for ${entry.name}`}
                        onClick={() => onRevokeWhitelist(entry)}
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </section>
    </section>
  );
}
