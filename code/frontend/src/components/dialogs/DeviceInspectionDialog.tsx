import { AlertTriangle, ScanSearch, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { apiClient } from "../../api/client";
import type {
  DeviceEvent,
  FileAnalysisRecord,
  FileScanSummary,
  SummaryDeviceItem,
} from "../../types/api";
import {
  extractParam,
  extractSerial,
  formatBytes,
  formatHex,
  getFileSizeBytes,
  getVerdictCategory,
} from "../../utils/format";
import { ModalDialog } from "../ModalDialog";

interface DeviceInspectionDialogProps {
  open: boolean;
  deviceId: string | null;
  summaryDevice: SummaryDeviceItem | null;
  allScans: FileScanSummary[];
  onClose: () => void;
  onBlockDevice: (deviceId: string) => Promise<void>;
  onAllowDevice: (deviceId: string) => Promise<void>;
  onOpenWhitelistPrefill: (prefill: {
    deviceId: string;
    name: string;
    vendorId: string;
    productId: string;
    serialNumber: string;
    deviceClass?: string;
  }) => void;
  onRescanVolume: (volumePath: string, deviceId: string) => Promise<void>;
  onInspectFile: (file: FileAnalysisRecord) => void;
}

export function DeviceInspectionDialog({
  open,
  deviceId,
  summaryDevice,
  allScans,
  onClose,
  onBlockDevice,
  onAllowDevice,
  onOpenWhitelistPrefill,
  onRescanVolume,
  onInspectFile,
}: DeviceInspectionDialogProps) {
  const [deviceEvents, setDeviceEvents] = useState<DeviceEvent[]>([]);
  const [loadingEvents, setLoadingEvents] = useState(false);
  const [busyAction, setBusyAction] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || !deviceId) {
      setDeviceEvents([]);
      setActionError(null);
      return;
    }
    let cancelled = false;
    setLoadingEvents(true);
    setActionError(null);
    apiClient
      .getDeviceEvents(deviceId, 50)
      .then((list) => {
        if (!cancelled) setDeviceEvents(list);
      })
      .catch(() => {
        if (!cancelled) setDeviceEvents([]);
      })
      .finally(() => {
        if (!cancelled) setLoadingEvents(false);
      });
    return () => {
      cancelled = true;
    };
  }, [open, deviceId]);

  if (!deviceId) return null;

  const connectEv =
    deviceEvents.find(
      (e) =>
        e.event_type === "device.connected" &&
        (Boolean(e.details?.vendor_id) || Boolean(e.details?.name)),
    ) ??
    deviceEvents.find((e) => Boolean(e.details?.vendor_id) || Boolean(e.details?.name)) ??
    deviceEvents[0];

  const scanEv = deviceEvents.find((e) => e.event_type === "scan.completed");
  const latestScanSummary = allScans.find(
    (s) => s.device_id.toLowerCase() === deviceId.toLowerCase(),
  );

  const name =
    summaryDevice?.name ||
    String(connectEv?.details?.name ?? connectEv?.details?.friendly_name ?? deviceId);
  const rawVid =
    summaryDevice?.vendor_id && summaryDevice.vendor_id !== "N/A"
      ? summaryDevice.vendor_id.replace(/^0x/i, "")
      : String(connectEv?.details?.vendor_id ?? extractParam(deviceId, "VID_"));
  const rawPid =
    summaryDevice?.product_id && summaryDevice.product_id !== "N/A"
      ? summaryDevice.product_id.replace(/^0x/i, "")
      : String(connectEv?.details?.product_id ?? extractParam(deviceId, "PID_"));
  const serial =
    summaryDevice?.serial_number && summaryDevice.serial_number !== "N/A"
      ? summaryDevice.serial_number
      : String(connectEv?.details?.serial_number ?? (extractSerial(deviceId) || "N/A"));

  const verdictStr = summaryDevice?.verdict ?? "SAFE";
  const verdictCat = getVerdictCategory(
    summaryDevice?.severity ?? deviceEvents[0]?.severity,
    deviceEvents[0]?.event_type,
    verdictStr,
    summaryDevice?.action ?? "",
  );
  const reason =
    summaryDevice?.reason ||
    String(
      deviceEvents[0]?.details?.reason ??
        deviceEvents[0]?.details?.summary ??
        "No recorded telemetry events found for this device yet.",
    );

  const volumePaths = Array.isArray(connectEv?.details?.volume_paths)
    ? (connectEv.details.volume_paths as string[])
    : [];
  const primaryVolume =
    latestScanSummary?.volume_path ||
    String(scanEv?.details?.volume_path ?? scanEv?.details?.root ?? volumePaths[0] ?? "");

  const scanDetails = scanEv?.details ?? {};
  const scanErrors = [
    ...(latestScanSummary?.errors ?? []),
    ...(Array.isArray(scanDetails.errors)
      ? (scanDetails.errors as Array<{ path?: string; error?: string; threat?: string }>)
      : []),
  ];

  const analyzedList: FileAnalysisRecord[] =
    Array.isArray(scanDetails.file_analyses) && scanDetails.file_analyses.length > 0
      ? (scanDetails.file_analyses as FileAnalysisRecord[])
      : Array.isArray(scanDetails.flagged)
        ? (scanDetails.flagged as FileAnalysisRecord[])
        : [];

  const isBlocked = verdictCat === "danger";
  const isWarning = verdictCat === "warning";

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" onClick={onClose}>
        Close
      </button>
      <div className="modal-footer-actions">
        {isBlocked ? (
          <button
            type="button"
            className="btn-secondary btn-safe-outline btn-sm"
            disabled={busyAction}
            onClick={async () => {
              setBusyAction(true);
              setActionError(null);
              try {
                await onAllowDevice(deviceId);
                onClose();
              } catch (err) {
                setActionError(err instanceof Error ? err.message : "Failed to allow device");
              } finally {
                setBusyAction(false);
              }
            }}
          >
            Let It Run
          </button>
        ) : isWarning ? (
          <>
            <button
              type="button"
              className="btn-danger btn-sm"
              disabled={busyAction}
              onClick={async () => {
                setBusyAction(true);
                setActionError(null);
                try {
                  await onBlockDevice(deviceId);
                  onClose();
                } catch (err) {
                  setActionError(err instanceof Error ? err.message : "Failed to block device");
                } finally {
                  setBusyAction(false);
                }
              }}
            >
              Block Device
            </button>
            <button
              type="button"
              className="btn-secondary btn-safe-outline btn-sm"
              disabled={busyAction}
              onClick={async () => {
                setBusyAction(true);
                setActionError(null);
                try {
                  await onAllowDevice(deviceId);
                  onClose();
                } catch (err) {
                  setActionError(err instanceof Error ? err.message : "Failed to allow device");
                } finally {
                  setBusyAction(false);
                }
              }}
            >
              Let It Run
            </button>
          </>
        ) : (
          <button
            type="button"
            className="btn-danger btn-sm"
            disabled={busyAction}
            onClick={async () => {
              setBusyAction(true);
              setActionError(null);
              try {
                await onBlockDevice(deviceId);
                onClose();
              } catch (err) {
                setActionError(err instanceof Error ? err.message : "Failed to block device");
              } finally {
                setBusyAction(false);
              }
            }}
          >
            Block Device
          </button>
        )}

        <button
          type="button"
          className="btn-primary btn-sm"
          onClick={() => {
            onClose();
            onOpenWhitelistPrefill({
              deviceId,
              name,
              vendorId: rawVid,
              productId: rawPid,
              serialNumber: serial !== "N/A" ? serial : "",
              deviceClass:
                summaryDevice?.device_type || String(connectEv?.details?.device_type ?? ""),
            });
          }}
        >
          Authorize &amp; Whitelist
        </button>
      </div>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Device Forensic Inspection"
      size="wide"
      icon={<ShieldAlert size={18} className="modal-icon-loden" aria-hidden="true" />}
      footer={footer}
    >
      {actionError ? (
        <div className="inline-danger-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Action Error</strong>
            <span>{actionError}</span>
          </div>
        </div>
      ) : null}

      <div className="detail-meta-grid">
        <div className="detail-meta-cell">
          <div className="detail-label">DEVICE IDENTIFIER</div>
          <div className="detail-value detail-value-mono break-all">{deviceId}</div>
        </div>
        <div className="detail-meta-cell">
          <div className="detail-label">SECURITY VERDICT</div>
          <div className="detail-value">
            <span
              className={`badge-status ${
                verdictCat === "danger"
                  ? "badge-danger"
                  : verdictCat === "warning"
                    ? "badge-warning"
                    : "badge-safe"
              }`}
            >
              {verdictStr}
            </span>
          </div>
        </div>
        <div className="detail-meta-cell">
          <div className="detail-label">HARDWARE IDENTITY</div>
          <div className="detail-value">{name}</div>
        </div>
        <div className="detail-meta-cell">
          <div className="detail-label">BUS SIGNATURE</div>
          <div className="detail-value detail-value-mono">
            VID: {formatHex(rawVid)} | PID: {formatHex(rawPid)} | SN: {serial}
          </div>
        </div>
      </div>

      <div>
        <div className="detail-label detail-label-spaced">FORENSIC RISK / POLICY DIAGNOSTIC</div>
        <p className="detail-diagnostic-box">{reason}</p>
      </div>

      {scanErrors.length > 0 ? (
        <div className="inline-warning-banner" role="alert">
          <AlertTriangle size={16} aria-hidden="true" />
          <div className="inline-banner-copy">
            <strong>Storage Scan Errors Reported ({scanErrors.length})</strong>
            <span>
              {scanErrors
                .map((e) => `${e.path || "volume"}: ${e.error || e.threat || "Access error"}`)
                .join("; ")}
            </span>
          </div>
        </div>
      ) : null}

      {scanEv || latestScanSummary || primaryVolume ? (
        <div className="detail-section-block">
          <div className="detail-section-head">
            <div className="detail-label">
              STORAGE MALWARE TELEMETRY ({primaryVolume || "USB Volume"})
            </div>
            {primaryVolume ? (
              <button
                type="button"
                className="btn-secondary btn-sm"
                disabled={busyAction}
                onClick={async () => {
                  setBusyAction(true);
                  setActionError(null);
                  try {
                    await onRescanVolume(primaryVolume, deviceId);
                  } catch (err) {
                    setActionError(err instanceof Error ? err.message : "Rescan failed");
                  } finally {
                    setBusyAction(false);
                  }
                }}
              >
                <ScanSearch size={13} aria-hidden="true" />
                <span>Rescan Volume</span>
              </button>
            ) : null}
          </div>

          <div className="detail-section-body">
            {scanEv || latestScanSummary ? (
              <div className="detail-summary-line tabular-num">
                Files Scanned:{" "}
                <strong>
                  {Number(latestScanSummary?.files_scanned ?? scanDetails.files_scanned ?? 0)}
                </strong>{" "}
                &nbsp;|&nbsp; Max Risk Score:{" "}
                <strong>
                  {Number(latestScanSummary?.max_risk_score ?? scanDetails.max_risk_score ?? 0)} /
                  100
                </strong>{" "}
                &nbsp;|&nbsp; Flagged:{" "}
                <strong>
                  {Number(latestScanSummary?.flagged_count ?? scanDetails.flagged_count ?? 0)}
                </strong>
              </div>
            ) : (
              <div className="field-hint">
                Storage volume {primaryVolume} has not been scanned yet. Click Rescan Volume to
                inspect files.
              </div>
            )}
          </div>

          {analyzedList.length > 0 ? (
            <section className="table-responsive" aria-label="Volume files">
              <table className="detail-factor-table">
                <thead>
                  <tr>
                    <th scope="col">File</th>
                    <th scope="col">Magic Type</th>
                    <th scope="col">Entropy</th>
                    <th scope="col">Risk Score</th>
                    <th scope="col" className="col-align-right">
                      Details
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {analyzedList.slice(0, 12).map((f, idx) => (
                    <tr key={`${f.path}-${idx}`}>
                      <td>
                        <strong>{f.path}</strong>{" "}
                        <span className="file-sub-meta">({formatBytes(getFileSizeBytes(f))})</span>
                      </td>
                      <td>{f.file_type || f.metadata?.magic_type || "Unclassified Binary"}</td>
                      <td className="tabular-num">{Number(f.entropy ?? 0).toFixed(2)} b/B</td>
                      <td className="tabular-num">
                        <strong>{Number(f.risk_score ?? 0)}/100</strong>
                      </td>
                      <td className="col-align-right">
                        <button
                          type="button"
                          className="btn-table-inspect"
                          onClick={() =>
                            onInspectFile({
                              ...f,
                              volume_path: primaryVolume || f.volume_path,
                              device_id: deviceId,
                            })
                          }
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          ) : null}
        </div>
      ) : null}

      <div>
        <div className="detail-label detail-label-spaced">
          RAW TELEMETRY RECORD (
          {loadingEvents
            ? "Loading..."
            : `${deviceEvents.length} EVENT${deviceEvents.length === 1 ? "" : "S"}`}
          )
        </div>
        <pre className="detail-json-box">
          {JSON.stringify(
            deviceEvents.length > 0 ? deviceEvents : [{ device_id: deviceId }],
            null,
            2,
          )}
        </pre>
      </div>
    </ModalDialog>
  );
}
