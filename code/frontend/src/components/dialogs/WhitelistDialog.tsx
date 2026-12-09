import { AlertTriangle, CheckCircle2, RefreshCw, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { apiClient } from "../../api/client";
import type { SummaryDeviceItem, WhitelistEntry } from "../../types/api";
import { extractParam, extractSerial, formatHex, resolveDeviceCategory } from "../../utils/format";
import { DeviceIcon } from "../DeviceIcon";
import { ModalDialog } from "../ModalDialog";

export interface WhitelistPrefill {
  deviceId?: string;
  name?: string;
  vendorId?: string;
  productId?: string;
  serialNumber?: string;
  deviceClass?: string;
}

interface ConnectedPickerItem {
  device_id: string;
  name: string;
  vendor_id: string;
  product_id: string;
  serial_number: string;
  device_type: string;
  device_class: string;
}

interface WhitelistDialogProps {
  open: boolean;
  prefill: WhitelistPrefill | null;
  whitelist: WhitelistEntry[];
  summaryDevices: SummaryDeviceItem[];
  onClose: () => void;
  onSubmitWhitelist: (entry: WhitelistEntry) => Promise<void>;
}

export function WhitelistDialog({
  open,
  prefill,
  whitelist,
  summaryDevices,
  onClose,
  onSubmitWhitelist,
}: WhitelistDialogProps) {
  const [mode, setMode] = useState<"connected" | "manual">("connected");
  const [connectedList, setConnectedList] = useState<ConnectedPickerItem[]>([]);
  const [loadingConnected, setLoadingConnected] = useState(false);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [vid, setVid] = useState("");
  const [pid, setPid] = useState("");
  const [serialNumber, setSerialNumber] = useState("");
  const [deviceId, setDeviceId] = useState("");
  const [deviceClass, setDeviceClass] = useState("");
  const [notes, setNotes] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const switcherRef = useRef<HTMLDivElement>(null);
  const gliderRef = useRef<HTMLSpanElement>(null);
  const formId = useId();

  // Background polls replace `whitelist` / `summaryDevices` / `prefill` with new array
  // references every ~12 s. They are read through refs so they never re-trigger form
  // initialization (NEW-06: typed values used to be wiped on every poll).
  const summaryDevicesRef = useRef(summaryDevices);
  summaryDevicesRef.current = summaryDevices;
  const whitelistRef = useRef(whitelist);
  whitelistRef.current = whitelist;
  const prefillRef = useRef(prefill);
  prefillRef.current = prefill;
  /** Operator edited a field since the last explicit device pick. */
  const dirtyRef = useRef(false);
  /** Monotonic token: stale connected-device scans must not apply their results. */
  const loadSeqRef = useRef(0);
  const modeRef = useRef(mode);
  modeRef.current = mode;
  const selectedRef = useRef(selectedDeviceId);
  selectedRef.current = selectedDeviceId;
  const wasOpenRef = useRef(false);

  const markDirty = () => {
    dirtyRef.current = true;
  };

  const isDeviceWhitelisted = useCallback(
    (dev: ConnectedPickerItem) =>
      whitelist.some((entry) => {
        const serialMatch =
          entry.serial_number &&
          dev.serial_number &&
          entry.serial_number.toLowerCase() === dev.serial_number.toLowerCase();
        const vidMatch =
          entry.vendor_id &&
          dev.vendor_id &&
          entry.vendor_id.toUpperCase() === dev.vendor_id.toUpperCase();
        const pidMatch =
          entry.product_id &&
          dev.product_id &&
          entry.product_id.toUpperCase() === dev.product_id.toUpperCase();
        const idMatch =
          entry.device_id &&
          dev.device_id &&
          entry.device_id.toLowerCase() === dev.device_id.toLowerCase();
        return Boolean(
          idMatch ||
            (serialMatch && (!entry.vendor_id || vidMatch) && (!entry.product_id || pidMatch)),
        );
      }),
    [whitelist],
  );

  /** Explicit operator pick (or first auto-selection of a pristine form). */
  const applyDevice = useCallback((dev: ConnectedPickerItem) => {
    dirtyRef.current = false;
    setSelectedDeviceId(dev.device_id);
    setName(dev.name || dev.device_id);
    setVid(dev.vendor_id.slice(0, 4));
    setPid(dev.product_id.slice(0, 4));
    setSerialNumber(dev.serial_number || "");
    setDeviceId(dev.device_id);
    setDeviceClass(dev.device_class || dev.device_type || "");
  }, []);

  const loadConnected = useCallback(
    async (preferredId?: string) => {
      const seq = ++loadSeqRef.current;
      setLoadingConnected(true);
      const items: ConnectedPickerItem[] = [];
      const seen = new Set<string>();
      try {
        const live = await apiClient.listConnectedDevices();
        if (seq !== loadSeqRef.current) return;
        for (const item of live) {
          const det = item.details ?? {};
          const id = item.device_id || String(det.pnp_device_id ?? "");
          if (!id || seen.has(id)) continue;
          seen.add(id);
          items.push({
            device_id: id,
            name: String(det.name ?? det.friendly_name ?? id),
            vendor_id: String(det.vendor_id ?? extractParam(id, "VID_")),
            product_id: String(det.product_id ?? extractParam(id, "PID_")),
            serial_number: String(det.serial_number ?? extractSerial(id) ?? ""),
            device_type: String(det.device_type ?? ""),
            device_class: String(det.device_class ?? ""),
          });
        }
      } catch {
        // Fall back to summary connected devices
      }
      if (seq !== loadSeqRef.current) return;

      if (items.length === 0) {
        for (const sd of summaryDevicesRef.current) {
          if (sd.is_disconnected || seen.has(sd.device_id)) continue;
          seen.add(sd.device_id);
          items.push({
            device_id: sd.device_id,
            name: sd.name,
            vendor_id: sd.vendor_id === "N/A" ? "" : sd.vendor_id.replace(/^0x/i, ""),
            product_id: sd.product_id === "N/A" ? "" : sd.product_id.replace(/^0x/i, ""),
            serial_number: sd.serial_number === "N/A" ? "" : sd.serial_number,
            device_type: sd.device_type,
            device_class: sd.device_type,
          });
        }
      }

      setConnectedList(items);
      setLoadingConnected(false);

      // Never overwrite what the operator typed, and only auto-fill while the
      // operator is still in "connected" mode.
      if (dirtyRef.current || modeRef.current !== "connected") return;
      const wanted = preferredId ?? selectedRef.current ?? undefined;
      if (wanted) {
        const match = items.find((d) => d.device_id.toLowerCase() === wanted.toLowerCase());
        if (match) {
          applyDevice(match);
          return;
        }
      }
      if (items.length > 0 && !prefillRef.current && selectedRef.current === null) {
        const firstUntrusted = items.find((d) => !isDeviceWhitelistedRef.current(d));
        const chosen = firstUntrusted ?? items[0];
        if (chosen) applyDevice(chosen);
      }
    },
    [applyDevice],
  );
  const isDeviceWhitelistedRef = useRef(isDeviceWhitelisted);
  isDeviceWhitelistedRef.current = isDeviceWhitelisted;

  // Form initialization runs only on the closed -> open transition.
  useEffect(() => {
    if (!open) {
      wasOpenRef.current = false;
      loadSeqRef.current += 1; // drop any scan still in flight
      return;
    }
    if (wasOpenRef.current) return;
    wasOpenRef.current = true;
    dirtyRef.current = false;
    setErrorMsg(null);
    setNotes("");
    const initial = prefillRef.current;
    if (initial && (initial.serialNumber || initial.vendorId || initial.name)) {
      setMode("manual");
      modeRef.current = "manual";
      setName(initial.name ?? "");
      setVid((initial.vendorId ?? "").slice(0, 4));
      setPid((initial.productId ?? "").slice(0, 4));
      setSerialNumber(initial.serialNumber ?? "");
      setDeviceId(initial.deviceId ?? "");
      setDeviceClass(initial.deviceClass ?? "");
      setSelectedDeviceId(initial.deviceId ?? null);
      selectedRef.current = initial.deviceId ?? null;
      void loadConnected(initial.deviceId);
    } else {
      setMode("connected");
      modeRef.current = "connected";
      setName("");
      setVid("");
      setPid("");
      setSerialNumber("");
      setDeviceId("");
      setDeviceClass("");
      setSelectedDeviceId(null);
      selectedRef.current = null;
      void loadConnected();
    }
  }, [open, loadConnected]);

  // Segmented-control glider: measured after layout and re-measured whenever the
  // switcher resizes (the native dialog is still display:none during the first
  // layout effect, which used to leave the glider at width 0).
  useLayoutEffect(() => {
    if (!open) return;
    const container = switcherRef.current;
    const glider = gliderRef.current;
    if (!container || !glider) return;
    const sync = () => {
      const activeBtn = container.querySelector<HTMLButtonElement>(`[data-wl-mode="${mode}"]`);
      if (!activeBtn || activeBtn.offsetWidth === 0) {
        glider.style.opacity = "0";
        return;
      }
      glider.style.opacity = "1";
      glider.style.width = `${activeBtn.offsetWidth}px`;
      glider.style.transform = `translateX(${activeBtn.offsetLeft}px)`;
    };
    sync();
    const frame = window.requestAnimationFrame(sync);
    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(sync);
      observer.observe(container);
    }
    return () => {
      window.cancelAnimationFrame(frame);
      observer?.disconnect();
    };
  }, [mode, open]);

  const selectMode = (next: "connected" | "manual") => {
    setMode(next);
    modeRef.current = next;
    if (next === "connected") {
      if (connectedList.length === 0) {
        void loadConnected();
      } else if (!dirtyRef.current) {
        const chosen =
          connectedList.find((d) => d.device_id === selectedDeviceId) ?? connectedList[0];
        if (chosen) applyDevice(chosen);
      }
    }
  };

  const handleModeKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    const order: Array<"connected" | "manual"> = ["connected", "manual"];
    const idx = order.indexOf(mode);
    let next: "connected" | "manual" | null = null;
    if (event.key === "ArrowRight" || event.key === "ArrowDown")
      next = order[(idx + 1) % 2] ?? null;
    else if (event.key === "ArrowLeft" || event.key === "ArrowUp")
      next = order[(idx + 1) % 2] ?? null;
    else if (event.key === "Home") next = "connected";
    else if (event.key === "End") next = "manual";
    if (next) {
      event.preventDefault();
      selectMode(next);
      switcherRef.current?.querySelector<HTMLButtonElement>(`[data-wl-mode="${next}"]`)?.focus();
    }
  };

  const isOverlyBroad = !serialNumber.trim() && !deviceId.trim();

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setErrorMsg(null);

    const trimmedName = name.trim();
    const trimmedVid = vid.trim();
    const trimmedPid = pid.trim();
    const trimmedSerial = serialNumber.trim();
    const trimmedDevId = deviceId.trim();
    const trimmedClass = deviceClass.trim();

    if (!trimmedName) {
      setErrorMsg("Friendly Device Name is required.");
      return;
    }
    if (!trimmedSerial && !trimmedDevId && !(trimmedVid && trimmedPid)) {
      setErrorMsg("Provide a Hardware Serial Number, exact Device ID, or Vendor+Product ID pair.");
      return;
    }

    setSubmitting(true);
    try {
      await onSubmitWhitelist({
        name: trimmedName,
        vendor_id: trimmedVid || null,
        product_id: trimmedPid || null,
        serial_number: trimmedSerial || null,
        device_id: trimmedDevId || null,
        device_class: trimmedClass || null,
        notes: notes.trim(),
      });
      onClose();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to authorize device");
    } finally {
      setSubmitting(false);
    }
  };

  const footer = (
    <>
      <button type="button" className="btn-secondary btn-sm" onClick={onClose}>
        Cancel
      </button>
      <button
        type="submit"
        form={formId}
        className="btn-primary btn-sm"
        id="submit-whitelist-btn"
        disabled={submitting}
      >
        {submitting ? "Authorizing..." : "Authorize Device"}
      </button>
    </>
  );

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Add Trusted Device"
      size="wide"
      icon={<ShieldCheck size={18} className="modal-icon-loden" aria-hidden="true" />}
      footer={footer}
    >
      <form id={formId} onSubmit={handleSubmit} className="wl-form-stack">
        <div className="modal-mode-bar">
          <div
            ref={switcherRef}
            className="audit-tab-switcher has-glider"
            role="tablist"
            aria-label="Device input mode"
            onKeyDown={handleModeKeyDown}
          >
            <span ref={gliderRef} className="seg-glider" aria-hidden="true" />
            <button
              type="button"
              role="tab"
              id="wl-mode-connected-btn"
              data-wl-mode="connected"
              aria-selected={mode === "connected"}
              aria-controls="wl-connected-section"
              tabIndex={mode === "connected" ? 0 : -1}
              className={`btn-audit-tab ${mode === "connected" ? "active" : ""}`.trim()}
              onClick={() => selectMode("connected")}
            >
              Select Connected Device
            </button>
            <button
              type="button"
              role="tab"
              id="wl-mode-manual-btn"
              data-wl-mode="manual"
              aria-selected={mode === "manual"}
              tabIndex={mode === "manual" ? 0 : -1}
              className={`btn-audit-tab ${mode === "manual" ? "active" : ""}`.trim()}
              onClick={() => selectMode("manual")}
            >
              Enter Manually
            </button>
          </div>

          {mode === "connected" ? (
            <button
              type="button"
              className="btn-secondary btn-sm"
              id="wl-refresh-connected-btn"
              onClick={() => void loadConnected(selectedDeviceId ?? undefined)}
            >
              <RefreshCw size={13} aria-hidden="true" />
              <span>Rescan USB</span>
            </button>
          ) : null}
        </div>

        {mode === "connected" ? (
          <div id="wl-connected-section" className="wl-connected-section">
            <div className="field-hint">
              Choose an attached USB device below to auto-populate its hardware fingerprint:
            </div>
            <ul
              className="wl-device-picker"
              id="wl-device-picker"
              aria-label="Connected USB devices"
            >
              {loadingConnected ? (
                <li className="wl-picker-empty">Scanning attached USB devices...</li>
              ) : connectedList.length === 0 ? (
                <li className="wl-picker-empty">
                  <span>No live USB devices returned by host scan.</span>
                  <button
                    type="button"
                    className="btn-secondary btn-sm"
                    onClick={() => selectMode("manual")}
                  >
                    Switch to Manual Entry
                  </button>
                </li>
              ) : (
                connectedList.map((dev) => {
                  const selected = selectedDeviceId === dev.device_id;
                  const trusted = isDeviceWhitelisted(dev);
                  const cat = resolveDeviceCategory(dev.name, dev.device_class, dev.device_type);
                  return (
                    <li key={dev.device_id}>
                      <button
                        type="button"
                        aria-pressed={selected}
                        className={`wl-device-option ${selected ? "selected" : ""}`.trim()}
                        onClick={() => applyDevice(dev)}
                      >
                        <div className="wl-device-option-left">
                          <div className={`device-category-icon ${cat.colorClass}`}>
                            <DeviceIcon kind={cat.icon} size={15} />
                          </div>
                          <div className="wl-device-option-meta">
                            <span className="wl-device-option-name">{dev.name}</span>
                            <span className="wl-device-option-ids">
                              VID: {formatHex(dev.vendor_id)} | PID: {formatHex(dev.product_id)} |
                              SN: {dev.serial_number || "N/A"}
                            </span>
                          </div>
                        </div>
                        <div className="wl-device-option-right">
                          {trusted ? (
                            <span className="badge-status badge-safe">Trusted</span>
                          ) : null}
                          {selected ? (
                            <span className="wl-device-check">
                              <CheckCircle2 size={16} aria-hidden="true" />
                            </span>
                          ) : null}
                        </div>
                      </button>
                    </li>
                  );
                })
              )}
            </ul>
          </div>
        ) : null}

        {isOverlyBroad ? (
          <div className="inline-warning-banner" role="alert">
            <AlertTriangle size={16} aria-hidden="true" />
            <div className="inline-banner-copy">
              <strong>Broad Whitelist Rule Warning</strong>
              <span>
                No Serial Number or exact Device ID is specified. Rules matching only Vendor/Product
                ID will trust ANY clone or BadUSB hardware spoofing those IDs.
              </span>
            </div>
          </div>
        ) : null}

        {errorMsg ? (
          <div className="inline-danger-banner" role="alert">
            <AlertTriangle size={16} aria-hidden="true" />
            <div className="inline-banner-copy">
              <strong>Validation Error</strong>
              <span>{errorMsg}</span>
            </div>
          </div>
        ) : null}

        <div className="wl-fields-section">
          <div className="form-field">
            <label htmlFor="wl-name" className="form-label">
              Friendly Device Name *
            </label>
            <input
              id="wl-name"
              type="text"
              className="form-input"
              placeholder="e.g. SanDisk Ultra USB 3.0"
              value={name}
              onChange={(e) => {
                markDirty();
                setName(e.target.value);
              }}
              required
            />
          </div>

          <div className="form-row-2">
            <div className="form-field">
              <label htmlFor="wl-vid" className="form-label">
                Vendor ID (VID)
              </label>
              <input
                id="wl-vid"
                type="text"
                className="form-input tabular-num"
                placeholder="e.g. 0781"
                maxLength={4}
                readOnly={mode === "connected"}
                value={vid}
                onChange={(e) => {
                  markDirty();
                  setVid(e.target.value);
                }}
              />
            </div>

            <div className="form-field">
              <label htmlFor="wl-pid" className="form-label">
                Product ID (PID)
              </label>
              <input
                id="wl-pid"
                type="text"
                className="form-input tabular-num"
                placeholder="e.g. 5581"
                maxLength={4}
                readOnly={mode === "connected"}
                value={pid}
                onChange={(e) => {
                  markDirty();
                  setPid(e.target.value);
                }}
              />
            </div>
          </div>

          <div className="form-row-2">
            <div className="form-field">
              <label htmlFor="wl-serial" className="form-label">
                Hardware Serial Number (Recommended)
              </label>
              <input
                id="wl-serial"
                type="text"
                className="form-input tabular-num"
                placeholder="e.g. 4C530001234567"
                readOnly={mode === "connected"}
                value={serialNumber}
                onChange={(e) => {
                  markDirty();
                  setSerialNumber(e.target.value);
                }}
              />
            </div>

            <div className="form-field">
              <label htmlFor="wl-device-class" className="form-label">
                Device Class (Optional)
              </label>
              <input
                id="wl-device-class"
                type="text"
                className="form-input"
                placeholder="e.g. USB Mass Storage Drive"
                value={deviceClass}
                onChange={(e) => {
                  markDirty();
                  setDeviceClass(e.target.value);
                }}
              />
            </div>
          </div>

          <div className="form-field">
            <label htmlFor="wl-device-id" className="form-label">
              Exact PnP / Sysfs Device ID (Optional)
            </label>
            <input
              id="wl-device-id"
              type="text"
              className="form-input mono-cell"
              placeholder="e.g. USB\\VID_0781&PID_5581\\4C530001234567"
              readOnly={mode === "connected"}
              value={deviceId}
              onChange={(e) => {
                markDirty();
                setDeviceId(e.target.value);
              }}
            />
          </div>

          <div className="form-field">
            <label htmlFor="wl-notes" className="form-label">
              Authorization Notes
            </label>
            <textarea
              id="wl-notes"
              className="form-textarea"
              rows={2}
              placeholder="Optional justification (e.g. Personal backup flash drive)"
              value={notes}
              onChange={(e) => {
                markDirty();
                setNotes(e.target.value);
              }}
            />
          </div>
        </div>
      </form>
    </ModalDialog>
  );
}
