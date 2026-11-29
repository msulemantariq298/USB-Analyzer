# USB Analyzer — Endpoint Hardware Defense & Malware Inspection Console

Real-time endpoint USB security monitoring, removable storage malware analysis, BadUSB keystroke-injection defense, and zero-trust policy enforcement for **Windows** and **Linux**, powered by a FastAPI backend, WAL-mode SQLite store, WebSocket telemetry stream, and a layered local web console.

---

## 1. The Problem

Removable USB peripherals are one of the highest-risk physical attack vectors on modern endpoints:

1. **BadUSB / HID Keystroke Injection**: Programmable microcontrollers (e.g., Digispark, Teensy, Rubber Ducky) impersonate trusted keyboards and inject malicious shell commands at superhuman typing speeds (`>100 chars/sec`) within seconds of insertion.
2. **Infected Removable Media**: USB flash drives carry worms, ransomware droppers, `autorun.inf` payloads, double-extension masquerades (`invoice.pdf.exe`), RTLO-spoofed filenames, and disguised executables (e.g., PE binaries renamed to `.pdf` or `.jpg`).
3. **Spoofed Hardware Identities**: Malicious devices clone legitimate corporate Vendor/Product IDs (`VID:PID`) to bypass naive allowlists.
4. **Lack of Real-Time Visibility**: Standard OS tools do not give operators an immediate, unified forensic view of connected USB hardware, file-level entropy/YARA indicators, and one-click containment.

---

## 2. Our Solution

**USB Analyzer** acts as a continuous, zero-trust endpoint defense layer:

- **Hardware Fingerprinting & Spoof Detection**: Extracts `VID`, `PID`, serial number, PNP device class, and USB interfaces on attach; flags cloned `VID:PID` pairs with mismatched serial numbers.
- **USB Storage Malware Analyzer (`0–100` Risk Score)**:
  - **Cryptographic Digests & IOC Matching**: Single-pass `SHA-256` and `MD5` hashing checked against known malware IOCs (`malware_hashes.txt`).
  - **Magic-Byte Signature & PE Header Verification**: Detects disguised executables and extension/signature mismatches, double extensions, and RTLO Unicode spoofing.
  - **Shannon Entropy (`0.00–8.00` b/B)**: Identifies packed, encrypted, or obfuscated payloads and scripts.
  - **YARA Signature Engine**: Evaluates custom rules (`usb_malware.yar`) for `autorun.inf` abuse, PowerShell download cradles, encoded commands, and ransomware extortion indicators.
- **BadUSB / HID Cadence Detector**: Monitors keystroke timing intervals across sliding windows to detect robotic injection cadence and isolate offending HID interfaces.
- **Zero-Trust Policy Engine**: Supports **Enforce** mode (active port/device disabling via Windows `pnputil` or Linux `sysfs`) and **Audit Only** mode, with interactive **Allow** / **Block** / **Whitelist** controls.
- **Real-Time Web Console & Styled In-App Notifications**:
  - 5-layer Bento UI (**Horchata Cream / Loden Green / Pachino Red**) with **Device Posture** ring & **Safe Ratio** analytics, **Hardware & File Inspection** (`Devices`, `Event Log`, `Files`), **Activity Timeline**, **Whitelist & Policy**, and **MITRE ATT&CK Threat Matrix**.
  - Live WebSocket in-app notification cards with **Inspect**, **Allow**, and **Block** triage actions.
  - **Forensic Exports**: UTF-8 CSV audit exports and zero-dependency vector **PDF Incident Reports**.

---

## 3. System Architecture

```text
  Physical USB Attach / Storage Volume Mount / HID Input
                          │
                          ▼
  ┌────────────────────────────────────────────────────────┐
  │   Background Monitor Agent (Windows WMI / Linux sysfs) │
  │   ├─ Hardware Fingerprinting (VID, PID, Serial, Class) │
  │   ├─ BadUSB HID Cadence Detector (timing & burst rate) │
  │   └─ Storage Scanner (SHA-256/MD5, Magic, Entropy,     │
  │                       YARA Rules, Risk Scoring 0–100)  │
  └───────────────────────┬────────────────────────────────┘
                          │
                          ▼
  ┌────────────────────────────────────────────────────────┐
  │   Zero-Trust Policy Engine                             │
  │   ├─ Whitelist Lookup (Serial + VID:PID + Spoof Check) │
  │   └─ Enforcement (pnputil / sysfs isolate or Audit)    │
  └───────────────────────┬────────────────────────────────┘
                          │
                          ▼
  ┌────────────────────────────────────────────────────────┐
  │   FastAPI Server + SQLite (WAL Mode) + WebSockets      │
  │   ├─ REST API (/api/v1/events, /storage, /policy)      │
  │   ├─ WebSocket Stream (/api/v1/ws/telemetry)           │
  │   └─ Forensic Reports (/reports/events.csv & /pdf)     │
  └───────────────────────┬────────────────────────────────┘
                          │
                          ▼
  ┌────────────────────────────────────────────────────────┐
  │   Web Console (http://127.0.0.1:8000/)                 │
  │   ├─ Device Posture & 2×2 KPI Bento Overview           │
  │   ├─ Hardware & File Inspection + Forensic Drawer      │
  │   ├─ Activity Timeline & Whitelist / Policy Controls   │
  │   └─ Real-Time Styled In-App Notification Cards        │
  └────────────────────────────────────────────────────────┘
```

---

## 4. Technologies Used

| Layer | Technologies |
| :--- | :--- |
| **Backend & API** | Python 3.12+, FastAPI, Uvicorn, Pydantic, WebSockets, `httpx` |
| **Persistence** | SQLite 3 with **WAL (`Write-Ahead Logging`)** mode & indexed queries |
| **Threat & Malware Engine** | `yara-python`, SHA-256 / MD5 hashing, Shannon Entropy, Magic-Byte & PE/COFF inspection |
| **OS Hardware Integration** | Windows WMI (`wmi`, `pywin32`), `pnputil` port isolation; Linux `pyudev` / `sysfs` |
| **Frontend Console** | Semantic HTML5, 5-Layer CSS Design System (`Montserrat`), Vanilla ES6+ JavaScript, `Chart.js`, `Lucide` Icons |
| **Reporting & Testing** | Custom Zero-Dependency Vector PDF Generator, CSV Exporter, `pytest` |

---

## 5. Project Structure

```text
USB Analyzer/
├── start_usb_analyzer.bat          # Starts background API + monitor & opens dashboard
├── stop_usb_analyzer.bat           # Gracefully stops background API + monitor processes
├── README.md                       # Complete project documentation
├── data/                           # Runtime SQLite database (WAL) & service PIDs
└── code/
    ├── pyproject.toml              # Package metadata & test configuration
    ├── usb_analyzer/
    │   ├── service.py              # Background service lifecycle manager
    │   ├── api/
    │   │   ├── main.py             # FastAPI endpoints, WebSocket stream & static host
    │   │   └── static/             # Frontend console (index.html, styles.css, app.js)
    │   ├── core/
    │   │   ├── config.py           # Environment & database path configuration
    │   │   ├── database.py         # WAL-mode SQLite event store
    │   │   ├── events.py           # DeviceEvent & EventSeverity models
    │   │   └── windows_notifier.py # In-app WebSocket notification dispatcher
    │   ├── device_monitor/         # Windows WMI, Linux udev, & hardware fingerprinting
    │   ├── hid_detector/           # BadUSB keystroke-injection cadence detector
    │   ├── policy/                 # Zero-trust policy engine, whitelist store & enforcer
    │   ├── reports/                # Forensic CSV & vector PDF incident report builders
    │   └── storage_scanner/        # Static analyzer, scanner, YARA rules & IOC hashes
    └── tests/                      # Automated pytest suite
```

---

## 6. Quick Start

### Prerequisites
- **Python 3.12+**
- Virtual environment at `.\venv` with project dependencies installed (`pip install -e ./code[dev]`).
- *(Optional for active hardware port disabling on Windows)*: Run terminal as **Administrator** when using **Enforce** mode.

### Start the Application
Double-click or run:
```powershell
.\start_usb_analyzer.bat
```
This launches the FastAPI server (`http://127.0.0.1:8000/`), starts the background hardware device monitor, and opens the dashboard in your default browser.

### Stop the Application
Double-click or run:
```powershell
.\stop_usb_analyzer.bat
```

### Run Automated Tests
```powershell
.\venv\Scripts\python.exe -m pytest code/tests
```
