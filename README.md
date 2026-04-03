# NetProbe — Advanced Port Scanner

## Documentation

**File:** `portscanergui.py`
**Language:** Python 3.10+
**GUI Framework:** Tkinter / ttk
**Lines of Code:** 835

---

## 1. Program Overview

NetProbe is a multi-threaded TCP port scanner with a graphical user interface built on Python's `tkinter` and `ttk` libraries. It allows users to scan a target host for open TCP ports, optionally grab service banners, and export the results in multiple formats.

### Key Capabilities

| Capability | Description |
|---|---|
| **Multi-threaded scanning** | Configurable thread pool (default 500) using semaphore-controlled concurrency |
| **Banner grabbing** | Optional per-scan feature that attempts to read service identification strings from open ports |
| **Port presets** | Quick-select presets: Top 20, Top 100, Well-Known (1–1023), All (1–65535), or Custom |
| **Adjustable parameters** | Per-scan timeout and thread count configuration |
| **Export** | Save results as plain text (`.txt`), comma-separated values (`.csv`), or JSON (`.json`) |
| **Sortable results table** | Click column headers to sort by Port, Service, or Banner |
| **Live statistics** | Real-time display of total ports, open count, closed count, and scan rate (ports/s) |
| **Context menu** | Right-click on any result row to copy port, copy full row, or remove the entry |
| **Keyboard shortcuts** | `Ctrl+Enter` to scan, `Esc` to stop, `Ctrl+S` to save |
| **Dark theme** | Modern "Tokyo Night"-inspired colour palette applied to all widgets |
| **Graceful shutdown** | Signals all worker threads to stop and waits before closing the window |

---

## 2. Dependencies

All dependencies are from the Python standard library. **No third-party packages are required.**

| Module | Purpose |
|---|---|
| `socket` | TCP connection attempts and hostname resolution |
| `threading` | Worker threads, semaphore, lock, and event for concurrency control |
| `time` | Elapsed-time tracking and timestamps |
| `queue` | Thread-safe communication between scanner workers and the GUI event loop |
| `sys` | Platform detection for Windows-specific DPI and console setup |
| `json` | JSON export serialisation |
| `csv` | CSV export writing |
| `io` | (Imported but unused — likely reserved for future in-memory stream work) |
| `tkinter` / `ttk` | GUI framework |
| `datetime` | Human-readable timestamps in exports and scan history |
| `ctypes` | (Windows only) DPI awareness and console mode configuration |

---

## 3. Architecture

The program follows a **producer–consumer** pattern:

1. **Producer** — The `PortScanner.run()` method spawns one thread per port. Each thread attempts a TCP connect, optionally grabs a banner, and pushes a result message onto a thread-safe `queue.Queue`.
2. **Consumer** — The `ScannerGUI._poll_results()` method is scheduled on the Tkinter event loop via `after()`. It drains up to 200 messages per tick from the queue and updates the UI widgets accordingly.

Concurrency is bounded by a `threading.Semaphore` initialised to the configured thread count. A `threading.Event` (`_stop_event`) is used to signal early termination.

### Data Flow

```
User clicks "Start Scan"
        │
        ▼
ScannerGUI.start_scan()
  ├─ Validates inputs (target, ports, timeout, threads)
  ├─ Resolves hostname → IP via socket.gethostbyname()
  ├─ Creates PortScanner instance
  ├─ Spawns scanner thread (PortScanner.run)
  └─ Schedules _poll_results() on Tkinter event loop
        │
        ▼
PortScanner.run()
  ├─ For each port in range:
  │     sem.acquire()  →  spawn _worker_wrapper thread
  │     └─ _scan_port(port)
  │           ├─ socket.connect_ex()
  │           ├─ (if open & banner enabled) _grab_banner()
  │           └─ result_queue.put(message)
  └─ After all threads join: result_queue.put("done")
        │
        ▼
ScannerGUI._poll_results()  [runs on Tk main thread]
  ├─ Reads messages from result_queue
  ├─ "open"     → inserts row into Treeview
  ├─ "progress" → updates progress bar and stats labels
  ├─ "error"    → (logged silently, no UI feedback)
  └─ "done"     → finalises UI, records to scan_history
```

---

## 4. Constants & Configuration

### 4.1 Colour Palette (`COLORS` dict)

A Tokyo Night-inspired dark theme palette used by the `apply_dark_theme()` function.

| Key | Hex Value | Usage |
|---|---|---|
| `bg_dark` | `#1a1b26` | Primary background |
| `bg_mid` | `#24283b` | Treeview background, secondary panels |
| `bg_light` | `#2f3347` | Alternate rows, button backgrounds |
| `bg_entry` | `#1f2233` | Input field backgrounds |
| `fg` | `#c0caf5` | Default text colour |
| `fg_dim` | `#565f89` | Subdued/stats text |
| `fg_bright` | `#e0e6ff` | Highlighted/selected text |
| `accent` | `#7aa2f7` | Primary accent (buttons, headings, highlights) |
| `accent_hover` | `#89b4fa` | Accent buttons on hover |
| `green` | `#9ece6a` | Success indicators |
| `red` | `#f7768e` | Stop/danger button, error states |
| `orange` | `#ff9e64` | Warning indicators |
| `yellow` | `#e0af68` | Caution indicators |
| `purple` | `#bb9af7` | Decorative accent |
| `border` | `#3b4261` | Widget borders |
| `selection` | `#33467c` | Selected row highlight |

### 4.2 Service Map (`COMMON_PORTS` dict)

Maps 44 well-known port numbers to their service names. Used to label open ports in scan results. Examples:

| Port | Service |
|---|---|
| 22 | SSH |
| 80 | HTTP |
| 443 | HTTPS |
| 3306 | MySQL |
| 3389 | RDP |
| 5432 | PostgreSQL |
| 6379 | Redis |
| 27017 | MongoDB |

Ports not in this map are labelled **"Unknown"**.

### 4.3 Port Presets (`PORT_PRESETS` dict)

| Preset Name | Value | Behaviour |
|---|---|---|
| `Top 20` | List of 20 port numbers | Sets start/end to min/max of the list |
| `Top 100` | All keys from `COMMON_PORTS`, sorted | Sets start/end to min/max |
| `Well-Known (1-1023)` | Tuple `(1, 1023)` | Range scan |
| `All (1-65535)` | Tuple `(1, 65535)` | Full range scan |
| `Custom` | `None` | Leaves port fields editable by the user |

---

## 5. Class Reference

### 5.1 `PortScanner`

> **Location:** Lines 81–174
> **Purpose:** Threaded TCP port scanner engine (headless, no GUI dependency).

#### Constructor Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `target` | `str` | — | IP address or hostname to scan |
| `start_port` | `int` | — | First port in the scan range (inclusive) |
| `end_port` | `int` | — | Last port in the scan range (inclusive) |
| `timeout` | `float` | `0.5` | Socket connection timeout in seconds |
| `max_workers` | `int` | `500` | Maximum concurrent scanning threads |
| `grab_banner` | `bool` | `False` | Whether to attempt banner grabbing on open ports |

#### Instance Attributes

| Attribute | Type | Description |
|---|---|---|
| `total_ports` | `int` | Calculated count of ports to scan (`end - start + 1`) |
| `scanned_count` | `int` | Number of ports scanned so far (thread-safe via `_lock`) |
| `open_ports` | `list[tuple[int, str, str]]` | List of `(port, service_name, banner)` tuples |
| `result_queue` | `queue.Queue` | Thread-safe queue for passing results to the GUI |

#### Methods

| Method | Description |
|---|---|
| `stop()` | Sets the internal stop event, signalling all workers to abort |
| `stopped` (property) | Returns `True` if the stop event has been set |
| `resolve_target() → str` | Resolves the target hostname to an IP via `socket.gethostbyname()` |
| `run()` | Main entry point — spawns worker threads, waits for completion, sends "done" message |

#### Queue Message Format

All messages placed on `result_queue` are 4-tuples:

| Message Type | Fields | Meaning |
|---|---|---|
| `("open", port, service, banner)` | Port number, service name, banner text | An open port was found |
| `("progress", scanned_count, total, "")` | Current count, total count | Progress update |
| `("error", port, error_msg, "")` | Port number, exception string | A scan attempt errored |
| `("done", None, None, None)` | — | Scan complete |

#### Banner Grabbing Logic

When `grab_banner` is enabled, the scanner attempts to read a service banner from each open port:

- **HTTP ports** (80, 443, 8080, 8443): Sends `HEAD / HTTP/1.0\r\n\r\n` and reads the response.
- **SMTP ports** (25, 587, 465): Waits passively — SMTP servers send a banner on connect.
- **All other ports**: Sends `\r\n` as a nudge and reads up to 1024 bytes.
- Banners are truncated to 120 characters and only the first line is kept.

---

### 5.2 `ScannerGUI` (extends `tk.Tk`)

> **Location:** Lines 299–811
> **Purpose:** Main application window — handles all UI construction, user interaction, and result display.

#### Constructor Behaviour

1. Sets window title to `"⚡ NetProbe — Advanced Port Scanner"`, geometry to `960×680`, minimum size `860×600`.
2. Applies the dark theme via `apply_dark_theme()`.
3. Builds the entire UI (`_build_ui()`).
4. Binds keyboard shortcuts (`_bind_shortcuts()`).
5. Registers the `WM_DELETE_WINDOW` protocol for graceful shutdown.

#### Key Instance Attributes

| Attribute | Type | Description |
|---|---|---|
| `scanner` | `PortScanner \| None` | The currently active scanner instance |
| `scanner_thread` | `Thread \| None` | The thread running `scanner.run()` |
| `start_time` | `float \| None` | `time.time()` snapshot when the scan started |
| `poll_after_ms` | `int` | Interval (30 ms) between `_poll_results()` calls |
| `scan_history` | `list[dict]` | In-memory log of completed scans |

#### UI Layout (top to bottom)

| Section | Widget(s) | Purpose |
|---|---|---|
| **Title Bar** | Labels | App name + keyboard shortcut hints |
| **Scan Configuration** | LabelFrame containing entries, combobox, checkbox, buttons | Target, port range, preset selector, timeout, threads, banner toggle, Start/Stop buttons |
| **Status / Progress** | Label + Progressbar | Scan status text, elapsed time, progress bar |
| **Stats Row** | 4 × Label | Total ports, open count, closed count, scan rate |
| **Results Table** | Treeview + Scrollbar (3 columns: Port, Service, Banner) | Sortable list of discovered open ports |
| **Bottom Bar** | Clear button, Save button, result count label | Actions on completed results |

#### Important Methods

| Method | Description |
|---|---|
| `start_scan()` | Validates all inputs, resolves the target, creates a `PortScanner`, starts the scan thread, and begins polling |
| `stop_scan()` | Calls `scanner.stop()` to signal early termination |
| `clear_results()` | Resets the Treeview, progress bar, status labels, and statistics back to idle state |
| `_poll_results()` | Drains up to 200 messages from the scanner's queue per tick and updates all UI elements |
| `_update_elapsed()` | Recursively scheduled (every 200 ms) to update the elapsed-time display while a scan is running |
| `_sort_tree(col, reverse)` | Sorts the Treeview by the given column; port column uses integer sorting, others use case-insensitive string sorting |
| `_show_context_menu(event)` | Displays the right-click context menu on a Treeview row |
| `_copy_port()` | Copies the selected row's port number to the system clipboard |
| `_copy_row()` | Copies the selected row as `"Port X (Service) — Banner"` to the clipboard |
| `_remove_selected()` | Deletes the selected row(s) from the Treeview |
| `_save_dialog()` | Opens a save-file dialog and dispatches to the appropriate export method |
| `_save_txt(path, ports)` | Writes a formatted plain-text report |
| `_save_csv(path, ports)` | Writes a CSV with headers `Port, Service, Banner` |
| `_save_json(path, ports)` | Writes structured JSON including target, range, timestamp, and port details |
| `_on_close()` | Stops the scanner, joins the thread (1 s timeout), and destroys the window |

---

## 6. Theme System

The `apply_dark_theme(root)` function (lines 180–293) configures the `ttk.Style` using the `"clam"` base theme. It defines custom styles for:

| Style Name | Applied To |
|---|---|
| `TFrame` | All frames |
| `TLabelframe` / `TLabelframe.Label` | Bordered grouping frames |
| `TLabel` | Standard text labels |
| `Accent.TLabel` | Status text (accent-coloured) |
| `Stats.TLabel` | Statistics text (dimmed, smaller font) |
| `Title.TLabel` | App title (bright, 14pt bold) |
| `TEntry` | Text input fields |
| `TButton` | Standard buttons |
| `Accent.TButton` | Primary action button (Start Scan) |
| `Danger.TButton` | Destructive action button (Stop) |
| `pointed.Horizontal.TProgressbar` | Scan progress bar |
| `TCombobox` | Dropdown selector (presets) |
| `TCheckbutton` | Banner toggle checkbox |
| `Treeview` / `Treeview.Heading` | Results table and column headers |
| `Vertical.TScrollbar` | Results table scrollbar |

**Fonts used:**
- Body text: **Segoe UI** 10pt
- Results table: **Consolas** 10pt (monospaced for port numbers)
- Title: **Segoe UI** 14pt bold

---

## 7. Keyboard Shortcuts

| Shortcut | Action | Condition |
|---|---|---|
| `Ctrl+Enter` | Start scan | Always |
| `Enter` | Start scan | Only when focus is on an input field (target, start port, end port, timeout, threads) |
| `Escape` | Stop scan | Always |
| `Ctrl+S` | Save results | Always (shows dialog or info message if no results) |

---

## 8. Export Formats

### 8.1 Plain Text (`.txt`)

```
NetProbe Scan Results
============================================================
Target:    192.168.1.1
Range:     1–1024
Timestamp: 2026-04-03 16:45:00
============================================================

Port       Service            Banner
---------- ------------------ ------------------------------
22         SSH                OpenSSH_8.9p1
80         HTTP               HTTP/1.1 200 OK
443        HTTPS

Total open ports: 3
```

### 8.2 CSV (`.csv`)

```csv
Port,Service,Banner
22,SSH,OpenSSH_8.9p1
80,HTTP,HTTP/1.1 200 OK
443,HTTPS,
```

### 8.3 JSON (`.json`)

```json
{
  "target": "192.168.1.1",
  "range": "1-1024",
  "timestamp": "2026-04-03T16:45:00.123456",
  "total_open": 3,
  "ports": [
    {"port": 22, "service": "SSH", "banner": "OpenSSH_8.9p1"},
    {"port": 80, "service": "HTTP", "banner": "HTTP/1.1 200 OK"},
    {"port": 443, "service": "HTTPS", "banner": ""}
  ]
}
```

---

## 9. Entry Point & Platform Setup

The `main()` function (lines 817–830) is called when the script is run directly.

**Windows-specific setup** (guarded by `sys.platform.startswith("win")`):

1. **Console mode** — Enables ANSI/VT100 escape sequences via `kernel32.SetConsoleMode()`.
2. **DPI awareness** — Sets process DPI awareness to `1` (System DPI Aware) via `shcore.SetProcessDpiAwareness()` for crisp rendering on high-DPI displays.

Both calls are wrapped in a `try/except` to fail silently on systems where these APIs are unavailable.

---

## 10. How to Run

### Prerequisites

- Python **3.10** or newer (uses `X | Y` union type syntax)
- Tkinter must be available (included with standard Python installers on Windows and macOS; may need `python3-tk` on Linux)

### Launch

```bash
python portscanergui.py
```

### Usage Steps

1. Enter a target IP address or hostname in the **Target** field.
2. Select a port range preset or enter custom start/end ports.
3. Optionally adjust **Timeout** (seconds per port) and **Threads** (concurrent connections).
4. Optionally enable **Grab Banners** for service identification (increases scan time).
5. Click **▶ Start Scan** or press `Ctrl+Enter`.
6. Monitor progress via the status bar, progress bar, and live statistics.
7. When complete, click **💾 Save Results** or press `Ctrl+S` to export.

---

## 11. Scan History

Each completed scan is appended to `ScannerGUI.scan_history` as a dictionary:

```python
{
    "target": "192.168.1.1",
    "range": "1-1024",
    "open_ports": 3,
    "elapsed": "4.27s",
    "timestamp": "2026-04-03T16:45:00.123456"
}
```

> **Note:** Scan history is stored in-memory only and is lost when the application closes. It is not currently exposed in the UI but could be accessed programmatically or extended in a future version.

---

## 12. Thread Safety & Concurrency Model

| Mechanism | Purpose |
|---|---|
| `threading.Semaphore(max_workers)` | Caps the number of concurrent port-scan threads |
| `threading.Lock` (`_lock`) | Protects writes to `open_ports` list and `scanned_count` counter |
| `threading.Event` (`_stop_event`) | Cross-thread signal for early scan termination |
| `queue.Queue` (`result_queue`) | Thread-safe channel from scanner workers → GUI polling loop |
| `Tk.after()` scheduling | Ensures all GUI updates happen on the main thread (Tkinter is not thread-safe) |

All scanner threads are started as **daemon threads** (`daemon=True`), so they are automatically terminated if the main thread exits.

---

## 13. Limitations & Considerations

- **TCP only** — UDP scanning is not supported.
- **No OS fingerprinting** — Only basic banner text is captured.
- **No stealth scanning** — Uses full TCP connect (`connect_ex`), which is logged by target firewalls/IDS.
- **Preset lists scan full range** — When "Top 20" or "Top 100" is selected, the scanner scans the entire range from `min(ports)` to `max(ports)` rather than only the discrete ports in the list.
- **No persistent history** — Scan history is lost on application exit.
- **`io` import unused** — The `io` module is imported but never referenced in the code.
- **Error messages are silent** — Port scan errors are sent to the queue as `"error"` messages but are not displayed in the UI.
- **Single-target only** — Cannot scan multiple hosts or CIDR ranges in one session.
