# 🌐 NetSniff — Basic Network Sniffer

A **full-stack, real-time Network Packet Sniffer** built with Python (Scapy + Flask) and a modern dark glassmorphism web UI. Capture, analyze, and visualize live network traffic directly in your browser.

---

## ✨ Features

- 🔴 **Live Packet Capture** — Real-time packet streaming via WebSockets (Socket.IO)
- 🎨 **Modern Dark UI** — Glassmorphism neon theme with Chart.js visualizations
- 🌍 **Hostname Resolution** — IPs resolved to friendly names (e.g. `8.8.8.8` → `Google DNS`, `142.250.x.x` → `Google`)
- 📡 **Protocol Detection** — TCP, UDP, ICMP, DNS, HTTP, HTTPS, ARP, DHCP, SSH, FTP
- 📊 **Live Charts** — Protocol distribution donut chart + packets/sec rolling line chart
- 🔍 **Packet Inspector** — Click any packet to see all layers, TCP flags, TTL, payload (Text & Hex view)
- 💾 **Export** — Download captures as `.pcap` (Wireshark) or `.csv` (Excel)
- 🔽 **BPF Filters** — Standard filter syntax (`tcp`, `udp port 53`, `host 8.8.8.8`)

---

## 🖥️ Screenshots

> Live dashboard with protocol charts, color-coded packet table and slide-out inspector panel.

---

## 🏗️ Project Structure

```
CodeAlpha_Basic Network Sniffer/
│
├── backend/
│   ├── app.py              ← Flask + SocketIO server (entry point)
│   ├── sniffer.py          ← Scapy packet capture engine (background thread)
│   ├── packet_parser.py    ← Scapy → JSON parser + hostname resolver
│   └── exporter.py         ← Export to .pcap / .csv
│
├── frontend/
│   ├── index.html          ← Dashboard HTML shell
│   ├── css/
│   │   └── style.css       ← Dark glassmorphism stylesheet
│   └── js/
│       ├── app.js          ← WebSocket client + API glue
│       ├── charts.js       ← Chart.js live charts
│       ├── table.js        ← Live packet table renderer
│       └── inspector.js    ← Slide-out packet detail panel
│
├── requirements.txt        ← Python dependencies
├── .gitignore
└── README.md
```

---

## ⚙️ Requirements

### System Requirements (Windows)
- **Python 3.10+**
- **Npcap** — Windows packet capture driver (**required for Scapy**)
  - Download: https://npcap.com/#download
  - ✅ During install, check **"Install Npcap in WinPcap API-compatible mode"**

### Python Packages
```bash
pip install -r requirements.txt
```

Or manually:
```bash
pip install scapy flask flask-socketio flask-cors eventlet
```

---

## 🚀 How to Run

> ⚠️ **Must run as Administrator** — raw packet capture requires elevated privileges on Windows.

### Step 1 — Open PowerShell as Administrator
Right-click PowerShell → **Run as Administrator**

### Step 2 — Navigate to project folder
```powershell
cd "path\to\CodeAlpha_Basic Network Sniffer"
```

### Step 3 — Set Python path and start server
```powershell
$env:PYTHONPATH = (Get-Location).Path
python -m backend.app
```

### Step 4 — Open the dashboard
Open your browser and navigate to:
```
http://127.0.0.1:5000
```

---

## 🎯 Usage

1. **Select Interface** — Choose your active network adapter from the dropdown (Wi-Fi / Ethernet)
2. **Set Filter** *(optional)* — Use BPF filter syntax:
   - `tcp` — TCP packets only
   - `udp port 53` — DNS queries
   - `icmp` — Ping packets
   - `host 8.8.8.8` — Traffic to/from Google DNS
3. **Start Capture** — Click ▶ Start Capture (pulsing green dot appears)
4. **Generate Traffic** — Open a browser, run `ping 8.8.8.8`, etc.
5. **Inspect Packets** — Click any row to open the detailed inspector panel
6. **Export** — Click **Export CSV** or **Export PCAP** (opens in Wireshark)

---

## 🌐 Protocol Color Coding

| Protocol | Color    |
|----------|----------|
| TCP      | 🔵 Blue  |
| UDP      | 🟢 Green |
| ICMP     | 🟠 Orange|
| DNS      | 🟣 Purple|
| HTTP     | 🟡 Yellow|
| HTTPS    | 🔵 Cyan  |
| ARP      | ⚪ Gray  |

---

## 🛠️ Tech Stack

| Layer     | Technology               |
|-----------|--------------------------|
| Capture   | Scapy 2.7+ (via Npcap)   |
| Backend   | Python 3.12, Flask 3.x   |
| Streaming | Flask-SocketIO, eventlet |
| Frontend  | HTML5, Vanilla CSS, JS   |
| Charts    | Chart.js                 |
| Icons     | Font Awesome 6           |
| Fonts     | Inter + JetBrains Mono   |

---

## 📚 Learning Objectives

- Understand how raw packets are captured at the OS level
- Learn how network protocols are layered (Ethernet → IP → TCP/UDP → Application)
- Understand packet structure fields: TTL, flags, checksum, ports
- Learn BPF (Berkeley Packet Filter) filter syntax
- Implement real-time data streaming with WebSockets

---

## ⚠️ Disclaimer

This tool is intended for **educational purposes only**. Only capture traffic on networks you own or have explicit permission to monitor. Unauthorized packet sniffing may be illegal in your jurisdiction.

---

## 📄 License

MIT License — feel free to use, modify, and distribute.

---

*Built as part of CodeAlpha Internship — Task 2*
