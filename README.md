# AI-Driven Network Intrusion Detection & Auto-Blocking Firewall

> A free, open-source **Windows-first IDS/IPS system** with real-time packet monitoring, intelligent attack detection, and automatic firewall blocking.

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Windows 11+](https://img.shields.io/badge/windows-11+-0078D4.svg)](https://www.microsoft.com/windows)

## 📋 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Getting Started](#getting-started)
- [Configuration](#configuration)
- [Demo & Testing](#demo--testing)
- [Project Structure](#project-structure)
- [Contributing](#contributing)
- [License](#license)

## 📖 Overview

This project implements an **intelligent network security system** for Windows 11 that:

- **Monitors** all network traffic in real-time using packet sniffing
- **Detects** sophisticated attack patterns (port scans, DDoS floods, anomalies)
- **Blocks** malicious IPs automatically via Windows Defender Firewall
- **Visualizes** threats through a live web dashboard
- **Audits** all events in a local SQLite database

Perfect for test labs, security research, educational purposes, and protecting your personal machines from network attacks.

## ✨ Features

### Detection Capabilities
- **Port Scanning Detection** – Identifies systematic probing of multiple ports
- **SYN Flood Detection** – Catches TCP handshake-based DoS attacks
- **ICMP Flood Detection** – Detects ping-based bandwidth attacks
- **Packet Flood Detection** – Recognizes high-volume traffic anomalies
- **Machine Learning Anomaly Detection** – Optional IsolationForest-based detection for unknown patterns

### Response & Protection
- **Automatic IP Blocking** – Creates Windows Firewall rules (inbound + outbound)
- **Manual Blocklist Management** – Add/remove IPs through the dashboard
- **White-listing Support** – Skip blocking for trusted sources
- **Configurable Thresholds** – Fine-tune detection sensitivity

### Monitoring & Analysis
- **Live Dashboard** – Real-time traffic stats, alerts, blocked IPs
- **Event Logging** – Comprehensive logs in SQLite and text files
- **REST API** – Programmatic access to alerts, stats, and firewall rules
- **Attack Timeline** – Visual history of detected threats

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Network Traffic (Internet)               │
└────────────────────────────┬────────────────────────────────┘
                             │
                             ▼
                    ┌──────────────────┐
                    │ Packet Sniffer   │ (Scapy on Npcap)
                    │ (ids/sniffer.py) │
                    └────────┬─────────┘
                             │
                    ┌────────▼──────────┐
                    │ Detection Engine  │
                    │ (ids/engine.py)   │
                    └────────┬──────────┘
                             │
            ┌────────────────┼────────────────┐
            │                │                │
    ┌───────▼──────┐  ┌──────▼──────┐  ┌────▼─────────┐
    │ Rule-Based   │  │ ML Anomaly  │  │ Alert Logger │
    │ Detector     │  │ Detector    │  │ (SQLite)     │
    │ (detector.py)│  │ (anomaly.py)│  │ (database.py)│
    └───────┬──────┘  └──────┬──────┘  └────┬─────────┘
            │                │              │
            └────────────────┼──────────────┘
                             │
                    ┌────────▼──────────┐
                    │ Firewall Manager  │
                    │ (firewall.py)     │
                    │ netsh advfirewall │
                    └───────────────────┘

┌────────────────────────────────────────┐
│     Flask Dashboard & API Server        │
│  (app.py → templates/ + static/)        │
│            ↓                            │
│  🌐 http://127.0.0.1:5000              │
└────────────────────────────────────────┘
```

### Key Components

| Component | Purpose |
|-----------|---------|
| **sniffer.py** | Captures raw packets using Scapy |
| **detector.py** | Rule-based attack pattern matching |
| **anomaly.py** | ML-based statistical anomaly detection |
| **firewall.py** | Windows Firewall rule management via netsh |
| **database.py** | SQLite persistence for events & alerts |
| **engine.py** | Orchestrates all detectors and loggers |
| **config.py** | Environment-based configuration |
| **app.py** | Flask API and dashboard backend |

## 🔧 Prerequisites

### System Requirements
- **OS**: Windows 11 (Windows 10 may work)
- **Python**: 3.11 or later
- **Administrator Access**: Required for firewall rule creation
- **RAM**: 512 MB minimum (1 GB recommended for ML features)

### Required Software
1. **Npcap** – Packet capture driver (Scapy dependency on Windows)
   - Download: [https://npcap.com/#download](https://npcap.com/#download)
   - Install with default settings
   
2. **Python 3.11+**
   - Download: [https://www.python.org/downloads/](https://www.python.org/downloads/)
   - Ensure "Add Python to PATH" is checked during installation

## 📦 Installation

### Step 1: Clone the Repository

```powershell
git clone https://github.com/yourusername/NetworkSecurityProject.git
cd NetworkSecurityProject
```

### Step 2: Create Virtual Environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If you encounter an execution policy error, run:
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

### Step 3: Install Dependencies

```powershell
pip install -r requirements.txt
```

### Step 4: Configure Environment

```powershell
# Copy the example configuration
copy .env.example .env

# Edit .env with your settings (optional)
notepad .env
```

## 🚀 Getting Started

### Running the Application

1. **Open PowerShell as Administrator**
   - Right-click PowerShell → "Run as Administrator"

2. **Activate virtual environment** (if not already done)
   ```powershell
   cd C:\path\to\NetworkSecurityProject
   .\.venv\Scripts\Activate.ps1
   ```

3. **Start the IDS engine**
   ```powershell
   python app.py
   ```

4. **Open the dashboard in your browser**
   ```
   http://127.0.0.1:5000
   ```

   You should see:
   - Live traffic statistics
   - Active alerts (if any)
   - Blocked IP addresses
   - Real-time packet rates

### One-Click Demo Mode

For presentations or quick testing, use the automated demo script:

```powershell
powershell -ExecutionPolicy Bypass -File .\demo.ps1
```

This automatically:
- Launches the IDS server in a new terminal
- Opens the dashboard in your browser
- Tails live logs in another window
- Monitors firewall rules in real-time

**Optional parameters:**
```powershell
.\demo.ps1 -DashboardHost 127.0.0.1 -Port 5000 -NoBrowser
```

## ⚙️ Configuration

Edit `.env` to customize behavior:

### Core Settings
```env
# Enable/disable automatic blocking
NIDS_AUTO_BLOCK=true

# Allow blocking of private IP addresses (default: false)
NIDS_BLOCK_PRIVATE_IPS=false

# Log individual packets (default: false, saves space)
NIDS_PACKET_LOGGING=false

# Network interface to monitor (blank = auto-detect)
NIDS_INTERFACE=
```

### Detection Thresholds
```env
# Port scan: unique ports within 30-second window
NIDS_PORT_SCAN_UNIQUE_PORTS=20

# SYN flood: SYN packets per 10-second window
NIDS_SYN_FLOOD_THRESHOLD=50

# ICMP flood: ICMP packets per 10-second window
NIDS_ICMP_FLOOD_THRESHOLD=100

# Packet flood: total packets per 5-second window
NIDS_PACKET_FLOOD_THRESHOLD=500
```

### Machine Learning (Optional)
```env
# Enable ML-based anomaly detection
NIDS_ML_ENABLED=false

# Minimum samples before ML model trains
NIDS_ML_MIN_SAMPLES=1000

# Retrain model every N packets
NIDS_ML_RETRAIN_EVERY=5000
```

### Other Settings
```env
# Alert cooldown (prevent alert spam)
NIDS_ALERT_COOLDOWN_SEC=5

# Log file location
NIDS_LOG_PATH=logs/nids.log

# Database location
NIDS_DB_PATH=data/nids.db
```

## 🧪 Demo & Testing

### Simulating Attacks from Linux/WSL

To test the IDS without real attacks, use the `demo_attack_simulator.py` from Ubuntu/WSL:

```bash
# On Ubuntu/WSL
python demo_attack_simulator.py --target <windows-ip> --attack port_scan
```

See [demo_attack_simulator.py](demo_attack_simulator.py) for full usage.

### Viewing Results

1. **Dashboard**: http://127.0.0.1:5000 – Visual alerts and stats
2. **Logs**: `logs/nids.log` – Detailed event log
3. **Database**: `data/nids.db` – SQL queries via SQLite client

## 📁 Project Structure

```
NetworkSecurityProject/
├── app.py                          # Flask application & main entry
├── demo.ps1                        # One-click demo launcher
├── demo_attack_simulator.py        # Attack simulation tool
├── manage_firewall.py              # Standalone firewall manager
├── requirements.txt                # Python dependencies
├── README.md                       # This file
├── .env.example                    # Configuration template
│
├── ids/                            # Core IDS engine
│   ├── __init__.py
│   ├── config.py                   # Configuration loader
│   ├── sniffer.py                  # Packet capture (Scapy)
│   ├── detector.py                 # Rule-based detection
│   ├── anomaly.py                  # ML anomaly detection
│   ├── engine.py                   # Main orchestrator
│   ├── firewall.py                 # Windows Firewall integration
│   ├── database.py                 # SQLite operations
│   ├── models.py                   # Data structures
│   └── logging_utils.py            # Logging setup
│
├── templates/                      # Flask HTML templates
│   └── index.html                  # Dashboard UI
│
├── static/                         # CSS, JavaScript
│   └── style.css
│
├── tests/                          # Unit tests
│   ├── test_detector.py
│   └── test_firewall.py
│
├── scripts/                        # Utility scripts
│   ├── run-app.ps1
│   ├── tail-logs.ps1
│   └── watch-firewall.ps1
│
├── logs/                           # Runtime logs
│   └── nids.log
│
└── data/                           # Persistent data
    └── nids.db
```

## 🔒 Security Notes

⚠️ **IMPORTANT**

1. **Use in Lab Environments Only** – Do not run on production systems without thorough testing
2. **Administrator Required** – App needs admin privileges for firewall access
3. **Private Networks** – By default, doesn't block private IPs; enable if needed in `.env`
4. **False Positives** – Some legitimate traffic may be flagged; monitor and adjust thresholds
5. **No Signature Updates** – This is rule-based; doesn't fetch threat intel feeds

## 🤝 Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/improvement`)
3. Commit changes (`git commit -am 'Add new detection rule'`)
4. Push to branch (`git push origin feature/improvement`)
5. Submit a Pull Request

## 📄 License

This project is licensed under the **MIT License** – see [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **Scapy** – Packet manipulation library
- **Flask** – Web framework
- **Scikit-learn** – Machine learning library
- **Windows Defender Firewall** – Built-in OS security

---

**Questions?** Open an issue or check the documentation in individual Python files for detailed API documentation.
- Live dashboard:
  - Runtime metrics
  - Protocol counters
  - Top source IPs
  - Recent alerts
  - Blocked IPs + unblock button
- SQLite logging for suspicious activity and block events

## Manage Blocklist (CLI)

List active blocked IPs:

```powershell
python manage_firewall.py list
```

Unblock a specific IP:

```powershell
python manage_firewall.py unblock --ip 8.8.8.8
```

## Project Structure

```text
app.py
demo.ps1
manage_firewall.py
requirements.txt
scripts/
  run-app.ps1
  tail-logs.ps1
  watch-firewall.ps1
ids/
  anomaly.py
  config.py
  database.py
  detector.py
  engine.py
  firewall.py
  logging_utils.py
  models.py
  sniffer.py
templates/
  index.html
static/
  style.css
tests/
  test_detector.py
  test_firewall.py
```

## Testing

Unit tests (detector + firewall helper):

```powershell
pip install pytest
pytest -q
```

## Safety & Scope

- This is meant for **lab learning, demos, and coursework**.
- False positives are possible; tune thresholds before enabling in sensitive environments.
- Auto-blocking is intentionally conservative for private/local addresses by default.
