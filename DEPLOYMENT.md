# Deployment & Setup Guide

Complete step-by-step guide for deploying the Network Security IDS.

## Table of Contents
- [System Requirements](#system-requirements)
- [Prerequisites Installation](#prerequisites-installation)
- [Installation Steps](#installation-steps)
- [Initial Configuration](#initial-configuration)
- [Running the IDS](#running-the-ids)
- [Verification](#verification)
- [Troubleshooting](#troubleshooting)

## System Requirements

### Minimum Specs
- **OS:** Windows 11 (Windows 10 may work, untested)
- **Python:** 3.11 or later
- **RAM:** 512 MB minimum (1 GB recommended)
- **Storage:** 500 MB free space
- **Network:** Network adapter capable of packet capture
- **Privileges:** Administrator access required

### Recommended Specs
- **OS:** Windows 11 Pro or Enterprise
- **Python:** 3.12+
- **RAM:** 2-4 GB
- **Storage:** 2+ GB SSD
- **CPU:** Multi-core processor recommended

## Prerequisites Installation

### Step 1: Install Npcap (Required by Scapy on Windows)

1. Download Npcap from: https://npcap.com/#download
2. Choose the latest stable version
3. Run the installer
4. **IMPORTANT:** During installation:
   - ✓ Check "Install Npcap in WinPcap API-compatible mode"
   - ✓ Keep other default options
5. Click Install and wait for completion
6. Restart your computer

**Verify Npcap Installation:**
```powershell
# Try importing Scapy in Python
python -c "from scapy.all import get_windows_if_list; print(get_windows_if_list())"

# Should output list of network interfaces
```

### Step 2: Install Python 3.11+

1. Download from: https://www.python.org/downloads/
2. Choose Python 3.11+ installer
3. Run installer
4. **IMPORTANT:** Check "Add Python to PATH" before clicking Install
5. Complete installation
6. Restart your computer

**Verify Python Installation:**
```powershell
python --version
# Should output: Python 3.11.x or higher

pip --version
# Should output: pip X.X.X from ...
```

### Step 3: Verify Admin Privileges Available

Make sure you can run PowerShell as Administrator:
- Right-click PowerShell
- Select "Run as Administrator"
- Accept UAC prompt

This is critical for firewall rule management.

## Installation Steps

### Step 1: Clone or Download Repository

**Using Git:**
```powershell
# If Git is installed
git clone https://github.com/yourusername/NetworkSecurityProject.git
cd NetworkSecurityProject
```

**Using Download:**
1. Go to GitHub repository
2. Click "Code" → "Download ZIP"
3. Extract to your preferred location
4. Open PowerShell in that directory

### Step 2: Create Virtual Environment

```powershell
# Navigate to project directory
cd C:\path\to\NetworkSecurityProject

# Create virtual environment
python -m venv .venv

# Activate virtual environment
.\.venv\Scripts\Activate.ps1

# If you get an execution policy error:
# Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

**Expected output:**
```
(.venv) PS C:\path\to\NetworkSecurityProject>
```

The `(.venv)` prefix indicates virtual environment is active.

### Step 3: Install Python Dependencies

```powershell
# Ensure virtual environment is activated (.venv should show in prompt)

# Upgrade pip first
pip install --upgrade pip

# Install dependencies
pip install -r requirements.txt

# Verify installation
pip list

# Should show: scapy, flask, scikit-learn, numpy, python-dotenv
```

**Expected output:**
```
Package           Version
Flask             3.1.0
numpy             2.2.3
python-dotenv     1.0.1
scapy             2.6.1
scikit-learn      1.6.1
```

### Step 4: Configure Environment

```powershell
# Copy example configuration
copy .env.example .env

# Edit configuration (optional)
notepad .env

# OR use PowerShell to edit
# notepad++ .env  (if installed)
```

For initial setup, default `.env` values should work fine.

### Step 5: Create Required Directories

```powershell
# Create directories for logs and data
mkdir logs -Force
mkdir data -Force

# Verify
dir logs
dir data
```

## Initial Configuration

### Configuration File (.env)

Default values are sensible for most lab environments. Key settings:

```env
# Most important: Enable auto-blocking
NIDS_AUTO_BLOCK=true

# For lab testing, keep private IPs unblocked (default)
NIDS_BLOCK_PRIVATE_IPS=false

# Dashboard access
FLASK_HOST=127.0.0.1    # localhost only
FLASK_PORT=5000

# Detection sensitivity (adjust if too many false positives)
NIDS_PORT_SCAN_UNIQUE_PORTS=20      # lower = more sensitive
NIDS_SYN_FLOOD_THRESHOLD=50
NIDS_ICMP_FLOOD_THRESHOLD=100
```

### Network Interface Selection

Leave `NIDS_INTERFACE` blank to auto-detect:
```env
NIDS_INTERFACE=
```

Or specify explicitly (if auto-detect fails):
```powershell
# Find your interface name
ipconfig

# Then set in .env file
# Example: NIDS_INTERFACE=Ethernet
```

## Running the IDS

### Method 1: Manual Start (Recommended for Testing)

```powershell
# 1. Open PowerShell AS ADMINISTRATOR
#    Right-click → "Run as Administrator"

# 2. Navigate to project directory
cd C:\path\to\NetworkSecurityProject

# 3. Activate virtual environment
.\.venv\Scripts\Activate.ps1

# 4. Start the IDS
python app.py

# Expected output:
# [TIME] INFO: Starting packet sniffer...
# [TIME] INFO: IDS Engine Started
# [TIME] INFO: Flask server running on http://127.0.0.1:5000
```

### Method 2: Automated Demo (Presentation Ready)

```powershell
# Run as Administrator
powershell -ExecutionPolicy Bypass -File .\demo.ps1

# This automatically:
# - Starts IDS server
# - Opens dashboard in browser
# - Tails logs in another window
# - Watches firewall rules in real-time
```

### Method 3: Scheduled Task (Windows Service)

See [DEPLOYMENT.md](DEPLOYMENT.md) advanced section for running as Windows Service (optional).

## Verification

### 1. Check IDS is Running

```powershell
# Look for listening port
netstat -ano | findstr :5000

# Should show: TCP 127.0.0.1:5000 LISTENING
```

### 2. Open Dashboard

1. Open browser
2. Navigate to: `http://127.0.0.1:5000`
3. Should see dashboard with:
   - Traffic statistics
   - Alerts section
   - Blocked IPs list
   - Real-time graphs

### 3. Test Packet Capture

Check that packets are being captured:

```powershell
# View logs
Get-Content -Path logs\nids.log -Tail 20

# Should show packet count increasing:
# [TIME] PACKET: TCP 192.168.1.x:xxxxx → 1.1.1.1:443 (53 bytes)
```

### 4. Run Test Attack (Optional)

From Linux/WSL machine:
```bash
python3 demo_attack_simulator.py --target <YOUR_WINDOWS_IP> --attack port_scan
```

Check dashboard for `PORT_SCAN` alert.

## Troubleshooting

### Issue: "No module named 'scapy'"

**Solution:**
```powershell
# Verify virtual environment is activated (.venv prefix should show)
pip install scapy

# If still fails, try:
pip install --upgrade pip
pip install scapy==2.6.1
```

### Issue: "Failed to start packet sniffer"

**Common causes:**
1. Npcap not installed
   - Install from: https://npcap.com/#download

2. Not running as Administrator
   - Restart PowerShell as Administrator

3. Network interface not found
   - Check `.env` configuration
   - Run: `ipconfig` to verify interface name

### Issue: "Port 5000 already in use"

**Solution:**
```powershell
# Find what's using port 5000
netstat -ano | findstr :5000

# Kill the process (replace PID with actual PID)
taskkill /PID <PID> /F

# Or change port in .env
# FLASK_PORT=5001
```

### Issue: "Access Denied" for firewall rules

**Solution:**
```powershell
# MUST run as Administrator
# Right-click PowerShell → "Run as Administrator"

# Verify admin status (should show "Administrator:")
```

### Issue: "Permission Denied" on database

**Solution:**
```powershell
# Check file permissions
icacls data\nids.db

# If needed, grant yourself permissions
icacls data /grant %USERNAME%:F /T
```

### Issue: High CPU or Memory Usage

**Solutions:**
1. Disable packet logging:
   ```env
   NIDS_PACKET_LOGGING=false
   ```

2. Increase detection thresholds (fewer alerts):
   ```env
   NIDS_PORT_SCAN_UNIQUE_PORTS=50    # up from 20
   NIDS_PACKET_FLOOD_THRESHOLD=1000  # up from 500
   ```

3. Disable ML (if enabled):
   ```env
   NIDS_ML_ENABLED=false
   ```

## Security Considerations

⚠️ **IMPORTANT:**

1. **Local Network Only:** Dashboard is accessible from localhost (127.0.0.1) only
   - Don't expose `FLASK_HOST` to `0.0.0.0` without authentication
   - Use VPN or SSH tunnel for remote access

2. **Database Protection:** SQLite database contains sensitive information
   - Keep `data/` directory secure
   - Don't share database files publicly

3. **Private Network Blocking:** Disabled by default
   - Enable only if testing in fully isolated lab network
   - May block legitimate LAN traffic if enabled

4. **Firewall Rules:** Blocking rules are persistent
   - Manually remove via PowerShell if needed:
   ```powershell
   netsh advfirewall firewall delete rule name=AI_NIDS_BLOCK*
   ```

## Performance Tuning

### For High-Traffic Networks

```env
# Reduce logging
NIDS_PACKET_LOGGING=false

# Increase thresholds
NIDS_PACKET_FLOOD_THRESHOLD=2000
NIDS_PORT_SCAN_UNIQUE_PORTS=100

# Disable ML if not needed
NIDS_ML_ENABLED=false
```

### For Enhanced Detection

```env
# Lower thresholds
NIDS_PACKET_FLOOD_THRESHOLD=200
NIDS_PORT_SCAN_UNIQUE_PORTS=10

# Enable ML
NIDS_ML_ENABLED=true
NIDS_ML_MIN_SAMPLES=500
```

## Next Steps

1. **Test the IDS:** Run attack simulations using [ATTACK_DEMO.md](ATTACK_DEMO.md)
2. **Monitor logs:** Watch `logs/nids.log` for events
3. **Review alerts:** Check dashboard and database
4. **Adjust thresholds:** Fine-tune for your environment
5. **Contribute:** Submit improvements to the project!

## Support

- **Questions:** Check [README.md](README.md)
- **Bugs:** Open issue on GitHub
- **Improvements:** Submit pull request
- **Security Issues:** Email maintainers privately

---

**Happy monitoring!** 🛡️
