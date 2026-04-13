# Attack Demonstration Guide

This guide shows how to test the IDS by simulating network attacks from a Linux/WSL machine.

## Prerequisites

### On Windows (IDS Machine)

1. ✓ IDS running: `python app.py`
2. ✓ Dashboard accessible: `http://127.0.0.1:5000`
3. ✓ Firewall admin enabled
4. Note your Windows IP address:
   ```powershell
   ipconfig
   # Look for "IPv4 Address" (e.g., 192.168.1.100)
   ```

### On Linux/WSL (Attack Simulator)

```bash
# Update package manager
sudo apt update && sudo apt upgrade -y

# Install Python 3 and pip
sudo apt install -y python3 python3-pip

# Install Python dependencies (scapy for better attacks)
sudo pip3 install scapy

# Clone the project (or copy demo_attack_simulator.py)
git clone https://github.com/yourusername/NetworkSecurityProject.git
cd NetworkSecurityProject
```

## Quick Start: Running Attacks

### Method 1: Simple Attack Simulation

On your Linux/WSL machine:

```bash
# Make script executable
chmod +x demo_attack_simulator.py

# Run with sudo (required for raw socket operations)
sudo python3 demo_attack_simulator.py --target <WINDOWS_IP> --attack port_scan
```

### Method 2: Step-by-Step Demo

**Terminal 1 (Windows - IDS):**
```powershell
cd C:\path\to\NetworkSecurityProject
.\.venv\Scripts\Activate.ps1
python app.py
```

Open browser to `http://127.0.0.1:5000`

**Terminal 2 (Windows - Firewall Watcher):**
```powershell
netsh advfirewall firewall show rule name=AI_NIDS_BLOCK* | findstr Decision
```

**Terminal 3 (Linux/WSL - Attack):**
```bash
cd /path/to/NetworkSecurityProject
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack port_scan
```

## Attack Types & Expected Results

### 1. Port Scan Attack

**What it does:** Rapidly probes multiple ports to find open services.

```bash
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack port_scan
```

**Expected IDS Output:**
- Alert: `PORT_SCAN from [attacker-ip]`
- Dashboard: Port scan chart spikes
- Firewall: New rule created for attacker IP
- Log: `[TIME] ALERT: PORT_SCAN from [IP]`

**Timeout:** ~3-5 minutes (slow, deliberate port probing)

---

### 2. SYN Flood Attack

**What it does:** Floods target with TCP SYN packets (handshake initiations) overwhelming the server.

```bash
# Default 10 seconds
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack syn_flood

# Longer attack (30 seconds)
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack syn_flood --duration 30

# Specific port (default is 443 HTTPS)
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack syn_flood --port 80
```

**Expected IDS Output:**
- Alert: `SYN_FLOOD from [attacker-ip]`
- Dashboard: SYN spike on the graph
- Firewall: Rule created, attacker IP blocked
- Log: `[TIME] ALERT: SYN_FLOOD - 150 SYN packets detected`

**Performance:** Sends ~100-200 packets per second

---

### 3. ICMP Flood Attack

**What it does:** Floods target with ICMP Echo Requests (ping) to exhaust bandwidth.

```bash
# Default 10 seconds
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack icmp_flood

# Longer attack
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack icmp_flood --duration 60
```

**Expected IDS Output:**
- Alert: `ICMP_FLOOD from [attacker-ip]`
- Dashboard: ICMP traffic chart spikes
- Firewall: Rule created
- Log: `[TIME] ALERT: ICMP_FLOOD - 500+ ICMP packets`

**Performance:** Sends ~50-100 packets per second

---

### 4. Packet Flood Attack

**What it does:** Generic high-volume UDP packet flood to saturate the network.

```bash
# Default 10 seconds
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack packet_flood

# Longer attack (20 seconds)
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack packet_flood --duration 20
```

**Expected IDS Output:**
- Alert: `PACKET_FLOOD from [attacker-ip]`
- Dashboard: Total packet rate spike
- Firewall: Rule created
- Log: `[TIME] ALERT: PACKET_FLOOD - 2000+ packets/5s`

**Performance:** Sends ~200-300 packets per second

---

## Monitoring During Attacks

### Real-Time Dashboard Monitoring

Open `http://127.0.0.1:5000` in your browser and watch:

1. **Alert Section** – New alerts appear in red
2. **Blocked IPs Section** – Attacker IP appears here
3. **Live Graph** – Packet rates and protocols shown
4. **Traffic Stats** – Protocol breakdown updates

### Real-Time Log Tail

**PowerShell (Windows):**
```powershell
Get-Content -Path logs\nids.log -Tail 20 -Wait
```

**Bash (WSL/Linux):**
```bash
tail -f logs/nids.log
```

### Check Firewall Rules

```powershell
# List all IDS blocking rules
netsh advfirewall firewall show rule name=AI_NIDS_BLOCK*

# Check if specific IP is blocked
netsh advfirewall firewall show rule name=AI_NIDS_BLOCK_192.168.1.50
```

## Troubleshooting

### Attack Simulator Issues

**Error: "Cannot resolve target IP"**
```bash
# Make sure Windows machine is reachable
ping 192.168.1.100

# Check Windows firewall isn't blocking ping
# Allow ICMP: netsh advfirewall firewall add rule name="Allow ICMP" protocol=icmpv4 dir=in action=allow
```

**Error: "Permission denied" or "Operation not permitted"**
```bash
# Raw sockets require root privileges
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack syn_flood
```

**Error: "scapy not found"**
```bash
# Install scapy
sudo pip3 install scapy

# Recommend also installing additional utilities
sudo pip3 install tcpdump
```

### IDS Not Detecting Attacks

**Symptom:** Attack runs but no alert in dashboard

1. **Check IDS is running:**
   ```powershell
   # Should see "Running detection engine" message
   # No timeout errors
   ```

2. **Verify network interface:**
   - Edit `.env` and ensure `NIDS_INTERFACE` is correct or blank
   - Restart IDS

3. **Check thresholds in `.env`:**
   ```env
   # Lower values = more sensitive
   NIDS_PORT_SCAN_UNIQUE_PORTS=5    # (was 20)
   NIDS_SYN_FLOOD_THRESHOLD=20       # (was 50)
   ```

4. **Check firewall rules auto-creation:**
   ```powershell
   # Does rule exist for attacker IP?
   netsh advfirewall firewall show rule name=AI_NIDS_BLOCK_*
   ```

### Windows Firewall Issues

**Symptom:** "Access Denied" when trying to create firewall rules

1. **Run as Administrator:**
   ```powershell
   # Right-click PowerShell → "Run as Administrator"
   ```

2. **Check Windows Defender isn't interfering:**
   - Settings → Windows Security → Firewall & Network
   - Ensure "Windows Defender Firewall" is enabled

3. **Remove stuck rules:**
   ```powershell
   # If rules won't clear, remove manually
   netsh advfirewall firewall delete rule name="AI_NIDS_BLOCK_192.168.1.50"
   ```

## Advanced Testing Scenarios

### Scenario 1: Continuous Attack Simulation

```bash
#!/bin/bash
# demo_continuous.sh - Run all attacks in sequence

TARGET="192.168.1.100"

echo "Starting continuous attack demo..."

for attack in port_scan syn_flood icmp_flood packet_flood; do
    echo "Launching $attack on $TARGET"
    sudo python3 demo_attack_simulator.py --target $TARGET --attack $attack --duration 15
    echo "Waiting 30 seconds before next attack..."
    sleep 30
done

echo "Demo complete!"
```

### Scenario 2: Multiple Sources

```bash
# Simulate attack from multiple IPs (via WSL networking)
# Run multiple instances in parallel:

Terminal 1:
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack syn_flood

Terminal 2:
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack icmp_flood

Terminal 3:
sudo python3 demo_attack_simulator.py --target 192.168.1.100 --attack port_scan
```

### Scenario 3: Testing Whitelisting

Edit `.env`:
```env
# Whitelist your attacker IP
NIDS_WHITELIST_IPS=192.168.1.50

# Attack should now be detected but NOT blocked
```

## Expected Database Output

After running attacks, query the SQLite database:

```bash
# On Windows (after attacks complete)
sqlite3 data/nids.db

# List all alerts
sqlite> SELECT timestamp, attack_type, source_ip FROM alerts ORDER BY timestamp DESC LIMIT 10;

# Count alerts by type
sqlite> SELECT attack_type, COUNT(*) as count FROM alerts GROUP BY attack_type;

# List all IP addresses detected
sqlite> SELECT DISTINCT source_ip FROM alerts;

# Exit SQLite
sqlite> .quit
```

## Best Practices

✓ **Do:**
- Run in isolated lab networks only
- Keep IDS running throughout tests
- Watch the dashboard in real-time
- Test with both auto-block enabled and disabled
- Adjust thresholds gradually for your environment

✗ **Don't:**
- Run against real production networks
- Attack other people's systems without permission
- Forget to document your test results
- Leave private IPs unprotected if testing LANAttacks
- Ignore Windows Firewall warnings

## Video Demo Walkthrough

For visual guidance:

1. **Setup** (2 min)
   - Start IDS on Windows
   - Open dashboard
   - Check Npcap is installed

2. **Simple Attack** (3 min)
   - Run port scan from WSL
   - Watch dashboard update
   - Check firewall rules

3. **Multiple Attacks** (7 min)
   - Run SYN, ICMP, and Packet floods
   - Show blocking in action
   - Review logs and database

4. **Tuning** (5 min)
   - Adjust thresholds in `.env`
   - Demonstrate sensitivity changes
   - Show alert callbacks

---

**Questions?** Check the main [README.md](README.md) or open an issue on GitHub.
