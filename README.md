PACKETWATCHER: Simple Network Analysis Tool

PacketWatcher is a command-line tool built with Python and scapy for live network traffic capture and basic security analysis (traffic surges, port/host scanning).

Key Features

* Live packet sniffing with protocol filtering.
* Basic intrusion detection for high traffic and scan attempts.
* Adjustable analysis thresholds via the menu.
* Saves detailed and suspicious-only reports.

Prerequisites

* Python 3.x
* Elevated Privileges (Required for all OS: sudo or Run as Administrator).

Python Library Installation

pip install scapy psutil

Setup & Installation by OS

Linux (Debian/Ubuntu/Kali)

1. System Dependencies: Install libpcap development libraries:
sudo apt update
sudo apt install python3-dev libpcap-dev
2. Run Tool:
sudo python3 main_app.py

macOS

1. Run Tool:
sudo python3 main_app.py

Windows

1. Install Npcap: Download and install the Npcap driver. Crucially, check the "Install Npcap in WinPcap API-compatible Mode" option during installation.
2. Run Tool: (Use Command Prompt or PowerShell as Administrator)
python main_app.py

Project File Structure

Ensure all four modules are in the same folder:

PacketWatcher/
main_app.py       # Main Menu
analysis_module.py  # Analyzer Logic
capture_module.py   # Sniffing Engine
logger_module.py    # File Management

Basic Usage

Start the tool with elevated permissions and navigate the simple numbered menu:

1. Start Live Capture: Select interface and start sniffing.
3. View Current Threshold: Check current sensitivity settings.
4. Change Thresholds: Update PPS, Port Scan, and Host Sweep limits.
2. Manage Saved Scans: View or delete previous reports.