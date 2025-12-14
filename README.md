PACKETWATCHER
Simple Network Analysis Tool
==================================================

PacketWatcher is a command-line network analysis and security monitoring tool written in Python using Scapy.
It provides live packet capture, protocol filtering, and basic intrusion detection such as traffic surges,
port scans, and host sweep attempts.

--------------------------------------------------
KEY FEATURES
--------------------------------------------------
- Live packet sniffing with protocol filtering
- Basic intrusion detection:
  * High traffic rate alerts (PPS-based)
  * Port scan detection
  * Host sweep detection
- Adjustable detection thresholds via interactive menu
- Saves full analysis and suspicious-only reports
- Simple, menu-driven CLI interface
- Cross-platform support: Linux, macOS, Windows

--------------------------------------------------
PREREQUISITES
--------------------------------------------------
- Python 3.x
- Administrator / Elevated privileges
  * Linux / macOS: sudo
  * Windows: Run as Administrator
- Internet access (for installing dependencies)

--------------------------------------------------
PYTHON DEPENDENCIES
--------------------------------------------------
Install required libraries:

pip install scapy psutil

Using a virtual environment is strongly recommended.

--------------------------------------------------
PROJECT FILE STRUCTURE
--------------------------------------------------
Ensure all files are in the same directory:

PacketWatcher/
- main.py        (Main menu and program entry point)
- analysis.py    (Packet analysis and detection logic)
- capture.py     (Packet sniffing engine)
- logger.py      (Log and report management)

--------------------------------------------------
SETUP & INSTALLATION
==================================================

--------------------------------------------------
LINUX (Debian / Ubuntu / Kali)
--------------------------------------------------
1. Install system dependencies:
   sudo apt update
   sudo apt install python3-dev libpcap-dev

2. (Optional) Create virtual environment:
   python3 -m venv scapy-env
   source scapy-env/bin/activate

3. Install Python libraries:
   pip install scapy psutil

4. Run the tool:
   sudo python3 main.py

--------------------------------------------------
macOS
--------------------------------------------------
1. Check Python installation:
   python3 --version

2. Install Python (if missing, via Homebrew):
   brew install python

3. Create and activate virtual environment:
   python3 -m venv scapy-env
   source scapy-env/bin/activate

4. Install required libraries:
   pip install --upgrade pip
   pip install scapy psutil

5. Run the tool (sudo required):
   sudo python main.py

   OR explicitly:
   sudo scapy-env/bin/python main.py

--------------------------------------------------
WINDOWS
--------------------------------------------------
1. Install Python:
   https://www.python.org/downloads/
   (Check 'Add Python to PATH')

2. Install Npcap:
   https://npcap.com/#download
   - Enable WinPcap-compatible mode

3. (Optional) Create virtual environment:
   python -m venv scapy-env
   scapy-env\Scripts\activate

4. Install libraries:
   pip install scapy psutil

5. Run Command Prompt or PowerShell as Administrator:
   python main.py

--------------------------------------------------
VS CODE CONFIGURATION (OPTIONAL)
--------------------------------------------------
1. Create .vscode folder:
   mkdir .vscode

2. Create settings.json:
   {
     "python.defaultInterpreterPath": "/Users/yourusername/scapy-env/bin/python3"
   }

3. In VS Code:
   - Cmd/Ctrl + Shift + P
   - Python: Select Interpreter
   - Choose scapy-env

--------------------------------------------------
BASIC USAGE
--------------------------------------------------
Start the tool with elevated privileges and use the menu:

1. Start Live Capture
   - Select protocol filter
   - Choose packet count (or unlimited)

2. Manage Saved Scans
   - List scans
   - View reports
   - View suspicious activity
   - Delete scans

3. View Current Thresholds
   - Traffic rate (PPS)
   - Port scan sensitivity
   - Host sweep sensitivity

4. Change Thresholds
   - Modify detection sensitivity in real time

5. Exit

--------------------------------------------------
SUPPORTED PROTOCOL FILTERS
--------------------------------------------------
- TCP
- UDP
- ICMP
- ARP
- IPv6
- ALL

--------------------------------------------------
COMMON ERRORS & FIXES
--------------------------------------------------
Permission denied (/dev/bpf0)
- Cause: Insufficient privileges
- Fix: Run with sudo

ModuleNotFoundError: scapy
- Cause: Dependency missing or wrong interpreter
- Fix: Activate virtual environment and reinstall dependencies

externally-managed-environment
- Cause: System-wide pip install attempt
- Fix: Use a virtual environment

--------------------------------------------------
EXITING THE PROGRAM
--------------------------------------------------
- Press Ctrl + C
- Or select Exit from the menu

--------------------------------------------------
DISCLAIMER
--------------------------------------------------
This tool is intended for educational and laboratory use only.
Do NOT capture or analyze network traffic on networks you do not own
or do not have explicit permission to monitor.

==================================================
