import platform
from scapy.all import sniff, TCP, UDP, ICMP, ARP, IPv6, get_if_list, get_if_hwaddr

try:
    import psutil
except ImportError:
    psutil = None

class StartCapture:
    def __init__(self, analyzer = None, logger = None):
        self.analyzer = analyzer
        self.logger = logger
        self.captured_reports = []
        self.suspicious_reports = []
        self.running = False
        self.os_type = platform.system()

    def list_interfaces(self):
        interfaces = []

        #1. Using PSUTIL
        if psutil:
            stats = psutil.net_if_stats()

            for iface, stat in stats.items():
                if not stat.isup: 
                    continue

                if "loopback" in iface.lower() or iface == "lo" or iface == "lo0":
                    continue
                if self.os_type == "Darwin" and not iface.startswith("en") and not iface.startswith("bridge"):
                    continue
                if self.os_type == "Windows" in iface.lower():
                    continue
                if self.os_type == "Linux" and (iface.startswith("docker") or iface.startswith("veth")):
                    continue

                try:
                    mac_addr = get_if_hwaddr(iface)
                except Exception:
                    mac_addr = "N/A"

                interfaces.append((iface, mac_addr))

        #2. Scapy Fallback
        else:
            all_ifaces = get_if_list()
            for iface in all_ifaces:
                if iface == "lo" or iface == "lo0" or "loopback" in iface.lower():
                    continue
                if self.os_type == "Darwin" and not iface.startswith("en"):
                    continue

                try:
                    mac_addr = get_if_hwaddr(iface)
                except Exception:
                    mac_addr = "N/A"
                
                interfaces.append((iface, mac_addr))

        uniq_interfaces = sorted(list(set(interfaces)))
        return uniq_interfaces
    
    def choose_interface(self):
        # choose different interfaces
        interfaces_with_mac = self.list_interfaces()

        if not interfaces_with_mac:
            print(f"No active interfaces found for {self.os_type}. (Try running as Admin/Sudo)")
            return None
            
        print(f"\n--- Detected Interfaces ({self.os_type}) ---")
        interface_names = [name for name, mac in interfaces_with_mac]
        
        for i, (iface, mac) in enumerate(interfaces_with_mac, 1):
            print(f"{i}. {iface} (MAC: {mac})")
            
        while True:
            try:
                choice = input("Select interface number: ").strip()
                if not choice: continue
                choice = int(choice)
                if 1 <= choice <= len(interface_names):
                    return interface_names[choice-1]
            except ValueError:
                pass
            print("Invalid choice. Try again.")

    def _packet_handler(self, pkt, protocol_filter=None):
        proto = "Other"
        if pkt.haslayer(TCP): proto = "TCP"
        elif pkt.haslayer(UDP): proto = "UDP"
        elif pkt.haslayer(ARP): proto = "ARP"
        elif pkt.haslayer(IPv6): proto = "IPv6"

        if protocol_filter and protocol_filter != "ALL":
            if proto != protocol_filter:
                return

        if self.analyzer:
            analysis = self.analyzer.analyze_packet(pkt)
            if analysis:
                report = self.analyzer.get_report(analysis)
                print(report)
                self.captured_reports.append(report)
                if analysis['alerts']:
                    susp_entry = f"SUSPICIOUS [{analysis['time']}]: {analysis['src']} -> {analysis['dst']} | {', '.join(analysis['alerts'])}"
                    self.suspicious_reports.append(susp_entry)

    def start_capture(self, iface=None, protocol_filter="ALL", packet_count=0):
        if iface is None:
            iface = self.choose_interface()
        if not iface:
            return

        print(f"\n=== Capturing on {iface} | Protocol: {protocol_filter} | Packets: {'Unlimited' if packet_count==0 else packet_count} ===\n")
        self.running = True
        self.captured_reports.clear()
        self.suspicious_reports.clear()
        
        if self.analyzer:
            self.analyzer.reset_statistics()

        try:
            sniff(
                iface=iface,
                prn=lambda pkt: self._packet_handler(pkt, protocol_filter),
                store=False,
                count=packet_count
            )
        except PermissionError:
            print(f"\nCRITICAL: Permission denied on {self.os_type}.")
            if self.os_type != "Windows":
                print("   Try running with: sudo python3 main.py")
            else:
                print("Run Command Prompt as Administrator.")
        except OSError as e:
            print(f"OS Error: {e}. Device might be down.")
        except KeyboardInterrupt:
            pass
        except Exception as e:
            print(f"Capture error: {e}")
        finally:
            self.running = False
            print("\n=== Capture finished ===")



