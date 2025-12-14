import time
from scapy.all import IP, TCP, UDP, ICMP, ARP, IPv6

class PacketAnalyzer:
    def __init__(self):
        self.threshold_per_sec = 100
        self.scan_detection_window = 10
        self.scan_threshold_ports = 15
        self.scan_threshold_hosts = 10
        self.reset_statistics()

    def reset_statistics(self):
        self.start_time = time.time()
        self.packet_count = 0
        self.protocol_counts = {
            "TCP": 0, "UDP": 0, "ARP": 0, "IPv6": 0, "IP-Other": 0, "Other": 0
        }
        self.dst_ports_seen = set()
        self.dst_hosts_seen = set()
        self.last_scan_check = time.time()

    def _check_for_scan(self, protocol, dst, dport):
        current_time = time.time()
        
        if current_time - self.last_scan_check > self.scan_detection_window:
            self.dst_ports_seen.clear()
            self.dst_hosts_seen.clear()
            self.last_scan_check = current_time

        alerts = []
        if protocol == "TCP" and dport != "-":
            self.dst_ports_seen.add(dport)
            if len(self.dst_ports_seen) > self.scan_threshold_ports:
                alerts.append(f"Potential Port Scan: {len(self.dst_ports_seen)} ports seen in {self.scan_detection_window}s")
        
        if dst != "-":
            self.dst_hosts_seen.add(dst)
            if len(self.dst_hosts_seen) > self.scan_threshold_hosts:
                alerts.append(f"Potential Host Sweep: {len(self.dst_hosts_seen)} hosts seen in {self.scan_detection_window}s")
        
        return alerts

    def analyze_packet(self, pkt):
        self.packet_count += 1
        current_time = time.time()
        elapsed = current_time - self.start_time
        pps = self.packet_count / elapsed if elapsed > 0 else 0

        if elapsed > 5:
            self.packet_count = 0
            self.start_time = current_time

        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        protocol = "Other"
        src = dst = "-"
        sport = dport = "-"
        ttl = "-"
        flags = ""

        # Layer Logics
        if pkt.haslayer(IP):
            ip = pkt[IP]
            src, dst, ttl = ip.src, ip.dst, ip.ttl
            if pkt.haslayer(TCP):
                protocol = "TCP"
                sport, dport = pkt[TCP].sport, pkt[TCP].dport
                flags = str(pkt[TCP].flags)
            elif pkt.haslayer(UDP):
                protocol = "UDP"
                sport, dport = pkt[UDP].sport, pkt[UDP].dport
            else:
                protocol = "IP-Other"
        elif pkt.haslayer(ARP):
            protocol = "ARP"
            src, dst = pkt[ARP].psrc, pkt[ARP].pdst
        elif pkt.haslayer(IPv6):
            protocol = "IPv6"
            ip6 = pkt[IPv6]
            src, dst, ttl = ip6.src, ip6.dst, ip6.hlim

        self.protocol_counts[protocol] = self.protocol_counts.get(protocol, 0) + 1

        alerts = []
        if pps > self.threshold_per_sec:
            alerts.append(f"High traffic surge: {pps:.0f} pkts/sec")
            
        alerts.extend(self._check_for_scan(protocol, dst, dport))

        return {
            "time": timestamp,
            "src": src,
            "dst": dst,
            "protocol": protocol,
            "ttl": ttl,
            "flags": flags,
            "sport": sport,
            "dport": dport,
            "alerts": alerts
        }

    def get_report(self, analysis):
        left = f"{analysis['time']} {analysis['src']}:{analysis['sport']} -> {analysis['dst']}:{analysis['dport']}"
        right = f"[{analysis['protocol']}] TTL={analysis['ttl']} Flags={analysis['flags'] or '-'}"
        
        report = f"{left:<60} {right}"
        if analysis['alerts']:
            report += f" | !!! ALERT: {', '.join(analysis['alerts'])} !!!"
        return report

    def get_statistics(self):
        total = sum(self.protocol_counts.values())
        return {"TOTAL": total, **self.protocol_counts}

    def get_threshold(self):
        return self.threshold_per_sec

    def set_traffic_threshold(self, value):
        if isinstance(value, int) and value > 0:
            self.threshold_per_sec = value
            return True
        return False

    def set_port_scan_threshold(self, value):
        if isinstance(value, int) and value > 0:
            self.scan_threshold_ports = value
            return True
        return False
        
    def set_host_sweep_threshold(self, value):
        if isinstance(value, int) and value > 0:
            self.scan_threshold_hosts = value
            return True
        return False