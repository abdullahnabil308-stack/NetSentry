from scapy.all import sniff

from .analyzer import analyze_packet
from .detector import DetectionEngine
from .logger import AlertLogger


class CaptureEngine:
    def __init__(self, detection_engine=None, alert_logger=None):
        self.packet_count = 0
        self.detection_engine = detection_engine or DetectionEngine()
        self.alert_logger = alert_logger or AlertLogger()

    def print_packet(self, result):
        print("\n" + "=" * 55)
        print(f"PACKET #{self.packet_count}")
        print("=" * 55)
        print(f"Source IP       : {result['source_ip']}")
        print(f"Destination IP  : {result['destination_ip']}")
        print(f"Protocol        : {result['protocol']}")

        if result["source_port"] is not None:
            print(f"Source Port     : {result['source_port']}")

        if result["destination_port"] is not None:
            print(f"Destination Port: {result['destination_port']}")

        if result["tcp_flags"] is not None:
            print(f"TCP Flags       : {result['tcp_flags']}")

    def print_alert(self, alert):
        print("\n" + "!" * 55)
        print("[!] SECURITY ALERT DETECTED")
        print("!" * 55)
        print(f"Alert Type      : {alert['type']}")
        print(f"Severity        : {alert['severity']}")
        print(f"Source IP       : {alert['source_ip']}")
        print(f"Destination IP  : {alert['destination_ip']}")
        print(f"Details         : {alert['details']}")
        print("!" * 55)

    def process_packet(self, packet):
        result = analyze_packet(packet)

        if result is None:
            return []

        self.packet_count += 1
        self.print_packet(result)

        alerts = self.detection_engine.analyze(result)

        for alert in alerts:
            self.print_alert(alert)
            self.alert_logger.log_alert(alert)

        return alerts

    def start(self, interface, packet_count=0):
        print("\n[*] NIDS Capture Engine Started")
        print(f"[*] Monitoring Interface: {interface}")
        print("[*] Press CTRL+C to stop monitoring\n")

        sniff(
            iface=interface,
            prn=self.process_packet,
            store=False,
            count=packet_count
        )
