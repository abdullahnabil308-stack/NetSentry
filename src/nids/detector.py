from collections import defaultdict, deque
from time import time


class DetectionEngine:

    def __init__(
        self,
        port_scan_threshold=10,
        syn_threshold=100,
        icmp_threshold=100,
        window_seconds=10
    ):
        self.port_scan_threshold = port_scan_threshold
        self.syn_threshold = syn_threshold
        self.icmp_threshold = icmp_threshold
        self.window_seconds = window_seconds

        self.port_history = defaultdict(set)
        self.syn_history = defaultdict(deque)
        self.icmp_history = defaultdict(deque)

        self.alerted_scans = set()
        self.alerted_syn = set()
        self.alerted_icmp = set()

    def detect_port_scan(self, packet):
        source_ip = packet["source_ip"]
        destination_ip = packet["destination_ip"]
        destination_port = packet["destination_port"]

        if packet["protocol"] != "TCP":
            return None

        if destination_port is None:
            return None

        scan_key = (source_ip, destination_ip)
        scanned_ports = self.port_history[scan_key]

        if destination_port in scanned_ports:
            return None

        scanned_ports.add(destination_port)

        if len(scanned_ports) >= self.port_scan_threshold:
            if scan_key not in self.alerted_scans:
                self.alerted_scans.add(scan_key)

                return {
                    "type": "PORT_SCAN",
                    "severity": "HIGH",
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "details": (
                        f"Contacted {len(scanned_ports)} "
                        "different destination ports"
                    )
                }

        return None

    def detect_syn_rate(self, packet, current_time):
        if packet["protocol"] != "TCP":
            return None

        if packet["tcp_flags"] != "S":
            return None

        source_ip = packet["source_ip"]
        destination_ip = packet["destination_ip"]
        alert_key = (source_ip, destination_ip)

        history = self.syn_history[alert_key]
        history.append(current_time)

        while history and current_time - history[0] > self.window_seconds:
            history.popleft()

        if len(history) >= self.syn_threshold:
            if alert_key not in self.alerted_syn:
                self.alerted_syn.add(alert_key)

                return {
                    "type": "HIGH_SYN_RATE",
                    "severity": "HIGH",
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "details": (
                        f"Detected {len(history)} SYN packets "
                        f"within {self.window_seconds} seconds"
                    )
                }

        return None

    def detect_icmp_rate(self, packet, current_time):
        if packet["protocol"] != "ICMP":
            return None

        source_ip = packet["source_ip"]
        destination_ip = packet["destination_ip"]
        alert_key = (source_ip, destination_ip)

        history = self.icmp_history[alert_key]
        history.append(current_time)

        while history and current_time - history[0] > self.window_seconds:
            history.popleft()

        if len(history) >= self.icmp_threshold:
            if alert_key not in self.alerted_icmp:
                self.alerted_icmp.add(alert_key)

                return {
                    "type": "ICMP_FLOOD",
                    "severity": "MEDIUM",
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "details": (
                        f"Detected {len(history)} ICMP packets "
                        f"within {self.window_seconds} seconds"
                    )
                }

        return None

    def analyze(self, packet):
        current_time = time()
        alerts = []

        detectors = (
            self.detect_port_scan,
            lambda p: self.detect_syn_rate(p, current_time),
            lambda p: self.detect_icmp_rate(p, current_time)
        )

        for detector in detectors:
            alert = detector(packet)

            if alert:
                alerts.append(alert)

        return alerts
