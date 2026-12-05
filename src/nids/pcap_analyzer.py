from .pcap_reader import PCAPReader
from .capture import CaptureEngine
from .detector import DetectionEngine
from .logger import AlertLogger


class OfflineAnalyzer:
    def __init__(self, detection_engine=None, alert_logger=None):
        self.capture_engine = CaptureEngine(
            detection_engine=detection_engine or DetectionEngine(),
            alert_logger=alert_logger or AlertLogger()
        )

    def analyze_file(self, file_path):
        reader = PCAPReader(file_path)
        alert_count = 0

        print("\n[*] Starting Offline PCAP Analysis")
        print(f"[*] File: {file_path}")

        for packet in reader.read_packets():
            alerts = self.capture_engine.process_packet(packet)
            alert_count += len(alerts)

        summary = {
            "analyzed_packets": self.capture_engine.packet_count,
            "detected_alerts": alert_count
        }

        print("\n========== PCAP ANALYSIS SUMMARY ==========")
        print(f"Analyzed Packets : {summary['analyzed_packets']}")
        print(f"Detected Alerts  : {summary['detected_alerts']}")

        return summary
