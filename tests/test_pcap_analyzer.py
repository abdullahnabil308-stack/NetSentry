import json

from scapy.all import IP, TCP, wrpcap

from src.nids.pcap_analyzer import OfflineAnalyzer
from src.nids.detector import DetectionEngine
from src.nids.logger import AlertLogger


def test_offline_analysis_detects_port_scan(tmp_path):
    pcap_file = tmp_path / "port_scan.pcap"
    log_dir = tmp_path / "logs"

    packets = []

    for port in [21, 22, 23]:
        packet = (
            IP(src="10.0.0.5", dst="10.0.0.10")
            / TCP(sport=50000, dport=port, flags="S")
        )
        packets.append(packet)

    wrpcap(str(pcap_file), packets)

    detector = DetectionEngine(port_scan_threshold=3)
    logger = AlertLogger(log_dir=log_dir)

    analyzer = OfflineAnalyzer(
        detection_engine=detector,
        alert_logger=logger
    )

    summary = analyzer.analyze_file(pcap_file)

    assert summary["analyzed_packets"] == 3
    assert summary["detected_alerts"] >= 1

    with (log_dir / "alerts.json").open(
        "r", encoding="utf-8"
    ) as file:
        records = json.load(file)

    assert any(
        record["type"] == "PORT_SCAN"
        for record in records
    )
