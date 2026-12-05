import json

from scapy.all import IP, TCP

from src.nids.capture import CaptureEngine
from src.nids.detector import DetectionEngine
from src.nids.logger import AlertLogger


def test_capture_detects_port_scan(capsys, tmp_path):
    detector = DetectionEngine(port_scan_threshold=3)
    logger = AlertLogger(log_dir=tmp_path)
    engine = CaptureEngine(
        detection_engine=detector,
        alert_logger=logger
    )

    for port in [21, 22, 23]:
        packet = (
            IP(src="10.0.0.5", dst="10.0.0.10")
            / TCP(sport=50000, dport=port, flags="S")
        )
        engine.process_packet(packet)

    output = capsys.readouterr().out

    assert engine.packet_count == 3
    assert "SECURITY ALERT DETECTED" in output
    assert "PORT_SCAN" in output
    assert "HIGH" in output

    with (tmp_path / "alerts.json").open(
        "r", encoding="utf-8"
    ) as file:
        records = json.load(file)

    assert len(records) == 1
    assert records[0]["type"] == "PORT_SCAN"


def test_capture_ignores_non_ip_packet():
    engine = CaptureEngine()

    alerts = engine.process_packet(TCP(dport=80))

    assert alerts == []
    assert engine.packet_count == 0
