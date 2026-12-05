from src.nids.detector import DetectionEngine


def test_port_scan_detection():

    engine = DetectionEngine(port_scan_threshold=3)

    alert = None

    for port in [21, 22, 23]:
        packet = {
            "source_ip": "10.0.0.5",
            "destination_ip": "10.0.0.10",
            "protocol": "TCP",
            "source_port": 50000,
            "destination_port": port,
            "tcp_flags": "S"
        }

        alerts = engine.analyze(packet)

        if alerts:
            alert = alerts[0]

    assert alert is not None
    assert alert["type"] == "PORT_SCAN"
    assert alert["severity"] == "HIGH"


def test_syn_rate_detection():

    engine = DetectionEngine(syn_threshold=3)

    alerts = []

    for _ in range(3):
        packet = {
            "source_ip": "10.0.0.5",
            "destination_ip": "10.0.0.10",
            "protocol": "TCP",
            "source_port": 50000,
            "destination_port": 80,
            "tcp_flags": "S"
        }

        alerts.extend(engine.analyze(packet))

    assert any(
        alert["type"] == "HIGH_SYN_RATE"
        for alert in alerts
    )


def test_normal_packet():

    engine = DetectionEngine()

    packet = {
        "source_ip": "10.0.0.5",
        "destination_ip": "10.0.0.10",
        "protocol": "UDP",
        "source_port": 50000,
        "destination_port": 53,
        "tcp_flags": None
    }

    alerts = engine.analyze(packet)

    assert alerts == []
