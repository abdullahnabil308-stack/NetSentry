from src.nids.detector import DetectionEngine


def make_packet(**overrides):
    packet = {
        "source_ip": "10.0.0.5",
        "destination_ip": "10.0.0.10",
        "protocol": "TCP",
        "source_port": 50000,
        "destination_port": 80,
        "tcp_flags": "S"
    }
    packet.update(overrides)
    return packet


def test_packet_without_destination_port():
    engine = DetectionEngine()

    alerts = engine.analyze(
        make_packet(destination_port=None)
    )

    assert alerts == []


def test_packet_without_tcp_flags():
    engine = DetectionEngine()

    alerts = engine.analyze(
        make_packet(tcp_flags=None)
    )

    assert not any(
        alert["type"] == "HIGH_SYN_RATE"
        for alert in alerts
    )


def test_udp_does_not_trigger_port_scan():
    engine = DetectionEngine(port_scan_threshold=3)

    alerts = []

    for port in [21, 22, 23]:
        alerts.extend(
            engine.analyze(
                make_packet(
                    protocol="UDP",
                    destination_port=port,
                    tcp_flags=None
                )
            )
        )

    assert not any(
        alert["type"] == "PORT_SCAN"
        for alert in alerts
    )


def test_different_source_ips_are_independent():
    engine = DetectionEngine(port_scan_threshold=3)

    alerts = []

    for source in ["10.0.0.5", "10.0.0.6", "10.0.0.7"]:
        alerts.extend(
            engine.analyze(
                make_packet(source_ip=source)
            )
        )

    assert not any(
        alert["type"] == "PORT_SCAN"
        for alert in alerts
    )


def test_no_alert_before_threshold():
    engine = DetectionEngine(port_scan_threshold=3)

    alerts = []

    for port in [21, 22]:
        alerts.extend(
            engine.analyze(
                make_packet(destination_port=port)
            )
        )

    assert alerts == []


def test_alert_at_threshold():
    engine = DetectionEngine(port_scan_threshold=3)

    alerts = []

    for port in [21, 22, 23]:
        alerts.extend(
            engine.analyze(
                make_packet(destination_port=port)
            )
        )

    assert any(
        alert["type"] == "PORT_SCAN"
        for alert in alerts
    )
