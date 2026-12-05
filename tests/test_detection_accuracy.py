from src.nids.detector import DetectionEngine


def make_packet(
    protocol="TCP",
    source_ip="10.0.0.5",
    destination_ip="10.0.0.10",
    destination_port=80,
    tcp_flags="S"
):
    return {
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "source_port": 50000,
        "destination_port": destination_port,
        "tcp_flags": tcp_flags
    }


def test_port_scan_accuracy():
    engine = DetectionEngine(port_scan_threshold=3)

    alerts = []

    for port in [21, 22, 23]:
        alerts.extend(engine.analyze(make_packet(destination_port=port)))

    assert len(alerts) == 1
    assert alerts[0]["type"] == "PORT_SCAN"


def test_normal_traffic_accuracy():
    engine = DetectionEngine(port_scan_threshold=3)

    alerts = []

    for _ in range(10):
        alerts.extend(
            engine.analyze(make_packet(tcp_flags="A"))
        )

    assert alerts == []


def test_duplicate_packets_accuracy():
    engine = DetectionEngine(port_scan_threshold=3)

    alerts = []

    for _ in range(10):
        alerts.extend(
            engine.analyze(make_packet(destination_port=80))
        )

    assert not any(alert["type"] == "PORT_SCAN" for alert in alerts)


def test_syn_rate_accuracy():
    engine = DetectionEngine(syn_threshold=5, window_seconds=10)

    alerts = []

    for _ in range(5):
        alerts.extend(engine.analyze(make_packet(tcp_flags="S")))

    assert any(alert["type"] == "HIGH_SYN_RATE" for alert in alerts)


def test_icmp_rate_accuracy():
    engine = DetectionEngine(icmp_threshold=5, window_seconds=10)

    packet = make_packet(protocol="ICMP", tcp_flags=None)
    alerts = []

    for _ in range(5):
        alerts.extend(engine.analyze(packet))

    assert any(alert["type"] == "ICMP_FLOOD" for alert in alerts)


def test_port_scan_different_destinations():
    engine = DetectionEngine(port_scan_threshold=3)

    alerts = []

    for destination, port in [
        ("10.0.0.10", 21),
        ("10.0.0.20", 22),
        ("10.0.0.30", 23)
    ]:
        packet = make_packet(
            destination_ip=destination,
            destination_port=port
        )
        alerts.extend(engine.analyze(packet))

    assert not any(alert["type"] == "PORT_SCAN" for alert in alerts)


def test_syn_alert_not_repeated_for_every_packet():
    engine = DetectionEngine(syn_threshold=3, window_seconds=10)

    alerts = []

    for _ in range(10):
        alerts.extend(engine.analyze(make_packet(tcp_flags="S")))

    syn_alerts = [
        alert for alert in alerts
        if alert["type"] == "HIGH_SYN_RATE"
    ]

    assert len(syn_alerts) == 1
