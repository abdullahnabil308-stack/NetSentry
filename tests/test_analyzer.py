from scapy.all import IP, TCP, UDP
from src.nids.analyzer import analyze_packet


def test_tcp_packet():

    packet = IP(
        src="10.0.0.1",
        dst="10.0.0.2"
    ) / TCP(
        sport=50000,
        dport=80,
        flags="S"
    )

    result = analyze_packet(packet)

    assert result["source_ip"] == "10.0.0.1"
    assert result["destination_ip"] == "10.0.0.2"
    assert result["protocol"] == "TCP"
    assert result["source_port"] == 50000
    assert result["destination_port"] == 80
    assert result["tcp_flags"] == "S"


def test_udp_packet():

    packet = IP(
        src="10.0.0.3",
        dst="10.0.0.4"
    ) / UDP(
        sport=53000,
        dport=53
    )

    result = analyze_packet(packet)

    assert result["protocol"] == "UDP"
    assert result["source_port"] == 53000
    assert result["destination_port"] == 53
