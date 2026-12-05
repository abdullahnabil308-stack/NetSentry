import pytest

from scapy.all import IP, TCP, wrpcap

from src.nids.pcap_reader import PCAPReader


def test_read_pcap_file(tmp_path):
    pcap_file = tmp_path / "sample.pcap"

    packets = [
        IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=50000, dport=80, flags="S"),

        IP(src="10.0.0.3", dst="10.0.0.4")
        / TCP(sport=50001, dport=443, flags="S")
    ]

    wrpcap(str(pcap_file), packets)

    reader = PCAPReader(pcap_file)
    captured = list(reader.read_packets())

    assert len(captured) == 2
    assert captured[0][IP].src == "10.0.0.1"
    assert captured[1][TCP].dport == 443


def test_missing_pcap_file(tmp_path):
    missing_file = tmp_path / "missing.pcap"

    with pytest.raises(FileNotFoundError):
        PCAPReader(missing_file)


def test_unsupported_file_extension(tmp_path):
    wrong_file = tmp_path / "sample.txt"
    wrong_file.write_text("not a pcap file")

    with pytest.raises(ValueError):
        PCAPReader(wrong_file)
