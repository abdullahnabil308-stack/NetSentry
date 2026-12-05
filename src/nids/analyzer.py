from scapy.all import IP, TCP, UDP, ICMP


def analyze_packet(packet):

    if IP not in packet:
        return None

    result = {
        "source_ip": packet[IP].src,
        "destination_ip": packet[IP].dst,
        "protocol": "OTHER",
        "source_port": None,
        "destination_port": None,
        "tcp_flags": None,
    }

    if TCP in packet:
        result["protocol"] = "TCP"
        result["source_port"] = packet[TCP].sport
        result["destination_port"] = packet[TCP].dport
        result["tcp_flags"] = str(packet[TCP].flags)

    elif UDP in packet:
        result["protocol"] = "UDP"
        result["source_port"] = packet[UDP].sport
        result["destination_port"] = packet[UDP].dport

    elif ICMP in packet:
        result["protocol"] = "ICMP"

    return result
