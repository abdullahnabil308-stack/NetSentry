from pathlib import Path
from scapy.utils import PcapReader


class PCAPReader:
    def __init__(self, file_path):
        self.file_path = Path(file_path)

        if not self.file_path.exists():
            raise FileNotFoundError(
                f"PCAP file not found: {self.file_path}"
            )

        if not self.file_path.is_file():
            raise ValueError("The supplied path is not a file")

        if self.file_path.suffix.lower() not in (".pcap", ".pcapng"):
            raise ValueError("Only .pcap and .pcapng files are supported")

    def read_packets(self):
        with PcapReader(str(self.file_path)) as reader:
            for packet in reader:
                yield packet
