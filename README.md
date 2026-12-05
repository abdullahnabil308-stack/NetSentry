# NIDS Engine
Network Intrusion Detection System

A Python-based defensive Network Intrusion Detection System built with Scapy.

## Features
- TCP, UDP, and ICMP packet analysis
- TCP Port Scan detection
- High TCP SYN rate detection
- ICMP traffic rate detection
- Offline PCAP analysis
- Configurable detection thresholds
- Security alerts in LOG and JSON formats
- Command-line interface
- Automated testing

## Architecture

Network Traffic / PCAP
        |
        v
  Packet Analyzer
        |
        v
  Detection Engine
        |
        v
    Alert Logger
      /     \
 alerts.log  alerts.json

## Installation
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

## Usage
```bash
python -m src.nids.main --pcap data/pcap/test_scan.pcap
```

## Testing
```bash
PYTHONPATH=. python -m pytest -v
```

Current test suite: 26 tests passed.

## Performance
Synthetic Detection Engine benchmark:
- 10,000 packets: 186,165 packets/sec
- 100,000 packets: 480,336 packets/sec
- 500,000 packets: 545,271 packets/sec

These are synthetic measurements, not real-world network capture throughput.

## Project Status
- Packet Analysis: Implemented
- Detection Engine: Implemented
- Alert Logging: Implemented
- Offline PCAP Analysis: Tested
- CLI and Configuration: Implemented
- Live Capture: Requires further validation

## Limitations
Educational defensive security prototype. Not production-ready.
