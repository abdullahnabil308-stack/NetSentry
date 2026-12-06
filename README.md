	# NetSentry
## Network Intrusion Detection System

A defensive Python-based Network Intrusion Detection System built with Scapy.

## Features
- TCP, UDP, and ICMP analysis
- TCP port scan detection
- SYN and ICMP rate detection
- Offline PCAP analysis
- Live packet capture using dumpcap
- Configurable detection thresholds
- JSON and LOG security alerts
- FastAPI REST API
- SOC-style web dashboard

## Installation
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
## Live Capture
Requires Linux and dumpcap with suitable capture permissions.

```bash
sudo apt install wireshark-common
sudo usermod -aG wireshark "$USER"
```
## Run
```bash
uvicorn src.nids.api:app --host 127.0.0.1 --port 8000
```
Dashboard: http://127.0.0.1:8000/

## API
- GET /api/health
- GET /api/alerts
- GET /api/stats
- GET /api/monitor/status
- POST /api/monitor/start
- POST /api/monitor/stop
- GET /api/monitor/packets

## Testing
```bash
PYTHONPATH=. python -m pytest -v
```
Latest recorded test result: 26 passed.

Live capture was validated on the local loopback interface, including packet detection and alert generation.

## Performance
Synthetic benchmark:
- 10,000 packets: 186,165 packets/sec
- 100,000 packets: 480,336 packets/sec
- 500,000 packets: 545,271 packets/sec

These are synthetic measurements, not real-world capture throughput.

## Limitations
Educational defensive security prototype. Not production-ready.
