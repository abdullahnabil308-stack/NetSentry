import json
from collections import Counter
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from scapy.all import get_if_list
from scapy.error import Scapy_Exception

from .config import load_config
from .live_monitor import LiveMonitor, MonitorConflictError
from .logger import AlertLogger


PROJECT_ROOT = Path(__file__).resolve().parents[2]

config = load_config(PROJECT_ROOT / "config.json")

log_dir = Path(config["log_dir"])

if not log_dir.is_absolute():
    log_dir = PROJECT_ROOT / log_dir

ALERTS_FILE = log_dir / "alerts.json"

app = FastAPI(
    title="NetSentry API",
    description="Network Intrusion Detection System API",
    version="1.1.0"
)

monitor = LiveMonitor(alert_logger=AlertLogger(log_dir=log_dir))


class MonitorStartRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=64)


def read_alerts():
    if not ALERTS_FILE.exists():
        return []

    try:
        with ALERTS_FILE.open("r", encoding="utf-8") as file:
            records = json.load(file)

    except json.JSONDecodeError:
        raise HTTPException(
            status_code=503,
            detail="Alert log is temporarily unavailable"
        )

    if not isinstance(records, list):
        raise HTTPException(
            status_code=503,
            detail="Invalid alert log format"
        )

    return [record for record in records if isinstance(record, dict)]


@app.get("/api/health")
def health_check():
    return {
        "status": "online",
        "service": "NetSentry API",
        "version": "1.1.0"
    }


@app.get("/api/alerts")
def get_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    severity: str | None = None
):
    records = read_alerts()

    if severity:
        records = [
            alert for alert in records
            if alert.get("severity", "").upper() == severity.upper()
        ]

    return {
        "total": len(records),
        "alerts": list(reversed(records))[:limit]
    }


@app.get("/api/stats")
def get_stats():
    records = read_alerts()

    severity_counts = Counter(
        alert.get("severity", "UNKNOWN").upper()
        for alert in records
    )

    type_counts = Counter(
        alert.get("type", "UNKNOWN")
        for alert in records
    )

    return {
        "total_alerts": len(records),
        "severity": dict(severity_counts),
        "alert_types": dict(type_counts),
        "latest_alert": records[-1] if records else None
    }


@app.get("/api/monitor/status")
def monitor_status():
    return monitor.get_status()


@app.post("/api/monitor/start")
def start_monitor(request: MonitorStartRequest):
    interface = request.interface.strip()

    if not interface:
        raise HTTPException(
            status_code=400,
            detail="Network interface cannot be empty"
        )

    if interface not in get_if_list():
        raise HTTPException(
            status_code=400,
            detail=f"Unknown network interface: {interface}"
        )

    try:
        return monitor.start(interface)

    except MonitorConflictError as error:
        raise HTTPException(status_code=409, detail=str(error))

    except (FileNotFoundError, PermissionError, OSError) as error:
        raise HTTPException(status_code=500, detail=str(error))

    except (Scapy_Exception, ValueError) as error:
        raise HTTPException(status_code=400, detail=str(error))

    except RuntimeError as error:
        raise HTTPException(status_code=409, detail=str(error))


@app.post("/api/monitor/stop")
def stop_monitor():
    try:
        return monitor.stop()

    except (OSError, Scapy_Exception, RuntimeError) as error:
        raise HTTPException(status_code=500, detail=str(error))


@app.get("/api/monitor/packets")
def monitor_packets(
    limit: int = Query(default=50, ge=1, le=50)
):
    return monitor.get_packets_snapshot(limit)


app.mount(
    "/",
    StaticFiles(
        directory=Path(__file__).parent / "static",
        html=True
    ),
    name="dashboard"
)
